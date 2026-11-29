package rldphttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"github.com/ton-utils/reverse-proxy/internal/quicwire"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

type quicSourcePacketConn struct {
	net.PacketConn
	source chan string
}

func (c *quicSourcePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil {
		select {
		case c.source <- addr.String():
		default:
		}
	}
	return n, addr, err
}

func TestQUICServerPushUpload(t *testing.T) {
	t.Run("direct", func(t *testing.T) { testQUICPushUpload(t, false) })
	t.Run("ADNL tunnel", func(t *testing.T) { testQUICPushUpload(t, true) })
}

func testQUICPushUpload(t *testing.T, tunneled bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var shared net.PacketConn
	var exit string
	if tunneled {
		conn, addr := testTunnel(t, ctx)
		adnl, framed := quicwire.Split(conn)
		defer adnl.Close()
		shared, exit = framed, addr.String()
	} else {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		shared, exit = conn, conn.LocalAddr().String()
	}
	defer shared.Close()
	_, key, _ := ed25519.GenerateKey(nil)
	body := bytes.Repeat([]byte("tunneled response"), 10000)
	payload := bytes.Repeat([]byte("HTTPS through ADNL tunnel"), 2048)
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = w.Write(payload)
	}))
	defer origin.Close()
	_, portText, _ := net.SplitHostPort(origin.Listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	echo, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	echoPort := echo.Addr().(*net.TCPAddr).Port
	server := NewServer(key, nil, nil, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			data, err := io.ReadAll(r.Body)
			if err != nil {
				t.Error(err)
				w.WriteHeader(500)
				return
			}
			_, _ = w.Write(data)
			return
		}
		_, _ = w.Write(body)
	}))
	defer server.Stop()
	incoming := &quicSourcePacketConn{PacketConn: shared, source: make(chan string, 1)}
	if tunneled {
		server.UseQUICTunnel(incoming)
	} else {
		server.QUICPacketConn = incoming
	}
	server.ConnectDialContext = DialConnectTo("127.0.0.1", uint16(port), uint16(echoPort))
	// No local UDP address is needed when the tunnel owns the socket.
	if err := server.startQUIC(""); err != nil {
		t.Fatal(err)
	}
	_, clientKey, _ := ed25519.GenerateKey(nil)
	limits := quic.DefaultLimits()
	limits.MaxIncomingStreams = -1
	client, err := quic.NewGatewayWithLimits(limits, clientKey)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	// Use the same address family as the fixture's ADNL nodes, avoiding
	// Darwin's cross-family ephemeral-port collisions.
	want := int64(CapabilityRLDP2 | CapabilityPushUpload | CapabilityQUIC)
	if tunneled {
		want = CapabilityRLDP2 | CapabilityPushUpload | CapabilityQUICEnvelope
	}
	if got := server.capabilitiesFor(CapabilityQUIC | CapabilityQUICEnvelope | CapabilityRLDP2 | CapabilityPushUpload); got != want {
		t.Fatalf("push offer: %d, want %d", got, want)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	plain, framed := quicwire.Split(pc)
	defer plain.Close()
	defer framed.Close()
	clientConn := plain
	if tunneled {
		clientConn = framed
	}
	go func() { _ = client.Serve(clientConn) }()
	if err := client.WaitReady(ctx); err != nil {
		t.Fatal(err)
	}
	clientAddr := pc.LocalAddr().String()
	bound, err := net.ResolveUDPAddr("udp4", clientAddr)
	if err != nil || !bound.IP.IsLoopback() || bound.IP.To4() == nil || bound.Port == 0 {
		t.Fatalf("QUIC client needs a reserved IPv4 loopback socket: %s, %v", clientAddr, err)
	}
	peer, err := client.DialDefault(ctx, key.Public().(ed25519.PublicKey), exit)
	if err != nil {
		t.Fatal(err)
	}
	c := newQUICClient(peer, 30*time.Second)
	id := bytes.Repeat([]byte{1}, 32)
	var response Response
	if err := c.DoQuery(ctx, 4096, Request{ID: id, Method: "GET", URL: "http://manifesto.ton/", Version: "HTTP/1.1"}, &response); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 {
		t.Fatalf("status %d", response.StatusCode)
	}
	select {
	case source := <-incoming.source:
		if source != clientAddr {
			t.Fatalf("QUIC source through tunnel %s, want reserved client socket %s", source, clientAddr)
		}
	case <-ctx.Done():
		t.Fatal("tunnel did not deliver QUIC from the reserved client socket")
	}
	var got []byte
	for seq := int32(0); ; seq++ {
		var part PayloadPart
		if err := c.DoQuery(ctx, uint64(len(body)+4096), GetNextPayloadPart{ID: id, Seqno: seq, MaxChunkSize: 65536}, &part); err != nil {
			t.Fatal(err)
		}
		got = append(got, part.Data...)
		if part.IsLast {
			break
		}
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("response length %d, want %d", len(got), len(body))
	}
	post := bytes.Repeat([]byte("P"), 1<<20)
	id = bytes.Repeat([]byte{3}, 32)
	postDone := make(chan error, 1)
	go func() {
		postDone <- c.DoQuery(ctx, 4096, PushRequest{Request: Request{ID: id, Method: http.MethodPost, URL: "http://manifesto.ton/", Version: "HTTP/1.1", Headers: []Header{{Name: "Content-Length", Value: strconv.Itoa(len(post))}}}}, &response)
	}()
	for {
		var ack UploadAck
		if err := c.DoQuery(ctx, 1024, PushPayloadPart{ID: id, Seqno: uploadReadySequence}, &ack); err != nil {
			t.Fatal(err)
		}
		if ack.Ready {
			break
		}
		select {
		case err := <-postDone:
			t.Fatalf("POST finished before the upload was ready: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
	if err := sendTestUpload(ctx, c, id, bytes.NewReader(post)); err != nil {
		t.Fatal(err)
	}
	if err := <-postDone; err != nil {
		t.Fatal(err)
	}
	got = nil
	for seq := int32(0); ; seq++ {
		var part PayloadPart
		if err := c.DoQuery(ctx, uint64(len(post)+4096), GetNextPayloadPart{ID: id, Seqno: seq, MaxChunkSize: 65536}, &part); err != nil {
			t.Fatal(err)
		}
		got = append(got, part.Data...)
		if part.IsLast {
			break
		}
	}
	if response.StatusCode != 200 || !bytes.Equal(got, post) {
		t.Fatalf("POST status=%d length=%d", response.StatusCode, len(got))
	}

	testQUICHTTPSConnect(t, ctx, c, portText, payload, origin.Certificate())
	testQUICPushHalfClose(t, ctx, c, echo, echoPort)
}

func testQUICHTTPSConnect(t *testing.T, ctx context.Context, c *quicClient, portText string, payload []byte, cert *x509.Certificate) {
	t.Helper()
	browser, wire := net.Pipe()
	defer browser.Close()
	defer wire.Close()
	_ = browser.SetDeadline(time.Now().Add(10 * time.Second))
	_ = wire.SetDeadline(time.Now().Add(10 * time.Second))
	id := bytes.Repeat([]byte{2}, 32)
	var response Response
	request := Request{ID: id, Method: "CONNECT", URL: net.JoinHostPort("manifesto.ton", portText), Version: "HTTP/1.1"}
	if err := c.DoQuery(ctx, 4096, PushRequest{Request: request}, &response); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != 200 {
		t.Fatalf("CONNECT status %d", response.StatusCode)
	}
	uploaded := make(chan error, 1)
	go func() { uploaded <- sendTestUpload(ctx, c, id, wire) }()
	downloaded := make(chan error, 1)
	go func() {
		for seq := int32(0); ; seq++ {
			var part PayloadPart
			if err := c.DoQuery(ctx, 70000, GetNextPayloadPart{ID: id, Seqno: seq, MaxChunkSize: 65536}, &part); err != nil {
				downloaded <- err
				return
			}
			if len(part.Data) > 0 {
				if _, err := wire.Write(part.Data); err != nil {
					downloaded <- err
					return
				}
			}
			if part.IsLast {
				downloaded <- nil
				return
			}
		}
	}()
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	tlsConn := tls.Client(browser, &tls.Config{RootCAs: roots, ServerName: cert.DNSNames[0]})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://manifesto.ton/", nil)
	req.Close = true
	if err := req.Write(tlsConn); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || !bytes.Equal(got, payload) {
		t.Fatalf("HTTPS status=%d length=%d err=%v", resp.StatusCode, len(got), err)
	}
	_ = browser.Close()
	select {
	case err := <-uploaded:
		if err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	_ = wire.Close()
	select {
	case err := <-downloaded:
		if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func testQUICPushHalfClose(t *testing.T, ctx context.Context, client *quicClient, origin *net.TCPListener, port int) {
	t.Helper()
	if deadline, ok := ctx.Deadline(); ok {
		_ = origin.SetDeadline(deadline)
	}
	originDone := make(chan error, 1)
	go func() {
		conn, err := origin.AcceptTCP()
		if err != nil {
			originDone <- err
			return
		}
		defer conn.Close()
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		body, err := io.ReadAll(conn)
		if err == nil {
			_, err = conn.Write(append([]byte("echo:"), body...))
		}
		originDone <- err
	}()
	id := bytes.Repeat([]byte{4}, 32)
	req := PushRequest{Request: Request{
		ID: id, Method: http.MethodConnect, URL: net.JoinHostPort("manifesto.ton", strconv.Itoa(port)), Version: "HTTP/1.1",
	}}
	var response Response
	if err := client.DoQuery(ctx, 4096, req, &response); err != nil || response.StatusCode != 200 {
		t.Fatalf("CONNECT: %d %v", response.StatusCode, err)
	}
	body := []byte("client upload before EOF")
	if err := sendTestUpload(ctx, client, id, bytes.NewReader(body)); err != nil {
		t.Fatal(err)
	}
	var got []byte
	for seq := int32(0); ; seq++ {
		var part PayloadPart
		if err := client.DoQuery(ctx, 4096, GetNextPayloadPart{ID: id, Seqno: seq, MaxChunkSize: 1024}, &part); err != nil {
			t.Fatal(err)
		}
		got = append(got, part.Data...)
		if part.IsLast {
			break
		}
	}
	if err := <-originDone; err != nil || string(got) != "echo:"+string(body) {
		t.Fatalf("response after upload EOF: %q %v", got, err)
	}
}

func TestQUICUploadPeerAndSequence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	owner, other := new(quicClient), new(quicClient)
	id := bytes.Repeat([]byte{1}, 32)
	reader, closeUpload, err := owner.startUpload(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	defer closeUpload()
	if ack, err := other.acceptUploadPart(ctx, PushPayloadPart{ID: id, Seqno: uploadReadySequence}); err != nil || ack.Ready {
		t.Fatalf("other peer resolved upload: %+v %v", ack, err)
	}
	if _, err := owner.acceptUploadPart(ctx, PushPayloadPart{ID: id, Seqno: 1, Last: true}); err == nil {
		t.Fatal("accepted out-of-order EOF")
	}
	read := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(reader)
		read <- data
	}()
	part := PushPayloadPart{ID: id, Data: []byte("upload"), Last: true}
	if ack, err := owner.acceptUploadPart(ctx, part); err != nil || !ack.Ready {
		t.Fatalf("first part: %+v %v", ack, err)
	}
	if _, err := owner.acceptUploadPart(ctx, part); err == nil {
		t.Fatal("accepted duplicate EOF")
	}
	select {
	case got := <-read:
		if !bytes.Equal(got, part.Data) {
			t.Fatalf("got %q", got)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func sendTestUpload(ctx context.Context, peer *quicClient, id []byte, body io.Reader) error {
	buf := make([]byte, 128<<10)
	for seq := int32(0); ; seq++ {
		n, err := body.Read(buf)
		last := errors.Is(err, io.EOF)
		if err != nil && !last {
			return err
		}
		var ack UploadAck
		if err := peer.DoQuery(ctx, 1024, PushPayloadPart{ID: id, Seqno: seq, Data: buf[:n], Last: last}, &ack); err != nil {
			return err
		}
		if !ack.Ready {
			return io.ErrClosedPipe
		}
		if last {
			return nil
		}
	}
}

package rldphttp

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"github.com/ton-utils/reverse-proxy/internal/quicwire"
	"io"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl/quic"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"github.com/xssnick/tonutils-go/tl"
)

const quicMaxObjectSize = 4 << 20

// Reserve incoming stream slots for upload parts and other queries.
const quicUploadLimit = 32

func newQUICGateway(key ed25519.PrivateKey) (*quic.Gateway, error) {
	limits := quic.DefaultLimits()
	limits.MaxObjectSize = quicMaxObjectSize
	return quic.NewGatewayWithLimits(limits, key)
}

// quicClient bridges stream-scoped QUIC answers to the asynchronous RLDP interface.
// Query IDs exist only locally; the wire carries boxed http.* objects directly.
type quicClient struct {
	peer         *quic.Peer
	mx           sync.Mutex
	onQuery      func([]byte, *rldp.Query) error
	onDisconnect func()
	pending      map[string]pendingQuery
	uploads      map[string]*quicUpload
	uploadSlots  chan struct{}
	queryTimeout time.Duration
	closed       bool
	done         chan struct{}
}

type pendingQuery struct {
	stream context.Context
	answer chan quicResult
}

type quicResult struct {
	data []byte
	err  error
}

var _ RLDP = (*quicClient)(nil)

func newQUICClient(peer *quic.Peer, timeout time.Duration) *quicClient {
	c := &quicClient{peer: peer, pending: make(map[string]pendingQuery), done: make(chan struct{}), queryTimeout: timeout, uploadSlots: make(chan struct{}, quicUploadLimit)}
	peer.SetQueryHandler(c.handleQuery)
	peer.SetDisconnectHandler(func(*quic.Peer) { c.disconnect() })
	return c
}

func (c *quicClient) Close() {
	c.disconnect()
	if err := c.peer.Close(); err != nil {
		Logger("failed to close QUIC peer:", err)
	}
}

func (c *quicClient) disconnect() {
	c.mx.Lock()
	if c.closed {
		c.mx.Unlock()
		return
	}
	c.closed = true
	clear(c.pending)
	uploads := c.uploads
	c.uploads = nil
	close(c.done)
	handler := c.onDisconnect
	c.onQuery = nil
	c.onDisconnect = nil
	c.mx.Unlock()
	for _, upload := range uploads {
		_ = upload.writer.CloseWithError(quic.ErrPeerClosed)
	}
	if handler != nil {
		handler()
	}
}

func (c *quicClient) SetOnDisconnect(handler func()) {
	c.mx.Lock()
	if c.closed {
		c.mx.Unlock()
		if handler != nil {
			handler()
		}
		return
	}
	c.onDisconnect = handler
	c.mx.Unlock()
}

func (c *quicClient) SetOnQuery(handler func([]byte, *rldp.Query) error) {
	c.mx.Lock()
	defer c.mx.Unlock()
	if !c.closed {
		c.onQuery = handler
	}
}

func parseQUICHTTP(data []byte) (obj tl.Serializable, err error) {
	// Keep malformed network data from escaping the transport callback as a panic.
	defer func() {
		if r := recover(); r != nil {
			obj = nil
			err = fmt.Errorf("failed to parse QUIC HTTP object: %v", r)
		}
	}()
	rest, err := tl.Parse(&obj, data, true)
	if err != nil {
		return nil, fmt.Errorf("failed to parse QUIC HTTP object: %w", err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("unexpected trailing QUIC HTTP data")
	}
	switch obj.(type) {
	case Request, PushRequest, PushPayloadPart, GetNextPayloadPart, Response, PayloadPart, UploadAck:
		return obj, nil
	default:
		return nil, fmt.Errorf("unexpected QUIC HTTP object %T", obj)
	}
}

func (c *quicClient) DoQuery(ctx context.Context, maxAnswerSize uint64, query, result tl.Serializable) error {
	switch query.(type) {
	case Request, *Request, PushRequest, PushPayloadPart, GetNextPayloadPart, *GetNextPayloadPart:
	default:
		return fmt.Errorf("unexpected QUIC HTTP query %T", query)
	}
	data, err := tl.Serialize(query, true)
	if err != nil {
		return fmt.Errorf("failed to serialize QUIC HTTP query: %w", err)
	}
	answer, err := c.peer.Query(ctx, data, int64(min(maxAnswerSize, uint64(quic.DefaultMaxObjectSize))))
	if err != nil {
		return fmt.Errorf("failed to query QUIC HTTP peer: %w", err)
	}
	obj, err := parseQUICHTTP(answer)
	if err != nil {
		return err
	}
	switch obj.(type) {
	case Response, PayloadPart, UploadAck:
	default:
		return fmt.Errorf("unexpected QUIC HTTP answer %T", obj)
	}
	destination := reflect.ValueOf(result)
	if !destination.IsValid() || destination.Kind() != reflect.Pointer || destination.IsNil() {
		return fmt.Errorf("QUIC HTTP result must be a non-nil pointer")
	}
	value := reflect.ValueOf(obj)
	if !value.Type().AssignableTo(destination.Elem().Type()) {
		return fmt.Errorf("unexpected QUIC HTTP answer %T for %T", obj, result)
	}
	destination.Elem().Set(value)
	return nil
}

func (c *quicClient) handleQuery(ctx context.Context, data []byte) (_ []byte, err error) {
	obj, err := parseQUICHTTP(data)
	if err != nil {
		return nil, err
	}
	var idle, progress *uploadIdle
	switch req := obj.(type) {
	case PushPayloadPart:
		ack, err := c.acceptUploadPart(ctx, req)
		if err != nil {
			return nil, err
		}
		return tl.Serialize(ack, true)
	case PushRequest:
		if req.Request.Method != http.MethodConnect {
			select {
			case c.uploadSlots <- struct{}{}:
				defer func() { <-c.uploadSlots }()
			default:
				return tl.Serialize(Response{
					Version: "HTTP/1.1", StatusCode: http.StatusServiceUnavailable,
					Reason: http.StatusText(http.StatusServiceUnavailable), NoPayload: true,
				}, true)
			}
			idle = newUploadIdle(c.queryTimeout)
			defer func() {
				if err != nil {
					idle.stop()
				}
			}()
		}
		obj = quicPushRequest{Request: req.Request, idle: idle}
	case GetNextPayloadPart:
		c.mx.Lock()
		if upload := c.uploads[string(req.ID)]; upload != nil {
			progress = upload.idle
		}
		c.mx.Unlock()
	case Request:
	default:
		return nil, fmt.Errorf("unexpected QUIC HTTP query %T", obj)
	}
	streamCtx := ctx
	// Uploads may continue after this stream returns early response headers.
	// Only the HTTP handler can stop their idle timer after a successful reply.
	var expired <-chan struct{}
	var wait *time.Timer
	var timeout <-chan time.Time
	if idle != nil {
		expired = idle.ctx.Done()
	} else if progress != nil {
		wait = time.NewTimer(c.queryTimeout)
		defer wait.Stop()
		timeout = wait.C
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.queryTimeout)
		defer cancel()
	}
	id := make([]byte, 32)
	if _, err = rand.Read(id); err != nil {
		return nil, fmt.Errorf("failed to generate QUIC query id: %w", err)
	}
	answer := make(chan quicResult, 1)
	c.mx.Lock()
	if c.closed || c.onQuery == nil {
		c.mx.Unlock()
		return nil, fmt.Errorf("QUIC HTTP query handler is unavailable")
	}
	handler := c.onQuery
	c.pending[string(id)] = pendingQuery{stream: streamCtx, answer: answer}
	c.mx.Unlock()
	defer func() {
		if recovered := recover(); recovered != nil {
			err = fmt.Errorf("panic while handling QUIC HTTP query: %v", recovered)
			c.failQuery(id, err)
		}
		c.mx.Lock()
		delete(c.pending, string(id))
		c.mx.Unlock()
	}()

	// IDs are local to this stream. QUIC carries no RLDP transfer ID.
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(c.queryTimeout)
	}
	if err = handler(nil, &rldp.Query{ID: id, MaxAnswerSize: quic.DefaultMaxObjectSize, Timeout: uint32(deadline.Unix()), Data: obj}); err != nil {
		c.failQuery(id, err)
		return nil, err
	}

	for {
		select {
		case <-timeout:
			if !progress.extend(wait) {
				return nil, context.DeadlineExceeded
			}
		case <-expired:
			return nil, context.DeadlineExceeded
		case result := <-answer:
			return result.data, result.err
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.done:
			return nil, quic.ErrPeerClosed
		}
	}
}

// The SDK writes the answer after handleQuery returns. Its original stream
// context ends when the write side closes or is reset, whereas the query
// timeout context is canceled as soon as we hand off the answer.
func (c *quicClient) retainFinalWrite(id []byte, lease *requestLease) {
	c.mx.Lock()
	pending, ok := c.pending[string(id)]
	c.mx.Unlock()
	if ok && lease.retainForResponse() {
		context.AfterFunc(pending.stream, lease.release)
	}
}

func (c *quicClient) SendAnswer(ctx context.Context, maxAnswerSize uint64, _ uint32, queryId, _ []byte, answer tl.Serializable) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	switch answer.(type) {
	case Response, *Response, PayloadPart, *PayloadPart:
	default:
		return fmt.Errorf("unexpected QUIC HTTP answer %T", answer)
	}
	data, err := tl.Serialize(answer, true)
	if err != nil {
		return fmt.Errorf("failed to serialize QUIC HTTP answer: %w", err)
	}
	if maxAnswerSize > 0 && uint64(len(data)) > maxAnswerSize {
		err := fmt.Errorf("QUIC HTTP answer exceeds %d bytes", maxAnswerSize)
		c.failQuery(queryId, err)
		return err
	}
	c.mx.Lock()
	defer c.mx.Unlock()
	pending, ok := c.pending[string(queryId)]
	if !ok {
		return fmt.Errorf("unknown QUIC HTTP query id")
	}
	select {
	case pending.answer <- quicResult{data: data}:
		delete(c.pending, string(queryId))
		return nil
	default:
		return fmt.Errorf("QUIC HTTP query already answered")
	}
}

// failQuery releases a stream whose asynchronous HTTP handler could not answer.
func (c *quicClient) failQuery(id []byte, err error) {
	c.mx.Lock()
	defer c.mx.Unlock()
	if pending, ok := c.pending[string(id)]; ok {
		pending.answer <- quicResult{err: err}
		delete(c.pending, string(id))
	}
}

// UseQUICTunnel supplies the encapsulated view of the tunnel before startup.
func (s *Server) UseQUICTunnel(conn net.PacketConn) {
	s.QUICPacketConn = conn
	s.tunneledQUIC = true
}

func (s *Server) capabilitiesFor(offer int64) int64 {
	s.mx.RLock()
	defer s.mx.RUnlock()
	if s.quicServer == nil {
		return CapabilityRLDP2
	}
	if offer&CapabilityQUICEnvelope != 0 && (s.tunneledQUIC || offer&CapabilityQUIC == 0) {
		return CapabilityRLDP2 | CapabilityQUICEnvelope | (offer & (CapabilityBodyResume | CapabilityPushUpload))
	}
	if s.tunneledQUIC {
		return CapabilityRLDP2
	}
	return CapabilityRLDP2 | CapabilityQUIC | (offer & (CapabilityBodyResume | CapabilityPushUpload))
}

func (s *Server) startQUIC(listenAddr string) error {
	return s.startQUICWithListener(listenAddr, net.ListenPacket)
}

func (s *Server) startQUICWithListener(listenAddr string, listen func(string, string) (net.PacketConn, error)) error {
	s.mx.RLock()
	closed := s.closed
	s.mx.RUnlock()
	if closed {
		return ErrServerStopped
	}
	gateway, err := newQUICGateway(s.key)
	if err != nil {
		return fmt.Errorf("failed to create QUIC gateway: %w", err)
	}
	conn := s.QUICPacketConn
	if conn == nil {
		if s.tunneledQUIC {
			_ = gateway.Close()
			return fmt.Errorf("QUIC tunnel has no packet connection")
		}
		host, portString, parseErr := net.SplitHostPort(listenAddr)
		if parseErr != nil {
			_ = gateway.Close()
			return fmt.Errorf("failed to parse QUIC listen address: %w", parseErr)
		}
		port, parseErr := strconv.ParseUint(portString, 10, 16)
		if parseErr != nil {
			_ = gateway.Close()
			return fmt.Errorf("failed to parse QUIC listen port: %w", parseErr)
		}
		if port > 64535 {
			_ = gateway.Close()
			return fmt.Errorf("QUIC base port %d exceeds maximum 64535", port)
		}
		conn, err = listen("udp", net.JoinHostPort(host, strconv.FormatUint(port+1000, 10)))
		if err != nil {
			_ = gateway.Close()
			return fmt.Errorf("failed to bind QUIC socket: %w", err)
		}
	}
	if !s.tunneledQUIC {
		conn = quicwire.Accept(conn)
	}
	gateway.SetConnectionHandler(func(peer *quic.Peer) error {
		adnlAddr, err := SerializeADNLAddress(peer.PeerID())
		if err != nil {
			return err
		}
		client := newQUICClient(peer, s.Timeout)
		client.SetOnQuery(s.handle(client, adnlAddr, peer.RemoteAddr()))
		return nil
	})
	serveDone := make(chan error, 1)
	go func() {
		err := gateway.Serve(conn)
		_ = conn.Close()
		serveDone <- err
		s.mx.Lock()
		if s.quicServer == gateway {
			s.quicServer = nil
			s.quicConn = nil
		}
		closed := s.closed
		s.mx.Unlock()
		if !closed && err != nil {
			log.Warn().Err(err).Msg("QUIC stopped, continuing with RLDP2")
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gateway.WaitReady(ctx); err != nil {
		_ = gateway.Close()
		_ = conn.Close()
		return fmt.Errorf("failed to serve QUIC: %w", err)
	}
	s.mx.Lock()
	if s.closed {
		s.mx.Unlock()
		_ = gateway.Close()
		_ = conn.Close()
		return ErrServerStopped
	}
	select {
	case err := <-serveDone:
		s.mx.Unlock()
		_ = gateway.Close()
		return fmt.Errorf("QUIC stopped during startup: %v", err)
	default:
	}
	s.quicServer = gateway
	s.quicConn = conn
	s.mx.Unlock()
	log.Info().Str("address", conn.LocalAddr().String()).Msg("QUIC HTTP listening")
	return nil
}

type quicPushRequest struct {
	Request
	idle *uploadIdle
}

type uploadIdle struct {
	mu          sync.Mutex
	activeUntil time.Time
	ctx         context.Context
	cancel      context.CancelFunc
	timer       *time.Timer
	timeout     time.Duration
}

func newUploadIdle(timeout time.Duration) *uploadIdle {
	ctx, cancel := context.WithCancel(context.Background())
	return &uploadIdle{ctx: ctx, cancel: cancel, timer: time.AfterFunc(timeout, cancel), timeout: timeout}
}

func (i *uploadIdle) stop() {
	i.timer.Stop()
	i.cancel()
}

// The response can already be in flight when the origin reads the POST.
// Extend pending reads only on real progress, never on polls or retries.
func (i *uploadIdle) deadline() time.Time {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.activeUntil
}

func (i *uploadIdle) extend(timer *time.Timer) bool {
	if i != nil {
		if left := time.Until(i.deadline()); left > 0 {
			timer.Reset(left)
			return true
		}
	}
	return false
}

type uploadBody struct {
	io.ReadCloser
	idle *uploadIdle
}

func (b uploadBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.idle.mu.Lock()
		b.idle.activeUntil = time.Now().Add(b.idle.timeout)
		b.idle.timer.Reset(b.idle.timeout)
		b.idle.mu.Unlock()
	}
	return n, err
}

// Uploads belong to the authenticated QUIC peer handling their request.
type quicUpload struct {
	writer *io.PipeWriter
	idle   *uploadIdle
	mx     sync.Mutex
	next   int32
	ended  bool
}

func (c *quicClient) startUpload(ctx context.Context, id []byte) (io.ReadCloser, func(), error) {
	return c.registerUpload(ctx, id, nil)
}

func (c *quicClient) registerUpload(ctx context.Context, id []byte, idle *uploadIdle) (io.ReadCloser, func(), error) {
	key := string(id)
	c.mx.Lock()
	if c.closed || c.uploads[key] != nil {
		c.mx.Unlock()
		return nil, nil, fmt.Errorf("cannot register QUIC upload")
	}
	reader, writer := io.Pipe()
	upload := &quicUpload{writer: writer, idle: idle}
	if c.uploads == nil {
		c.uploads = make(map[string]*quicUpload)
	}
	c.uploads[key] = upload
	c.mx.Unlock()

	remove := sync.OnceFunc(func() {
		c.mx.Lock()
		delete(c.uploads, key)
		c.mx.Unlock()
		_ = reader.Close()
		_ = writer.Close()
	})
	stop := context.AfterFunc(ctx, remove)
	var body io.ReadCloser = reader
	if idle != nil {
		body = uploadBody{ReadCloser: reader, idle: idle}
	}
	return body, func() {
		stop()
		remove()
	}, nil
}

func (c *quicClient) acceptUploadPart(ctx context.Context, part PushPayloadPart) (UploadAck, error) {
	if part.Seqno < uploadReadySequence || len(part.Data) > _ChunkSize ||
		(part.Seqno == uploadReadySequence && (len(part.Data) != 0 || part.Last)) ||
		(part.Seqno >= 0 && len(part.Data) == 0 && !part.Last) {
		return UploadAck{}, fmt.Errorf("invalid QUIC upload part")
	}
	c.mx.Lock()
	upload := c.uploads[string(part.ID)]
	c.mx.Unlock()
	if upload == nil {
		return UploadAck{}, nil
	}
	if part.Seqno == uploadReadySequence {
		return UploadAck{Ready: true}, nil
	}
	if !upload.mx.TryLock() {
		return UploadAck{}, fmt.Errorf("QUIC upload part already in progress")
	}
	defer upload.mx.Unlock()
	if upload.ended || upload.next != part.Seqno {
		return UploadAck{}, fmt.Errorf("unexpected QUIC upload sequence %d", part.Seqno)
	}
	// HTTP reads reset the shared idle timer, even within a single part.
	// CONNECT retains its independent per-part deadline.
	if upload.idle == nil && c.queryTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.queryTimeout)
		defer cancel()
	}
	stop := context.AfterFunc(ctx, func() { _ = upload.writer.CloseWithError(ctx.Err()) })
	defer stop()
	if len(part.Data) != 0 {
		if _, err := upload.writer.Write(part.Data); err != nil {
			return UploadAck{}, nil
		}
	}
	if part.Last {
		upload.ended = true
		_ = upload.writer.Close()
	} else {
		upload.next++
	}
	return UploadAck{Ready: true}, nil
}

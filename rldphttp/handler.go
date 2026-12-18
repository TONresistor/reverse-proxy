package rldphttp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	zerologlog "github.com/rs/zerolog/log"
	"github.com/xssnick/tonutils-go/adnl/rldp"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

func validateHTTPHeader(header Header) error {
	if header.Name == "" {
		return fmt.Errorf("empty header name")
	}
	for _, c := range header.Name {
		switch c {
		case ' ', '\t', '\r', '\n', ':':
			return fmt.Errorf("bad character in header name %q", header.Name)
		}
	}
	if strings.ContainsAny(header.Value, "\r\n") {
		return fmt.Errorf("bad character in header value for %q", header.Name)
	}
	return nil
}

func parseRequestHeaders(reqHeaders []Header) (http.Header, string, int64, error) {
	if len(reqHeaders) > maxHTTPHeaderCount {
		return nil, "", -1, fmt.Errorf("too many headers: %d > %d", len(reqHeaders), maxHTTPHeaderCount)
	}

	contentLen := int64(-1)
	hasContentLength := false
	hasTransferEncoding := false
	hasHost := false
	host := ""
	headers := http.Header{}

	for _, header := range reqHeaders {
		if err := validateHTTPHeader(header); err != nil {
			return nil, "", -1, err
		}

		name := http.CanonicalHeaderKey(header.Name)
		switch name {
		case "Host":
			if hasHost {
				return nil, "", -1, fmt.Errorf("duplicate Host header")
			}
			hasHost = true
			host = header.Value
		case "Content-Length":
			if hasTransferEncoding {
				return nil, "", -1, fmt.Errorf("conflicting Content-Length and Transfer-Encoding")
			}
			parsedLen, err := strconv.ParseInt(strings.TrimSpace(header.Value), 10, 64)
			if err != nil {
				return nil, "", -1, fmt.Errorf("failed to parse content len `%s`: %w", header.Value, err)
			}
			if parsedLen < 0 {
				return nil, "", -1, fmt.Errorf("failed to parse content len: should be >= 0")
			}
			if hasContentLength && parsedLen != contentLen {
				return nil, "", -1, fmt.Errorf("conflicting Content-Length headers")
			}
			hasContentLength = true
			contentLen = parsedLen
		case "Transfer-Encoding":
			if hasContentLength {
				return nil, "", -1, fmt.Errorf("conflicting Content-Length and Transfer-Encoding")
			}
			hasTransferEncoding = true
		}

		headers.Add(name, header.Value)
	}

	return headers, host, contentLen, nil
}

func sendHTTPErrorResponse(client RLDP, query *rldp.Query, transferId []byte, version string, statusCode int) error {
	if version == "" {
		version = "HTTP/1.1"
	}
	reason := http.StatusText(statusCode)
	if reason == "" {
		reason = "Error"
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := client.SendAnswer(ctx, query.MaxAnswerSize, query.Timeout, query.ID, transferId, Response{
		Version:    version,
		StatusCode: int32(statusCode),
		Reason:     reason,
		NoPayload:  true,
	})
	cancel()
	if err != nil {
		return fmt.Errorf("failed to send HTTP %d response for %s query: %w", statusCode, hex.EncodeToString(query.ID), err)
	}
	return nil
}

func cloneQuery(query *rldp.Query) *rldp.Query {
	cloned := *query
	cloned.ID = bytes.Clone(query.ID)

	switch data := query.Data.(type) {
	case Request:
		cloned.Data = cloneHTTPRequest(data)
	case quicPushRequest:
		data.Request = cloneHTTPRequest(data.Request)
		cloned.Data = data
	case GetNextPayloadPart:
		data.ID = bytes.Clone(data.ID)
		cloned.Data = data
	}

	return &cloned
}

func cloneHTTPRequest(data Request) Request {
	headers := data.Headers
	data.ID = bytes.Clone(data.ID)
	data.Method = strings.Clone(data.Method)
	data.URL = strings.Clone(data.URL)
	data.Version = strings.Clone(data.Version)
	data.Headers = make([]Header, len(headers))
	for i, header := range headers {
		data.Headers[i] = Header{
			Name:  strings.Clone(header.Name),
			Value: strings.Clone(header.Value),
		}
	}
	return data
}

func (s *Server) handle(client RLDP, adnlId, addr string) func(transferId []byte, msg *rldp.Query) error {
	addrPort, err := netip.ParseAddrPort(addr)
	if err != nil {
		return func([]byte, *rldp.Query) error {
			return fmt.Errorf("failed to parse remote addr `%s`: %w", addr, err)
		}
	}
	netAddr := net.UDPAddrFromAddrPort(addrPort)

	return func(transferId []byte, query *rldp.Query) error {
		if query == nil {
			return errors.New("nil TON HTTP query")
		}

		dispatcher := s.dispatcher
		if dispatcher == nil {
			return errors.New("TON HTTP request dispatcher is not initialized")
		}

		var lease *requestLease
		var continuation *payloadContinuation
		switch req := query.Data.(type) {
		case Request, quicPushRequest:
			if err := dispatcher.acquire(); err != nil {
				return err
			}
			lease = newRequestLease(dispatcher)
		case GetNextPayloadPart:
			// A payload-part query continues an already admitted logical HTTP
			// request. Charging another slot here can deadlock a full server:
			// every response writer holds a slot while getNext cannot drain it.
			if err := dispatcher.checkRunning(); err != nil {
				return err
			}
			requestKey := payloadKey(adnlId, req.ID)
			claimed, exists := s.activeRequests.claimContinuation(
				requestKey,
				time.Now().Add(s.Timeout), req,
			)
			if !exists {
				return fmt.Errorf("unknown request id %s", requestKey)
			}
			if claimed == nil {
				return errPayloadContinuationInProgress
			}
			continuation = claimed
		default:
			return nil
		}

		// RLDP parses incoming TL data without copying it, so the goroutine must own
		// every byte and string it reads after this callback returns.
		ownedTransferId := bytes.Clone(transferId)
		ownedQuery := cloneQuery(query)
		go s.runQuery(lease, continuation, client, adnlId, netAddr, ownedTransferId, ownedQuery)
		return nil
	}
}

func (s *Server) runQuery(
	lease *requestLease,
	continuation *payloadContinuation,
	client RLDP,
	adnlId string,
	netAddr *net.UDPAddr,
	transferId []byte,
	query *rldp.Query,
) {
	if lease != nil {
		defer lease.release()
	}
	var queryErr error
	defer func() {
		if continuation != nil && continuation.replay != nil {
			<-s.activeRequests.replies
		} else if continuation != nil {
			continuation.release()
		}
		if recovered := recover(); recovered != nil {
			queryErr = fmt.Errorf("panic while handling HTTP query: %v", recovered)
			Logger("panic while handling TON HTTP query: ", recovered, "\n", string(debug.Stack()))
		}
		if queryErr != nil && query != nil {
			if pending, ok := client.(interface{ failQuery([]byte, error) }); ok {
				pending.failQuery(query.ID, queryErr)
			}
		}
	}()

	queryErr = s.handleQuery(lease, continuation, client, adnlId, netAddr, transferId, query)
	if queryErr != nil {
		Logger("failed to handle TON HTTP query: ", queryErr)
	}
}

func (s *Server) handleQuery(
	lease *requestLease,
	continuation *payloadContinuation,
	client RLDP,
	adnlId string,
	netAddr *net.UDPAddr,
	transferId []byte,
	query *rldp.Query,
) error {
	pushed, pushUpload := query.Data.(quicPushRequest)
	if pushUpload {
		query.Data = pushed.Request
		if pushed.idle != nil {
			defer pushed.idle.timer.Stop()
		}
	}
	switch req := query.Data.(type) {
	case Request:
		transport := "rldp2"
		if _, ok := client.(*quicClient); ok {
			transport = "quic"
		}
		zerologlog.Debug().Str("transport", transport).Str("method", req.Method).Msg("Received TON HTTP request")
		if req.Method == http.MethodConnect {
			return s.handleConnect(lease, client, transferId, query, req, adnlId, pushUpload)
		}
		uri, err := url.Parse(req.URL)
		if err != nil {
			Logger("bad TON HTTP request: failed to parse url", req.URL, err)
			return sendHTTPErrorResponse(client, query, transferId, req.Version, http.StatusBadRequest)
		}
		uri.Scheme = "http"

		headers, host, contentLen, err := parseRequestHeaders(req.Headers)
		if err != nil {
			Logger("bad TON HTTP request:", err)
			return sendHTTPErrorResponse(client, query, transferId, req.Version, http.StatusBadRequest)
		}
		if host != "" {
			uri.Host = host
		}
		headers.Set("X-Adnl-Ip", netAddr.IP.String())
		headers.Set("X-Adnl-Id", adnlId)

		var reqBody io.ReadCloser
		hasBody := len(headers["Content-Length"]) > 0 || len(headers["Transfer-Encoding"]) > 0
		if pushUpload && hasBody {
			upload, closeUpload, err := client.(*quicClient).registerUpload(pushed.idle.ctx, req.ID, pushed.idle)
			if err != nil {
				return err
			}
			defer closeUpload()
			reqBody = upload
		} else if hasBody {
			ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
			defer cancel()
			body := newDataStreamer()
			reqBody = body
			go func() {
				if fetchErr := s.fetchPayload(ctx, req.ID, client, body); fetchErr != nil {
					_ = body.Close()
					return
				}
				body.Finish()
			}()
		} else {
			reqBody = http.NoBody
		}

		httpReq := &http.Request{
			Method:        req.Method,
			URL:           uri,
			Proto:         req.Version,
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        headers,
			Body:          reqBody,
			ContentLength: contentLen,
			Host:          uri.Host,
			RemoteAddr:    netAddr.IP.String(),
			RequestURI:    uri.RequestURI(),
		}

		stream := newDataStreamer()

		wb := &writerBuff{
			head:        req.Method == http.MethodHead,
			upload:      pushed.idle,
			client:      client,
			server:      s,
			stream:      stream,
			maxAnswerSz: query.MaxAnswerSize,
			timeout:     query.Timeout,
			queryId:     query.ID,
			requestId:   req.ID,
			peerID:      adnlId,
			transferId:  transferId,
			lease:       lease,
		}

		w := &respWriter{
			writer:  bufio.NewWriterSize(wb, _ChunkSize),
			wb:      wb,
			headers: map[string][]string{},
		}
		wb.resp = w
		completed := false
		defer func() {
			if !completed {
				wb.abortResponse()
			}
		}()

		s.handler.ServeHTTP(w, httpReq)
		wb.handled = true
		if w.err != nil {
			return fmt.Errorf("failed to flush response for `%s`: %w", uri, w.err)
		}
		// flush write buffer, to commit data
		err = w.writer.Flush()
		if err != nil {
			return fmt.Errorf("failed to flush response buffer for `%s`: %w", uri, err)
		}

		// if no data was committed - it will send empty response
		err = wb.flush(nil, false)
		if err != nil {
			return fmt.Errorf("failed to flush response for `%s`: %w", uri, err)
		}
		stream.Finish()
		completed = true
	case GetNextPayloadPart:
		if continuation != nil && continuation.replay != nil {
			result := continuation.replay
			if result.ready != nil {
				timer := time.NewTimer(s.Timeout)
				defer timer.Stop()
			wait:
				for {
					select {
					case <-result.ready:
						break wait
					case <-timer.C:
						if !result.upload.extend(timer) {
							return context.DeadlineExceeded
						}
					case <-s.closer:
						return ErrServerStopped
					}
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
			defer cancel()
			if result.part == nil {
				return errors.New("response part could not be read")
			}
			return client.SendAnswer(ctx, query.MaxAnswerSize, query.Timeout, query.ID, transferId, result.part)
		}
		requestKey := payloadKey(adnlId, req.ID)
		var stream *payloadStream
		if continuation != nil {
			stream = continuation.stream
		} else {
			stream = s.activeRequests.getAndRefresh(requestKey, time.Now().Add(s.Timeout))
		}

		if stream == nil {
			return fmt.Errorf("unknown request id %s", requestKey)
		}

		part, err := handleGetPart(req, stream)
		if err != nil {
			if stream.onResponseEOF != nil {
				s.activeRequests.deleteIfSame(requestKey, stream)
				stream.finish()
			}
			return fmt.Errorf("handle part err: %w", err)
		}

		if continuation != nil && continuation.producing != nil {
			s.activeRequests.rememberPart(requestKey, req, stream, part, s.Timeout)
			continuation.producing.part = part
		}
		ctx, cancel := context.WithTimeout(context.Background(), s.Timeout)
		if continuation != nil {
			// The next part can arrive as soon as SendAnswer publishes this one.
			// The worker's deferred release must not clear that newer admission.
			continuation.release()
		}
		if peer, ok := client.(*quicClient); ok && part.IsLast && stream.lease != nil {
			peer.retainFinalWrite(query.ID, stream.lease)
		}
		err = client.SendAnswer(ctx, query.MaxAnswerSize, query.Timeout, query.ID, transferId, part)
		cancel()
		if err != nil {
			if !stream.resumable || part.IsLast {
				s.activeRequests.deleteIfSame(requestKey, stream)
				stream.finish()
			}
			return fmt.Errorf("failed to send answer: %w", err)
		}

		if part.IsLast {
			if stream.onResponseEOF != nil {
				stream.onResponseEOF()
			} else {
				s.activeRequests.deleteIfSame(requestKey, stream)
				stream.finish()
			}
		}
	}
	return nil
}

func (s *Server) fetchPayload(ctx context.Context, requestID []byte, client RLDP, w io.Writer) error {
	var seqno int32 = 0
	last := false
	for !last {
		var part PayloadPart
		err := client.DoQuery(ctx, _RLDPMaxAnswerSize, GetNextPayloadPart{
			ID:           requestID,
			Seqno:        seqno,
			MaxChunkSize: _ChunkSize,
		}, &part)
		if err != nil {
			return err
		}

		last = part.IsLast
		if len(part.Data) > 0 {
			if _, err = w.Write(part.Data); err != nil {
				return err
			}
		}

		seqno++
	}
	return nil
}

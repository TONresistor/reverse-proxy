package rldphttp

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

type writerBuff struct {
	head   bool
	upload *uploadIdle
	client RLDP

	server *Server
	stream *dataStreamer

	resp *respWriter

	headerSent bool
	handled    bool

	maxAnswerSz uint64
	timeout     uint32
	queryId     []byte
	requestId   []byte
	peerID      string
	transferId  []byte
	lease       *requestLease
	registered  *payloadStream

	flushReaderPendingBytes int64
	mx                      sync.Mutex
}

type respWriter struct {
	writer     *bufio.Writer
	wb         *writerBuff
	statusCode int
	headers    http.Header
	err        error
}

func (r *respWriter) Header() http.Header {
	return r.headers
}

func (r *respWriter) Write(bytes []byte) (int, error) {
	if r.wb.head {
		return len(bytes), nil
	}
	return r.writer.Write(bytes)
}

func (r *respWriter) WriteHeader(statusCode int) {
	r.statusCode = statusCode
}

func (r *respWriter) Flush() {
	if err := r.writer.Flush(); err != nil {
		r.err = err
		return
	}
	if err := r.wb.flushReader(); err != nil {
		r.err = err
		return
	}
	if err := r.wb.flush(nil, true); err != nil {
		r.err = err
	}
}

func (w *writerBuff) Write(bytes []byte) (n int, err error) {
	if len(bytes) == 0 {
		return 0, nil
	}

	w.mx.Lock()
	defer w.mx.Unlock()

	if err := w.flush(bytes, false); err != nil {
		return 0, err
	}

	n, err = w.stream.Write(bytes)
	if n > 0 {
		w.flushReaderPendingBytes += int64(n)
	}
	return n, err
}

func (w *writerBuff) flushReader() error {
	w.mx.Lock()
	defer w.mx.Unlock()

	if w.flushReaderPendingBytes == 0 {
		return nil
	}
	pending := w.flushReaderPendingBytes
	w.flushReaderPendingBytes = 0
	if pending%_ChunkSize == 0 {
		return nil
	}
	return w.stream.FlushReader()
}

func (w *writerBuff) abortResponse() {
	if w.registered != nil {
		w.server.activeRequests.deleteIfSame(payloadKey(w.peerID, w.requestId), w.registered)
		w.registered.finish()
		return
	}
	_ = w.stream.Close()
}

func (w *writerBuff) flush(payload []byte, forcePayload bool) error {
	if w.headerSent {
		return nil
	}
	w.headerSent = true
	// HEAD carries the representation length supplied by the origin, even
	// when the handler flushes headers before it returns.
	hasPayload := !w.head && (forcePayload || len(payload) > 0)

	if !w.head && w.handled {
		// if it is first and last write - we can define content length
		if !hasPayload && w.resp.headers.Get("Content-Length") == "" {
			w.resp.headers.Set("Content-Length", "0")
		} else if !strings.Contains(strings.ToLower(w.resp.headers.Get("Transfer-Encoding")), "chunked") {
			w.resp.headers.Set("Content-Length", fmt.Sprint(len(payload)))
		}
	} else if !w.head {
		if w.resp.headers.Get("Content-Length") == "" && w.resp.headers.Get("Transfer-Encoding") == "" {
			// if it is not last write (flush inside handler), we use chunked transfer
			w.resp.headers.Set("Transfer-Encoding", "chunked")
		}
	}

	if w.resp.statusCode <= 0 {
		w.resp.statusCode = 200
	}

	var headers []Header
	for k, v := range w.resp.headers {
		for _, hdr := range v {
			headers = append(headers, Header{
				Name:  k,
				Value: hdr,
			})
		}
	}

	var registeredStream *payloadStream
	requestKey := payloadKey(w.peerID, w.requestId)
	if hasPayload {
		_, resumable := w.client.(*quicClient)
		candidate := &payloadStream{
			resumable: resumable,
			upload:    w.upload,
			Data:      w.stream,
			ValidTill: time.Now().Add(w.server.Timeout),
		}
		if err := w.server.registerPayloadStream(requestKey, candidate, w.lease); err != nil {
			_ = w.stream.Close()
			return fmt.Errorf("failed to register response stream: %w", err)
		}
		registeredStream = candidate
		w.registered = candidate
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	err := w.client.SendAnswer(ctx, w.maxAnswerSz, w.timeout, w.queryId, w.transferId, Response{
		Version:    "HTTP/1.1",
		StatusCode: int32(w.resp.statusCode),
		Reason:     http.StatusText(w.resp.statusCode),
		Headers:    headers,
		NoPayload:  !hasPayload,
	})
	cancel()
	if err != nil {
		if registeredStream != nil {
			w.server.activeRequests.deleteIfSame(requestKey, registeredStream)
			registeredStream.finish()
		} else {
			_ = w.stream.Close()
		}
		return fmt.Errorf("failed to send response for %s query: %w", hex.EncodeToString(w.queryId), err)
	}

	return nil
}

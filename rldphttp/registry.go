package rldphttp

import (
	"sync"
	"time"
)

type activeRequestRegistry struct {
	cache   replayCache
	replies chan struct{} // bound concurrent sends from the replay cache
	shards  [activeRequestShardCount]activeRequestShard
}

type activeRequestShard struct {
	mx      sync.RWMutex
	streams map[string]*payloadStream
}

func newActiveRequestRegistry() *activeRequestRegistry {
	registry := &activeRequestRegistry{replies: make(chan struct{}, 32)}
	for i := range registry.shards {
		registry.shards[i].streams = map[string]*payloadStream{}
	}
	return registry
}

func (r *activeRequestRegistry) shard(key string) *activeRequestShard {
	var hash uint32 = 2166136261
	for i := 0; i < len(key); i++ {
		hash ^= uint32(key[i])
		hash *= 16777619
	}
	return &r.shards[hash%activeRequestShardCount]
}

func (r *activeRequestRegistry) store(key string, stream *payloadStream) *payloadStream {
	shard := r.shard(key)
	shard.mx.Lock()
	r.cache.forget(key)
	previous := shard.streams[key]
	shard.streams[key] = stream
	shard.mx.Unlock()
	return previous
}

func (r *activeRequestRegistry) getAndRefresh(key string, validTill time.Time) *payloadStream {
	shard := r.shard(key)
	shard.mx.Lock()
	stream := shard.streams[key]
	if stream != nil {
		stream.ValidTill = validTill
	}
	shard.mx.Unlock()
	return stream
}

func (r *activeRequestRegistry) refreshIfSame(key string, expected *payloadStream, validTill time.Time) bool {
	shard := r.shard(key)
	shard.mx.Lock()
	defer shard.mx.Unlock()
	if expected == nil || shard.streams[key] != expected || expected.finished.Load() {
		return false
	}
	if validTill.After(expected.ValidTill) {
		expected.ValidTill = validTill
	}
	return true
}

func (r *activeRequestRegistry) claimContinuation(key string, validTill time.Time, req GetNextPayloadPart) (*payloadContinuation, bool) {
	sh := r.shard(key)
	sh.mx.Lock()
	defer sh.mx.Unlock()
	stream := sh.streams[key]
	var replay *partResult
	var pending *payloadContinuation
	if stream != nil {
		pending = stream.pending.Load()
	}
	if pending != nil {
		if pending.producing == nil || pending.seq != req.Seqno || pending.size != req.MaxChunkSize {
			return nil, true
		}
		replay = pending.producing
	} else if part := r.cache.find(key, req, time.Now()); part != nil {
		replay = &partResult{part: part}
	}
	if replay != nil {
		select {
		case r.replies <- struct{}{}:
			return &payloadContinuation{replay: replay}, true
		default:
			return nil, true
		}
	}
	if stream == nil {
		return nil, false
	}
	claim := &payloadContinuation{stream: stream, seq: req.Seqno, size: req.MaxChunkSize}
	if stream.resumable {
		claim.producing = &partResult{upload: stream.upload, ready: make(chan struct{})}
	}
	stream.pending.Store(claim)
	stream.ValidTill = validTill
	return claim, true
}

func (r *activeRequestRegistry) get(key string) *payloadStream {
	shard := r.shard(key)
	shard.mx.RLock()
	stream := shard.streams[key]
	shard.mx.RUnlock()
	return stream
}

func (r *activeRequestRegistry) deleteIfSame(key string, expected *payloadStream) bool {
	shard := r.shard(key)
	shard.mx.Lock()
	defer shard.mx.Unlock()

	if shard.streams[key] != expected {
		return false
	}
	delete(shard.streams, key)
	return true
}

func (r *activeRequestRegistry) expired(now time.Time) []*payloadStream {
	r.cache.expire(now)
	var expired []*payloadStream
	for i := range r.shards {
		shard := &r.shards[i]
		shard.mx.Lock()
		for key, stream := range shard.streams {
			if stream.ValidTill.Before(now) && (stream.upload == nil || !stream.upload.deadline().After(now)) {
				delete(shard.streams, key)
				expired = append(expired, stream)
			}
		}
		shard.mx.Unlock()
	}
	return expired
}

func (r *activeRequestRegistry) drain() []*payloadStream {
	var streams []*payloadStream
	for i := range r.shards {
		shard := &r.shards[i]
		shard.mx.Lock()
		for key, stream := range shard.streams {
			delete(shard.streams, key)
			streams = append(streams, stream)
		}
		shard.mx.Unlock()
	}
	r.cache.mu.Lock()
	r.cache.byKey = nil
	r.cache.order.Init()
	r.cache.used = 0
	r.cache.mu.Unlock()
	return streams
}

func (r *activeRequestRegistry) len() int {
	total := 0
	for i := range r.shards {
		shard := &r.shards[i]
		shard.mx.RLock()
		total += len(shard.streams)
		shard.mx.RUnlock()
	}
	return total
}

func (s *Server) registerPayloadStream(
	key string,
	stream *payloadStream,
	lease *requestLease,
) error {
	s.mx.RLock()
	if s.closed {
		s.mx.RUnlock()
		return ErrServerStopped
	}
	if lease != nil {
		lease.retainForResponse()
		stream.lease = lease
	}
	previous := s.activeRequests.store(key, stream)
	s.mx.RUnlock()

	if previous != nil {
		previous.finish()
	}
	return nil
}

package rldphttp

import (
	"container/list"
	"encoding/hex"
	"sync"
	"time"
)

// A request ID belongs to the authenticated ADNL identity, across transports.
func payloadKey(peer string, id []byte) string { return peer + ":" + hex.EncodeToString(id) }

type savedPart struct {
	key       string
	seq, size int32
	until     time.Time
	part      *PayloadPart
}

// Share the original 64 MiB / 1024 part budget across all streams. A
// single full-sized QUIC part must not monopolize its registry shard.
// Always acquire the stream shard before the cache, never the reverse.
const (
	replayBytes   = 64 << 20
	replayEntries = 1024
)

type replayCache struct {
	mu    sync.Mutex
	order list.List // oldest first
	byKey map[string]*list.Element
	used  int
}

func (c *replayCache) remove(e *list.Element) {
	p := c.order.Remove(e).(savedPart)
	delete(c.byKey, p.key)
	c.used -= len(p.part.Data)
}

func (c *replayCache) forget(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.byKey[key]; e != nil {
		c.remove(e)
	}
}

func (c *replayCache) expire(now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.byKey {
		if !now.Before(e.Value.(savedPart).until) {
			c.remove(e)
		}
	}
}

func (c *replayCache) find(key string, req GetNextPayloadPart, now time.Time) *PayloadPart {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.byKey[key]; e != nil {
		p := e.Value.(savedPart)
		if p.seq == req.Seqno && p.size == req.MaxChunkSize && now.Before(p.until) {
			return p.part
		}
	}
	return nil
}

// Store before making the answer visible on the wire. Reading consumes the
// origin stream even if the sending peer never receives the answer.
func (r *activeRequestRegistry) rememberPart(key string, req GetNextPayloadPart, stream *payloadStream, part *PayloadPart, ttl time.Duration) {
	if len(part.Data) < cap(part.Data) {
		data := make([]byte, len(part.Data))
		copy(data, part.Data)
		part.Data = data
	}
	sh := r.shard(key)
	sh.mx.Lock()
	defer sh.mx.Unlock()
	if sh.streams[key] != stream {
		return
	}
	c := &r.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.byKey[key]; e != nil {
		c.remove(e)
	}
	if len(part.Data) > replayBytes {
		return
	}
	for c.order.Len() >= replayEntries || c.used+len(part.Data) > replayBytes {
		c.remove(c.order.Front())
	}
	if c.byKey == nil {
		c.byKey = make(map[string]*list.Element)
	}
	c.byKey[key] = c.order.PushBack(savedPart{key, req.Seqno, req.MaxChunkSize, time.Now().Add(min(ttl, 30*time.Second)), part})
	c.used += len(part.Data)
}

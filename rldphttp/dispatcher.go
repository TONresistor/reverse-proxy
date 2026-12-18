package rldphttp

import (
	"sync"
	"time"
)

type requestDispatcher struct {
	mx          sync.Mutex
	active      int
	limit       int
	stopped     bool
	drained     chan struct{}
	lastRelease time.Time
}

type requestLease struct {
	dispatcher *requestDispatcher
	mx         sync.Mutex
	references int
}

func newRequestDispatcher(limit int) *requestDispatcher {
	return &requestDispatcher{limit: limit}
}

func (d *requestDispatcher) acquire() error {
	d.mx.Lock()
	defer d.mx.Unlock()

	if d.stopped || d.drained != nil {
		return ErrServerStopped
	}
	if d.active >= d.limit {
		return ErrTooManyConcurrentRequests
	}
	d.active++
	return nil
}

func (d *requestDispatcher) checkRunning() error {
	d.mx.Lock()
	defer d.mx.Unlock()

	if d.stopped {
		return ErrServerStopped
	}
	return nil
}

func (d *requestDispatcher) release() {
	d.mx.Lock()
	d.active--
	if d.active == 0 {
		d.lastRelease = time.Now()
		if d.drained != nil {
			close(d.drained)
		}
	}
	d.mx.Unlock()
}

// Stop admitting new requests while allowing payload continuations to
// finish the requests that already hold a lease.
func (d *requestDispatcher) drain() <-chan struct{} {
	d.mx.Lock()
	defer d.mx.Unlock()
	if d.drained == nil {
		d.drained = make(chan struct{})
		if d.active == 0 {
			close(d.drained)
		}
	}
	return d.drained
}

func (d *requestDispatcher) stop() {
	d.mx.Lock()
	d.stopped = true
	d.mx.Unlock()
}

func newRequestLease(dispatcher *requestDispatcher) *requestLease {
	return &requestLease{
		dispatcher: dispatcher,
		references: 1,
	}
}

func (l *requestLease) retainForResponse() bool {
	l.mx.Lock()
	defer l.mx.Unlock()
	if l.references == 0 {
		return false
	}
	l.references++
	return true
}

func (l *requestLease) release() {
	l.mx.Lock()
	l.references--
	releaseDispatcher := l.references == 0
	l.mx.Unlock()

	if releaseDispatcher {
		l.dispatcher.release()
	}
}

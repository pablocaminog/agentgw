package upstreamauth

import (
	"context"
	"crypto/sha256"
	"net/http"
	"sync"
	"time"
)

var cloudHTTP = &http.Client{
	Timeout:       10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// Each provider has its own cache. Keep the exchanged credentials, not the
// caller's assertion or an SDK token source that captures the caller's context.
type cloudCache[T any] struct {
	fromHeader bool
	mu         sync.Mutex
	entries    map[[sha256.Size]byte]*cloudEntry[T]
}

type cloudEntry[T any] struct {
	ready   chan struct{}
	refresh time.Time
	value   T
	err     error
}

func (c *cloudCache[T]) get(ctx context.Context, assertion string, fetch func(context.Context, string) (T, time.Time, error)) (T, error) {
	key := sha256.Sum256([]byte(assertion))
	c.mu.Lock()
	if e := c.entries[key]; e != nil {
		if e.ready != nil {
			ready := e.ready
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				var zero T
				return zero, ctx.Err()
			case <-ready:
				return e.value, e.err
			}
		}
		if time.Now().Before(e.refresh) {
			c.mu.Unlock()
			return e.value, nil
		}
		delete(c.entries, key)
	}
	if c.entries == nil {
		c.entries = make(map[[sha256.Size]byte]*cloudEntry[T])
	}
	// Header-sourced assertions can have unbounded cardinality. Evict a
	// completed exchange at capacity; never displace an in-flight request.
	const capacity = 256
	if len(c.entries) >= capacity {
		for k, e := range c.entries {
			if e.ready == nil {
				delete(c.entries, k)
				break
			}
		}
	}
	if len(c.entries) >= capacity {
		c.mu.Unlock()
		value, _, err := fetch(ctx, assertion)
		return value, err
	}
	e := &cloudEntry[T]{ready: make(chan struct{})}
	c.entries[key] = e
	c.mu.Unlock()

	value, expiry, err := fetch(ctx, assertion)
	if c.fromHeader && err == nil {
		// An STS session can outlive the caller's authority to present its JWT.
		if deadline := time.Now().Add(assertionLifetime(assertion)); deadline.Before(expiry) {
			expiry = deadline
		}
	}
	c.mu.Lock()
	e.value, e.err, e.refresh = value, err, expiry.Add(-time.Minute)
	if err != nil || !time.Now().Before(e.refresh) {
		delete(c.entries, key)
	}
	close(e.ready)
	e.ready = nil
	c.mu.Unlock()
	return value, err
}

// Package cache provides immutable, expiring entries shared by the data planes.
package cache

import (
	"bytes"
	"container/list"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

type CacheStore interface {
	Get(context.Context, string) ([]byte, bool)
	Set(context.Context, string, []byte, time.Duration) error
}

// Key uses JSON framing so strings, argument lists and sorted object fields have
// unambiguous boundaries. A non-JSON request is never cacheable.
func Key(parts ...any) string {
	h := sha256.New()
	if err := json.NewEncoder(h).Encode(parts); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

type entry struct {
	key     string
	data    []byte
	expires int64
}
type Cache struct {
	db        *sql.DB
	size      int
	mu        sync.Mutex
	recent    list.List
	hot       map[string]*list.Element
	now       func() time.Time
	nextPrune time.Time
}

func New(db *sql.DB, size int) *Cache {
	return &Cache{db: db, size: size, hot: make(map[string]*list.Element), now: time.Now}
}
func (c *Cache) remember(v entry) {
	if c.size <= 0 {
		return
	}
	if old := c.hot[v.key]; old != nil {
		old.Value = v
		c.recent.MoveToFront(old)
		return
	}
	c.hot[v.key] = c.recent.PushFront(v)
	if c.recent.Len() > c.size {
		e := c.recent.Back()
		delete(c.hot, e.Value.(entry).key)
		c.recent.Remove(e)
	}
}
func (c *Cache) Get(ctx context.Context, key string) ([]byte, bool) {
	if key == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UnixNano()
	if e := c.hot[key]; e != nil {
		v := e.Value.(entry)
		if v.expires > now {
			c.recent.MoveToFront(e)
			return bytes.Clone(v.data), true
		}
		delete(c.hot, key)
		c.recent.Remove(e)
	}
	if c.db == nil {
		return nil, false
	}
	v := entry{key: key}
	err := c.db.QueryRowContext(ctx, "SELECT response,expires_at FROM response_cache WHERE key=? AND expires_at>?", key, now).Scan(&v.data, &v.expires)
	if err != nil {
		return nil, false
	}
	if c.size == 0 {
		return v.data, true
	}
	c.remember(v)
	return bytes.Clone(v.data), true
}
func (c *Cache) Set(ctx context.Context, key string, data []byte, ttl time.Duration) error {
	if ttl <= 0 || key == "" {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	expiry := now.Add(ttl).UnixNano()
	if c.db != nil {
		if !now.Before(c.nextPrune) {
			if _, err := c.db.ExecContext(ctx, "DELETE FROM response_cache WHERE expires_at<=?", now.UnixNano()); err != nil {
				return err
			}
			c.nextPrune = now.Add(time.Minute)
		}
		if _, err := c.db.ExecContext(ctx, "INSERT OR REPLACE INTO response_cache(key,response,expires_at) VALUES(?,?,?)", key, data, expiry); err != nil {
			return err
		}
	}
	if c.size > 0 {
		c.remember(entry{key, bytes.Clone(data), expiry})
	}
	return nil
}

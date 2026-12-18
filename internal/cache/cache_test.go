package cache

import (
	"github.com/pablocaminog/agentgw/internal/storage/sqlite"
	"testing"
	"time"
)

func TestCache(t *testing.T) {
	db, err := sqlite.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Now()
	c := New(db, 1)
	c.now = func() time.Time { return now }
	ctx := t.Context()
	k := Key("ai", map[string]int{"a": 1, "b": 2})
	if k != Key("ai", map[string]int{"b": 2, "a": 1}) || k == Key("mcp", map[string]int{"a": 1, "b": 2}) {
		t.Fatal("bad key framing")
	}
	input := []byte("first")
	if err := c.Set(ctx, k, input, time.Minute); err != nil {
		t.Fatal(err)
	}
	input[0] = '!'
	v, ok := c.Get(ctx, k)
	if !ok || string(v) != "first" {
		t.Fatal("write alias")
	}
	v[0] = '!'
	v, _ = c.Get(ctx, k)
	if string(v) != "first" {
		t.Fatal("read alias")
	}
	if err := c.Set(ctx, "other", []byte("two"), time.Second); err != nil {
		t.Fatal(err)
	}
	if c.hot[k] != nil {
		t.Fatal("not evicted")
	}
	v, ok = c.Get(ctx, k)
	if !ok || string(v) != "first" {
		t.Fatal("persistent miss")
	}
	now = now.Add(time.Minute)
	for _, key := range []string{k, "other"} {
		if _, ok = c.Get(ctx, key); ok {
			t.Fatal("stale", key)
		}
	}
}

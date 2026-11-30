// Package cache is a small in-memory TTL map.
// User lookups live here and nowhere else.
package cache

import (
	"sync"
	"time"
)

type entry[T any] struct {
	value   T
	expires time.Time
}

// TTL stores values until they expire. It is safe for concurrent use.
type TTL[T any] struct {
	mu    sync.Mutex
	items map[string]entry[T]
	max   int
	now   func() time.Time
}

func New[T any](max int) *TTL[T] {
	if max < 1 {
		max = 1
	}
	return &TTL[T]{items: map[string]entry[T]{}, max: max, now: time.Now}
}

func (c *TTL[T]) Get(key string) (T, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var zero T
	e, ok := c.items[key]
	if !ok {
		return zero, false
	}
	if !c.now().Before(e.expires) {
		delete(c.items, key)
		return zero, false
	}
	return e.value, true
}

func (c *TTL[T]) Set(key string, value T, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.items) >= c.max {
		// Drop whatever the map yields first. This is a cap, not an LRU.
		for k := range c.items {
			delete(c.items, k)
			break
		}
	}
	c.items[key] = entry[T]{value: value, expires: c.now().Add(ttl)}
}

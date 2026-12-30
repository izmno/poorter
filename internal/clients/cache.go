package clients

import (
	"container/list"
	"sync"
	"time"
)

const (
	minCacheLifetime = 5 * time.Minute
	maxCacheLifetime = time.Hour
	maxCacheEntries  = 1000
	maxStaleLifetime = 24 * time.Hour
)

type cacheEntry struct {
	key       string
	client    Client
	fetchedAt time.Time
	expiresAt time.Time
}

type documentCache struct {
	mu    sync.Mutex
	items map[string]*list.Element
	order *list.List
	limit int
}

func newDocumentCache(limit int) *documentCache {
	if limit <= 0 || limit > maxCacheEntries {
		limit = maxCacheEntries
	}
	return &documentCache{
		items: make(map[string]*list.Element),
		order: list.New(),
		limit: limit,
	}
}

func (c *documentCache) get(key string) (cacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	elem, ok := c.items[key]
	if !ok {
		return cacheEntry{}, false
	}
	c.order.MoveToFront(elem)
	entry := elem.Value.(*cacheEntry)
	return *entry, true
}

func (c *documentCache) put(entry cacheEntry) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if elem, ok := c.items[entry.key]; ok {
		c.order.MoveToFront(elem)
		stored := elem.Value.(*cacheEntry)
		*stored = entry
		stored.client = cloneClient(entry.client)
		return
	}
	copied := entry
	copied.client = cloneClient(entry.client)
	elem := c.order.PushFront(&copied)
	c.items[entry.key] = elem
	for c.order.Len() > c.limit {
		c.dropOldest()
	}
}

func (c *documentCache) dropOldest() {
	elem := c.order.Back()
	if elem == nil {
		return
	}
	c.order.Remove(elem)
	entry := elem.Value.(*cacheEntry)
	delete(c.items, entry.key)
}

func (c *documentCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

func cacheLifetime(hasMaxAge bool, seconds int) time.Duration {
	lifetime := minCacheLifetime
	if hasMaxAge {
		if seconds < 0 {
			seconds = 0
		}
		lifetime = time.Duration(seconds) * time.Second
	}
	if lifetime < minCacheLifetime {
		lifetime = minCacheLifetime
	}
	if lifetime > maxCacheLifetime {
		lifetime = maxCacheLifetime
	}
	return lifetime
}

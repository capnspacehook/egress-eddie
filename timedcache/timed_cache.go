package timedcache

import (
	"sync"
	"time"

	"go.uber.org/zap"
)

// TimedCache is a concurrency-safe timed cache.
type TimedCache[K comparable, V any] struct {
	mtx    sync.RWMutex
	logger *zap.Logger

	cache map[K]*timedValue[V]
}

// timedValue stores the deadline for eviction of a value of a key
// stored in a TimedCache.
type timedValue[V any] struct {
	deadline time.Time
	timer    *time.Timer

	value V
}

// New creates a new timed cache.
func New[K comparable, V any](logger *zap.Logger) *TimedCache[K, V] {
	var t TimedCache[K, V]

	t.logger = logger
	t.cache = make(map[K]*timedValue[V])

	return &t
}

// Add adds a key to the cache with a ttl. The value associated with
// the key will be the zero value of the V's type. If the key already
// exists the ttl will be updated.
func (t *TimedCache[K, V]) Add(key K, ttl time.Duration) {
	var zero V
	t.add(key, zero, ttl)
}

// AddValue adds a key and value to the cache with a ttl. If the key
// already exists the existing value will be left untouched but the ttl
// will be updated.
func (t *TimedCache[K, V]) AddValue(key K, value V, ttl time.Duration) {
	t.add(key, value, ttl)
}

func (t *TimedCache[K, V]) add(key K, value V, ttl time.Duration) {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	ct, ok := t.cache[key]
	if !ok {
		t.create(key, value, ttl)
		return
	}

	t.updateDeadline(ct, key, ttl)
}

func (t *TimedCache[K, V]) create(key K, value V, ttl time.Duration) {
	t.logger.Debug("creating entry", zap.Any("key", key))

	t.cache[key] = &timedValue[V]{
		deadline: time.Now().Add(ttl),
		timer: time.AfterFunc(ttl, func() {
			t.expire(key)
		}),
		value: value,
	}
}

func (t *TimedCache[K, V]) updateDeadline(ct *timedValue[V], key K, ttl time.Duration) {
	t.logger.Debug("updating deadline", zap.Any("key", key))

	ct.deadline = time.Now().Add(ttl)
	ct.timer.Reset(ttl)
}

func (t *TimedCache[K, V]) expire(key K) {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	ct, ok := t.cache[key]
	if !ok {
		return
	}
	// if the deadline hasn't been reached yet (it was updated
	// and/or is stale), reset the timer and continue waiting
	if remaining := time.Until(ct.deadline); remaining > 0 {
		ct.timer.Reset(remaining)
		return
	}

	t.logger.Debug("deleting expired entry", zap.Any("key", key))
	delete(t.cache, key)
}

func (t *TimedCache[K, V]) Exists(key K) bool {
	t.mtx.RLock()
	defer t.mtx.RUnlock()

	_, ok := t.cache[key]

	return ok
}

func (t *TimedCache[K, V]) Lookup(key K) (V, bool) {
	t.mtx.RLock()
	defer t.mtx.RUnlock()

	var zero V
	ct, ok := t.cache[key]
	if !ok {
		return zero, false
	}

	return ct.value, ok
}

// Len returns the number of keys currently in the cache.
func (t *TimedCache[K, V]) Len() int {
	t.mtx.RLock()
	defer t.mtx.RUnlock()

	return len(t.cache)
}

// Remove deletes a key from the cache.
func (t *TimedCache[K, V]) Remove(key K) {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	ct, ok := t.cache[key]
	if !ok {
		return
	}

	t.remove(ct, key)
}

func (t *TimedCache[K, V]) remove(ct *timedValue[V], key K) {
	t.logger.Debug("deleting entry", zap.Any("key", key))

	ct.timer.Stop()
	delete(t.cache, key)
}

// Clear stops all goroutines waiting on key deadlines and removes all
// entries from the cache.
func (t *TimedCache[K, V]) Clear() {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	t.stop()
	clear(t.cache)
}

// Stop stops all goroutines waiting on key deadlines. Keys are not
// removed from the cache.
func (t *TimedCache[K, V]) Stop() {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	t.stop()
}

func (t *TimedCache[K, V]) stop() {
	for _, ct := range t.cache {
		ct.timer.Stop()
	}
}

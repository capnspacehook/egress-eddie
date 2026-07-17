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

// Upsert adds a key to the cache with a ttl if it doesn't exist.
// If key does exist, f is called with the existing value. The value at
// key is updated to be the result of f and the ttl is updated if f
// returns true. True is returned if an entry was created.
func (t *TimedCache[K, V]) Upsert(key K, value V, ttl time.Duration, f func(existing V) (_ V, wantTTLUpdate bool)) bool {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	ct, ok := t.cache[key]
	if !ok {
		t.create(key, value, ttl)
		return true
	}

	v, wantTTLUpdate := f(ct.value)
	t.logger.Debug("upserting value", zap.Any("key", key))
	ct.value = v

	if wantTTLUpdate {
		t.updateDeadline(ct, key, ttl)
	}

	return false
}

// UpdateFunc calls f with the existing value associated with the key
// if it exists; the value that f returns will replace the existing
// value. Unlike [Add], [AddValue], and [Upsert], the ttl of an existing
// entry will never be updated. If f returns true the entry will be
// removed if it exists. True is returned if the entry existed.
func (t *TimedCache[K, V]) UpdateFunc(key K, f func(existing V) (_ V, wantRemove bool)) bool {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	ct, exists := t.cache[key]
	if !exists {
		return false
	}

	v, wantRemove := f(ct.value)
	if wantRemove {
		t.remove(ct, key)
		return true
	}

	t.logger.Debug("updating value", zap.Any("key", key))
	ct.value = v

	return true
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

// Stop kills all goroutines waiting on key deadlines. Keys are not
// removed from the cache.
func (t *TimedCache[K, V]) Stop() {
	t.mtx.Lock()
	defer t.mtx.Unlock()

	for _, ct := range t.cache {
		ct.timer.Stop()
	}
}

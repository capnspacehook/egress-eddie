package timedcache

import (
	"maps"
	"math"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/matryer/is"
	"go.uber.org/zap"
	"pgregory.net/rapid"
)

// TestTimedCacheDeadlock tests that a deadlock does not occur when
// an entry is added and removed at the same time.
func TestTimedCacheDeadlock(t *testing.T) {
	t.Parallel()

	tc := New[int, struct{}](zap.NewNop())
	t.Cleanup(tc.Stop)

	tc.Add(42, time.Second)
	time.Sleep(time.Second)

	tc.Add(42, time.Second)
}

//nolint:tparallel
func TestTimedCache(t *testing.T) {
	t.Parallel()

	is := is.New(t)

	tc := New[int, struct{}](zap.NewNop())
	t.Cleanup(tc.Stop)

	t.Run("timed deletion", func(t *testing.T) {
		is := is.New(t)

		tc.Add(42, 100*time.Millisecond)
		is.True(tc.Exists(42))
		time.Sleep(150 * time.Millisecond)
		is.True(!tc.Exists(42))
	})

	t.Run("changing ttl", func(t *testing.T) {
		is := is.New(t)

		tc.Add(42, 100*time.Second)
		is.True(tc.Exists(42))
		tc.Add(42, 100*time.Millisecond)
		time.Sleep(150 * time.Millisecond)
		is.True(!tc.Exists(42))
	})

	t.Run("removal", func(t *testing.T) {
		is := is.New(t)

		tc.Add(42, 100*time.Millisecond)
		is.True(tc.Exists(42))
		tc.Remove(42)
		is.True(!tc.Exists(42))
	})
}

func TestTimedCacheState(t *testing.T) {
	t.Parallel()

	rapid.Check(t, testTimedCacheState)
}

func FuzzTimedCacheState(f *testing.F) {
	f.Fuzz(rapid.MakeFuzz(testTimedCacheState))
}

type stateEntry struct {
	value   int
	ttl     time.Duration
	created time.Time
}

func testTimedCacheState(t *rapid.T) {
	logger := zap.NewNop()

	rapid.SyncTest(t, func(t *rapid.T) {
		tc := New[int, int](logger)
		t.Cleanup(tc.Stop)

		state := make(map[int]stateEntry)
		t.Repeat(map[string]func(*rapid.T){
			"add entry": func(t *rapid.T) {
				key := rapid.IntRange(0, math.MaxInt).Draw(t, "key")
				secs := rapid.IntRange(1, 100).Draw(t, "ttl")
				ttl := time.Duration(secs) * time.Second

				var value int
				if rapid.Bool().Draw(t, "setValue") {
					value = rapid.Int().Draw(t, "value")
				}

				existingVal, existsPrior := tc.Lookup(key)

				if value != 0 {
					tc.AddValue(key, value, ttl)
				} else {
					tc.Add(key, ttl)
				}
				curVal, ok := tc.Lookup(key)
				if !ok {
					t.Fatal("entry should exist")
				} else if existsPrior && curVal != existingVal {
					t.Logf("existing=%d new=%d", existingVal, curVal)
					t.Fatal("value should not have been updated")
				} else if !existsPrior && value != 0 && curVal != value {
					t.Logf("existing=%d new=%d", existingVal, curVal)
					t.Fatal("value should be zero")
				}

				state[key] = stateEntry{
					value:   curVal,
					ttl:     ttl,
					created: time.Now(),
				}
			},
			"upsert entry": func(t *rapid.T) {
				var existsPrior bool
				var key int
				var existingVal int

				if len(state) != 0 && rapid.Bool().Draw(t, "updateExisting") {
					existsPrior = true
					entries := slices.Sorted(maps.Keys(state))
					key = rapid.SampledFrom(entries).Draw(t, "key")
				} else {
					key = rapid.IntRange(0, math.MaxInt).Draw(t, "key")
					if tc.Exists(key) {
						existsPrior = true
					}
				}

				val := rapid.Int().Draw(t, "value")
				secs := rapid.IntRange(1, 100).Draw(t, "ttl")
				ttl := time.Duration(secs) * time.Second
				wantTTLUpdate := rapid.Bool().Draw(t, "wantTTLUpdate")

				expectedVal := val
				if existsPrior {
					v, ok := tc.Lookup(key)
					if !ok {
						t.Fatal("entry should exist")
					}

					existingVal = v
					expectedVal = existingVal + val
				}

				wasCreated := tc.Upsert(key, val, ttl, func(existing int) (int, bool) {
					return existing + val, wantTTLUpdate
				})
				if wasCreated == existsPrior {
					t.Fatalf("unexpected upsert result: want %t got %t", existsPrior, wasCreated)
				}

				newVal, ok := tc.Lookup(key)
				if !ok {
					t.Fatal("entry should exist after upsert")
				}
				if newVal != expectedVal {
					t.Logf("existing=%d new=%d", existingVal, val)
					t.Fatalf("update value mismatch: want %d got %d", expectedVal, newVal)
				}

				// use the zero value of stateEntry to make building a
				// new value or updating an existing one easier
				s := state[key]
				s.value = newVal
				if wasCreated || wantTTLUpdate {
					s.ttl = ttl
					s.created = time.Now()
				}
				state[key] = s
			},
			"update entry": func(t *rapid.T) {
				var existsPrior bool
				var key int
				var existingVal int

				if len(state) != 0 && rapid.Bool().Draw(t, "updateExisting") {
					existsPrior = true
					entries := slices.Sorted(maps.Keys(state))
					key = rapid.SampledFrom(entries).Draw(t, "key")
				} else {
					key = rapid.IntRange(0, math.MaxInt).Draw(t, "key")
					if tc.Exists(key) {
						existsPrior = true
					}
				}

				val := rapid.Int().Draw(t, "value")
				remove := rapid.Bool().Draw(t, "remove")

				expectedVal := val
				if existsPrior {
					v, ok := tc.Lookup(key)
					if !ok {
						t.Fatal("entry should exist")
					}

					existingVal = v
					expectedVal = existingVal + val
				}

				// the update function must only be called if the entry exists
				var called bool
				exists := tc.UpdateFunc(key, func(existing int) (int, bool) {
					called = true
					return existing + val, remove
				})
				if exists != existsPrior {
					t.Fatalf("unexpected update result: want %t got %t", existsPrior, exists)
				}
				if called != existsPrior {
					t.Fatalf("update function called: want %t got %t", existsPrior, called)
				}

				if !existsPrior {
					if tc.Exists(key) {
						t.Fatal("entry should not have been created")
					}
					return
				}

				newVal, ok := tc.Lookup(key)
				if remove {
					if ok {
						t.Fatal("entry should have been removed")
					}

					delete(state, key)
					t.Log("removed")
					return
				}
				if !ok {
					t.Fatal("entry should exist after update")
				}
				if newVal != expectedVal {
					t.Logf("existing=%d new=%d", existingVal, val)
					t.Fatalf("value mismatch: want %d got %d", expectedVal, newVal)
				}

				// updating an entry must not refresh its ttl, so leave
				// created and ttl as they are
				s, ok := state[key]
				if !ok {
					t.Fatal("entry should exist")
				}
				s.value = newVal
				state[key] = s
			},
			"remove existing entry": func(t *rapid.T) {
				if len(state) == 0 {
					return
				}
				entries := slices.Sorted(maps.Keys(state))
				i := rapid.SampledFrom(entries).Draw(t, "entry")

				tc.Remove(i)
				exists := tc.Exists(i)
				now := time.Now()

				s := state[i]
				deadline := s.created.Add(s.ttl)
				ttlLeft := deadline.Sub(now)

				if exists {
					if now.After(deadline) {
						t.Logf("state=%#v ttlLeft=%s", s, ttlLeft)
						t.Fatal("entry should have been removed due to ttl")
					}
				}

				delete(state, i)
				t.Log("removed")
			},
			"sleep": func(t *rapid.T) {
				secs := rapid.IntRange(1, 100).Draw(t, "secs")
				time.Sleep(time.Second * time.Duration(secs))
			},
			"": func(t *rapid.T) {
				// advance time and wait for expired entries to be removed
				time.Sleep(time.Second)
				synctest.Wait()

				now := time.Now()
				for key, s := range state {
					val, exists := tc.Lookup(key)
					deadline := s.created.Add(s.ttl)

					if !exists && now.Before(deadline) {
						ttlLeft := deadline.Sub(now)
						t.Logf("key=%d state=%#v ttlLeft=%s", key, s, ttlLeft)
						t.Fatal("entry should exist")
					}
					if exists && !now.Before(deadline) {
						ttlLeft := deadline.Sub(now)
						t.Logf("key=%d state=%#v ttlLeft=%s", key, s, ttlLeft)
						t.Fatal("entry should have been removed due to ttl")
					}

					if exists {
						if val != s.value {
							t.Logf("key=%d state=%#v entry=%#v", key, s, tc.cache[key])
							t.Fatal("value should match")
						}
					} else {
						delete(state, key)
					}
				}
			},
		})
	})
}

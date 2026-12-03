package cache

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func bodyEntry(n int) *Entry { return &Entry{Status: 200, Body: []byte(strings.Repeat("x", n))} }

func TestMemoryStorageLRUByBytes(t *testing.T) {
	one := bodyEntry(1000).Size() + 1 // + len("a")
	s := NewMemoryStorage(3 * one).(*memoryStorage)
	s.Set("a", bodyEntry(1000))
	s.Set("b", bodyEntry(1000))
	s.Set("c", bodyEntry(1000))
	if s.Len() != 3 || s.Bytes() != 3*one {
		t.Fatalf("len %d bytes %d, want 3 and %d", s.Len(), s.Bytes(), 3*one)
	}
	if _, ok := s.Get("a"); !ok { // a becomes most recently used
		t.Fatal("a missing")
	}
	s.Set("d", bodyEntry(1000)) // evicts b, the least recently used
	if _, ok := s.Get("b"); ok {
		t.Error("b should have been evicted")
	}
	for _, k := range []string{"a", "c", "d"} {
		if _, ok := s.Get(k); !ok {
			t.Errorf("%s evicted", k)
		}
	}
	if s.Evictions() != 1 {
		t.Errorf("evictions = %d, want 1", s.Evictions())
	}
	// A large entry evicts as many as needed.
	s.Set("big", bodyEntry(2500))
	if s.Len() != 1 {
		t.Errorf("len after big = %d, want 1", s.Len())
	}
	if s.Bytes() > 3*one {
		t.Errorf("over budget: %d", s.Bytes())
	}
	if s.Evictions() != 4 {
		t.Errorf("evictions = %d, want 4", s.Evictions())
	}
}

func TestMemoryStorageReplaceAndDelete(t *testing.T) {
	s := NewMemoryStorage(1 << 20)
	s.Set("k", bodyEntry(100))
	before := s.Bytes()
	s.Set("k", bodyEntry(10))
	if s.Len() != 1 || s.Bytes() >= before {
		t.Errorf("replace: len %d bytes %d (before %d)", s.Len(), s.Bytes(), before)
	}
	if e, _ := s.Get("k"); len(e.Body) != 10 {
		t.Error("replace did not take effect")
	}
	s.Delete("k")
	s.Delete("missing")
	if s.Len() != 0 || s.Bytes() != 0 {
		t.Errorf("after delete: len %d bytes %d", s.Len(), s.Bytes())
	}
	s.Set("k", bodyEntry(1))
	s.Set("k", nil) // nil deletes
	if s.Len() != 0 {
		t.Error("nil entry did not delete")
	}
}

func TestMemoryStorageOversizedEntry(t *testing.T) {
	s := NewMemoryStorage(2000)
	s.Set("k", bodyEntry(10))
	s.Set("other", bodyEntry(10))
	s.Set("k", bodyEntry(5000)) // can never fit: not stored, old version dropped, others kept
	if _, ok := s.Get("k"); ok {
		t.Error("oversized entry stored, or stale version kept")
	}
	if _, ok := s.Get("other"); !ok {
		t.Error("oversized entry evicted unrelated entries")
	}
	if s.(*memoryStorage).Evictions() != 0 {
		t.Error("oversized entry counted as eviction")
	}
}

func TestMemoryStorageDefaultBudget(t *testing.T) {
	if s := NewMemoryStorage(0).(*memoryStorage); s.max != DefaultStorageBytes {
		t.Errorf("default max = %d", s.max)
	}
	if s := NewMemoryStorage(-1).(*memoryStorage); s.max != DefaultStorageBytes {
		t.Errorf("negative max = %d", s.max)
	}
}

func TestMemoryStorageConcurrent(t *testing.T) {
	s := NewMemoryStorage(50 * bodyEntry(100).Size())
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				k := fmt.Sprintf("k%d", (g*31+i)%120)
				switch i % 4 {
				case 0, 1:
					s.Set(k, bodyEntry(100))
				case 2:
					s.Get(k)
				default:
					s.Delete(k)
				}
			}
		}(g)
	}
	wg.Wait()
	ms := s.(*memoryStorage)
	var sum int64
	for el := ms.ll.Front(); el != nil; el = el.Next() {
		sum += el.Value.(*memItem).size
	}
	if sum != s.Bytes() || ms.ll.Len() != s.Len() || s.Bytes() > ms.max {
		t.Errorf("accounting drift: list %d/%d, bytes %d/%d, max %d", ms.ll.Len(), s.Len(), sum, s.Bytes(), ms.max)
	}
}

func TestEntrySize(t *testing.T) {
	var nilEntry *Entry
	if nilEntry.Size() != 0 {
		t.Error("nil entry size")
	}
	small := (&Entry{}).Size()
	big := (&Entry{Body: make([]byte, 1000), Header: map[string][]string{"A": {"b"}}, Tags: []string{"t"}, URL: "u"}).Size()
	if small != entryOverhead || big <= small+1000 {
		t.Errorf("sizes: %d, %d", small, big)
	}
}

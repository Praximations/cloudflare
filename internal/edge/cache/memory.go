package cache

import (
	"container/list"
	"sync"
	"sync/atomic"
)

// memoryStorage is an in-memory Storage bounded by bytes, evicting the least
// recently used entries first.
type memoryStorage struct {
	mu        sync.Mutex
	max       int64
	bytes     int64
	ll        *list.List // front = most recently used; values are *memItem
	items     map[string]*list.Element
	evictions atomic.Uint64
}

type memItem struct {
	key  string
	e    *Entry
	size int64
}

// NewMemoryStorage returns an LRU storage holding at most maxBytes (as
// measured by Entry.Size plus the key length). maxBytes <= 0 selects
// DefaultStorageBytes. It is safe for concurrent use.
func NewMemoryStorage(maxBytes int64) Storage {
	if maxBytes <= 0 {
		maxBytes = DefaultStorageBytes
	}
	return &memoryStorage{max: maxBytes, ll: list.New(), items: make(map[string]*list.Element)}
}

func (s *memoryStorage) Get(key string) (*Entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.items[key]
	if !ok {
		return nil, false
	}
	s.ll.MoveToFront(el)
	return el.Value.(*memItem).e, true
}

// Set stores e under key, replacing any previous entry. An entry larger
// than the whole budget is not stored (and the previous one is dropped, as
// it is outdated). A nil entry deletes key.
func (s *memoryStorage) Set(key string, e *Entry) {
	if e == nil {
		s.Delete(key)
		return
	}
	size := e.Size() + int64(len(key))
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.items[key]; ok {
		s.removeLocked(el)
	}
	if size > s.max {
		return
	}
	el := s.ll.PushFront(&memItem{key: key, e: e, size: size})
	s.items[key] = el
	s.bytes += size
	for s.bytes > s.max {
		back := s.ll.Back()
		if back == nil || back == el {
			break
		}
		s.removeLocked(back)
		s.evictions.Add(1)
	}
}

func (s *memoryStorage) Delete(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if el, ok := s.items[key]; ok {
		s.removeLocked(el)
	}
}

func (s *memoryStorage) removeLocked(el *list.Element) {
	it := s.ll.Remove(el).(*memItem)
	delete(s.items, it.key)
	s.bytes -= it.size
}

func (s *memoryStorage) Bytes() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytes
}

func (s *memoryStorage) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

// Evictions returns how many entries the byte budget has evicted.
func (s *memoryStorage) Evictions() uint64 { return s.evictions.Load() }

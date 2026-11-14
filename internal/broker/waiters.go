package broker

// Notifications are hints only. Every wakeup rereads SQLite. The polling fallback
// observes transitions made by a separate local administration process.
type requestWaiters struct {
	changed chan struct{}
	refs    int
}

func (s *Server) subscribe(id string) (<-chan struct{}, func()) {
	s.waitMu.Lock()
	if s.waiters == nil {
		s.waiters = make(map[string]*requestWaiters)
	}
	entry := s.waiters[id]
	if entry == nil {
		entry = &requestWaiters{changed: make(chan struct{})}
		s.waiters[id] = entry
	}
	entry.refs++
	s.waitMu.Unlock()
	return entry.changed, func() {
		s.waitMu.Lock()
		defer s.waitMu.Unlock()
		entry.refs--
		if entry.refs == 0 && s.waiters[id] == entry {
			delete(s.waiters, id)
		}
	}
}
func (s *Server) notify(id string) {
	s.waitMu.Lock()
	defer s.waitMu.Unlock()
	if entry := s.waiters[id]; entry != nil {
		delete(s.waiters, id)
		close(entry.changed)
	}
}

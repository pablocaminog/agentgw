package mcpportal

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/pablocaminog/agentgw/internal/auth"
)

const sessionTTL = 30 * time.Minute

type session struct {
	id, portal, subject, token, method, mode string
	legacy                                   bool
	events                                   chan []byte
	done                                     chan struct{}
	// Protected by Server.mu.
	listening bool
	expires   time.Time
	timer     *time.Timer
}

func (s *Server) createSession(portal string, id auth.VerifiedIdentity, legacy bool, mode string) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.sessions) >= 4096 {
		return nil
	}
	var nonce [24]byte
	rand.Read(nonce[:])
	sess := &session{id: hex.EncodeToString(nonce[:]), portal: portal, subject: id.Subject, token: id.TokenID, method: id.AuthMethod, legacy: legacy, mode: mode, events: make(chan []byte, 16), done: make(chan struct{}), expires: time.Now().Add(sessionTTL)}
	s.sessions[sess.id] = sess
	sess.timer = time.AfterFunc(sessionTTL, func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.sessions[sess.id] == nil {
			return
		}
		if remaining := time.Until(sess.expires); remaining > 0 {
			sess.timer.Reset(remaining)
		} else {
			s.removeLocked(sess)
		}
	})
	return sess
}

func (s *Server) session(sid, portal string, id auth.VerifiedIdentity, legacy bool) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[sid]
	if sess == nil || sess.portal != portal || sess.subject != id.Subject || sess.token != id.TokenID || sess.method != id.AuthMethod || sess.legacy != legacy {
		return nil
	}
	sess.expires = time.Now().Add(sessionTTL)
	return sess
}

func (s *Server) removeLocked(sess *session) {
	if s.sessions[sess.id] != nil {
		delete(s.sessions, sess.id)
		sess.timer.Stop()
		close(sess.done)
	}
}
func (s *Server) remove(sess *session) { s.mu.Lock(); defer s.mu.Unlock(); s.removeLocked(sess) }

func (s *Server) changed(portal, kind string) {
	event := []byte(fmt.Sprintf(`{"jsonrpc":"2.0","method":"notifications/%s/list_changed"}`, kind))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sess := range s.sessions {
		if sess.portal == portal && sess.listening {
			select {
			case sess.events <- event:
			default:
			}
		}
	}
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request, sess *session) {
	s.mu.Lock()
	if sess.listening {
		s.mu.Unlock()
		http.Error(w, "stream already open", http.StatusConflict)
		return
	}
	sess.listening = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		sess.listening = false
		if sess.legacy {
			s.removeLocked(sess)
		}
		s.mu.Unlock()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("X-Accel-Buffering", "no")
	ctrl := http.NewResponseController(w)
	if sess.legacy {
		fmt.Fprintf(w, "event: endpoint\ndata: %s/message?sessionId=%s\n\n", strings.TrimSuffix(r.URL.EscapedPath(), "/sse"), sess.id)
	} else {
		fmt.Fprint(w, ": connected\n\n")
	}
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for ctrl.Flush() == nil {
		select {
		case <-r.Context().Done():
			return
		case <-sess.done:
			return
		case msg := <-sess.events:
			if _, err := fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg); err != nil {
				return
			}
		case <-ticker.C:
			if _, err := fmt.Fprint(w, ": keepalive\n\n"); err != nil {
				return
			}
		}
	}
}

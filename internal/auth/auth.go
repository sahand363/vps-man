package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
)

const iterations = 310000

func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h, err := pbkdf2.Key(sha256.New, pw, salt, iterations, 32)
	if err != nil {
		return "", err
	}
	e := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iterations, e.EncodeToString(salt), e.EncodeToString(h)), nil
}

func CheckPassword(pw, stored string) bool {
	p := strings.Split(stored, "$")
	if len(p) != 4 || p[0] != "pbkdf2-sha256" {
		return false
	}
	it, err := strconv.Atoi(p[1])
	if err != nil {
		return false
	}
	e := base64.RawStdEncoding
	salt, err1 := e.DecodeString(p[2])
	want, err2 := e.DecodeString(p[3])
	if err1 != nil || err2 != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, it, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// Sessions is a tiny in-memory session store.
type Sessions struct {
	mu sync.Mutex
	m  map[string]time.Time
}

func NewSessions() *Sessions { return &Sessions{m: map[string]time.Time{}} }

func (s *Sessions) New(ttl time.Duration) string {
	b := make([]byte, 32)
	rand.Read(b)
	tok := base64.RawURLEncoding.EncodeToString(b)
	s.mu.Lock()
	now := time.Now()
	for k, exp := range s.m {
		if now.After(exp) {
			delete(s.m, k)
		}
	}
	s.m[tok] = now.Add(ttl)
	s.mu.Unlock()
	return tok
}

func (s *Sessions) Valid(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.m[tok]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(s.m, tok)
		return false
	}
	return true
}

func (s *Sessions) Delete(tok string) { s.mu.Lock(); delete(s.m, tok); s.mu.Unlock() }
func (s *Sessions) Clear()            { s.mu.Lock(); s.m = map[string]time.Time{}; s.mu.Unlock() }

// Limiter blocks an IP after too many failed logins.
type Limiter struct {
	mu   sync.Mutex
	fail map[string][]time.Time
}

func NewLimiter() *Limiter { return &Limiter{fail: map[string][]time.Time{}} }

func (l *Limiter) Blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	var keep []time.Time
	for _, t := range l.fail[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	l.fail[ip] = keep
	return len(keep) >= 5
}

func (l *Limiter) Fail(ip string) {
	l.mu.Lock()
	if len(l.fail) > 10000 {
		l.fail = map[string][]time.Time{}
	}
	l.fail[ip] = append(l.fail[ip], time.Now())
	l.mu.Unlock()
}
func (l *Limiter) Reset(ip string) { l.mu.Lock(); delete(l.fail, ip); l.mu.Unlock() }

// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 NALU Consultoria (guardIAn) — part of the guardian-artex fork.

// Package store is the portal's SQLite database: buyers, sessions, checks
// and the audit trail of who asked to test what.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// ErrQuota means the buyer has no check left in the current window.
var ErrQuota = errors.New("sem cota")

// ErrNotFound is a missing row.
var ErrNotFound = errors.New("nao encontrado")

// User is a buyer account.
type User struct {
	ID             string
	Email          string
	Name           string
	Document       string
	Enabled        bool
	Source         string
	KiwifyOrderID  string
	Bonus          int
	CreatedAt      time.Time
	DisabledAt     time.Time
	DisabledReason string
}

// Session is a logged-in browser.
type Session struct {
	ID        string
	UserID    string
	CSRF      string
	ExpiresAt time.Time
}

// Check is one site test or one code reading.
type Check struct {
	ID             string
	UserID         string
	Kind           string
	URL            string
	Host           string
	Status         string
	Phase          string
	Mascot         string
	VerifyToken    string
	VerifyMethod   string
	VerifiedAt     time.Time
	TermoJSON      string
	TermoSHA       string
	AcceptanceJSON string
	ArtexTaskID    string
	QuotaSource    string
	PacoteJSON     string
	Error          string
	FindingsSeen   int
	CodeSHA        string
	CodeBytes      int
	CodeExcerpt    string
	CreatedAt      time.Time
	StartedAt      time.Time
	FinishedAt     time.Time
}

// AuditRow is one line of the trail.
type AuditRow struct {
	At     time.Time
	UserID string
	Email  string
	Action string
	Target string
	IP     string
	Detail string
}

// Store is safe for concurrent use.
type Store struct {
	db *sql.DB
	mu sync.Mutex
}

// Open creates the file and the tables.
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(on)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	_, err := s.db.Exec(`
CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL UNIQUE,
  name TEXT NOT NULL DEFAULT '',
  document TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  source TEXT NOT NULL DEFAULT '',
  kiwify_order_id TEXT NOT NULL DEFAULT '',
  bonus_checks INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  disabled_at TEXT NOT NULL DEFAULT '',
  disabled_reason TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS magic_codes (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  code_hash TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS magic_email ON magic_codes(email);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  csrf TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  ip TEXT NOT NULL DEFAULT '',
  user_agent TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS checks (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  host TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT '',
  mascot TEXT NOT NULL DEFAULT 'idle',
  verify_token TEXT NOT NULL DEFAULT '',
  verify_method TEXT NOT NULL DEFAULT '',
  verified_at TEXT NOT NULL DEFAULT '',
  termo_json TEXT NOT NULL DEFAULT '',
  termo_sha TEXT NOT NULL DEFAULT '',
  acceptance_json TEXT NOT NULL DEFAULT '',
  artex_task_id TEXT NOT NULL DEFAULT '',
  quota_source TEXT NOT NULL DEFAULT '',
  pacote_json TEXT NOT NULL DEFAULT '',
  error TEXT NOT NULL DEFAULT '',
  findings_seen INTEGER NOT NULL DEFAULT 0,
  code_sha TEXT NOT NULL DEFAULT '',
  code_bytes INTEGER NOT NULL DEFAULT 0,
  code_excerpt TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  started_at TEXT NOT NULL DEFAULT '',
  finished_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS checks_user ON checks(user_id, created_at);
CREATE TABLE IF NOT EXISTS audit (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  user_id TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT '',
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  ip TEXT NOT NULL DEFAULT '',
  detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS dev_mail (
  id TEXT PRIMARY KEY,
  email TEXT NOT NULL,
  code TEXT NOT NULL,
  at TEXT NOT NULL
);
`)
	return err
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseStamp(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, _ = time.Parse(time.RFC3339, s)
	}
	return t
}

// NormalizeEmail trims and lowercases an address.
func NormalizeEmail(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// EnableUser creates or re-enables a buyer. An existing name is kept when
// the new one is empty.
func (s *Store) EnableUser(email, name, document, source, orderID string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	email = NormalizeEmail(email)
	if email == "" || !strings.Contains(email, "@") {
		return User{}, fmt.Errorf("e-mail invalido")
	}
	var u User
	var created string
	row := s.db.QueryRow(`SELECT id, name, document, bonus_checks, created_at FROM users WHERE email=?`, email)
	err := row.Scan(&u.ID, &u.Name, &u.Document, &u.Bonus, &created)
	now := time.Now().UTC()
	if errors.Is(err, sql.ErrNoRows) {
		u = User{ID: newID(), Email: email, Name: strings.TrimSpace(name), Document: document, Enabled: true, Source: source, KiwifyOrderID: orderID, CreatedAt: now}
		_, err = s.db.Exec(`INSERT INTO users (id, email, name, document, enabled, source, kiwify_order_id, bonus_checks, created_at) VALUES (?,?,?,?,1,?,?,0,?)`,
			u.ID, email, u.Name, u.Document, source, orderID, stamp(now))
		return u, err
	}
	if err != nil {
		return User{}, err
	}
	u.CreatedAt = parseStamp(created)
	if strings.TrimSpace(name) != "" {
		u.Name = strings.TrimSpace(name)
	}
	if document != "" {
		u.Document = document
	}
	_, err = s.db.Exec(`UPDATE users SET enabled=1, name=?, document=?, source=?, kiwify_order_id=?, disabled_at='', disabled_reason='' WHERE id=?`,
		u.Name, u.Document, source, orderID, u.ID)
	u.Email = email
	u.Enabled = true
	u.Source = source
	u.KiwifyOrderID = orderID
	return u, err
}

// DisableUser turns an account off. Missing emails are not an error: a
// refund for someone who never logged in should still succeed.
func (s *Store) DisableUser(email, reason string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	email = NormalizeEmail(email)
	_, err := s.db.Exec(`UPDATE users SET enabled=0, disabled_at=?, disabled_reason=? WHERE email=?`,
		stamp(time.Now().UTC()), reason, email)
	return err
}

// UserByEmail loads a buyer.
func (s *Store) UserByEmail(email string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userByEmail(NormalizeEmail(email))
}

// UserByID loads a buyer.
func (s *Store) UserByID(id string) (User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.userWhere("id=?", id)
}

func (s *Store) userByEmail(email string) (User, error) {
	return s.userWhere("email=?", email)
}

func (s *Store) userWhere(cond string, arg any) (User, error) {
	var u User
	var enabled int
	var created, disabled string
	err := s.db.QueryRow(`SELECT id, email, name, document, enabled, source, kiwify_order_id, bonus_checks, created_at, disabled_at, disabled_reason FROM users WHERE `+cond, arg).
		Scan(&u.ID, &u.Email, &u.Name, &u.Document, &enabled, &u.Source, &u.KiwifyOrderID, &u.Bonus, &created, &disabled, &u.DisabledReason)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, err
	}
	u.Enabled = enabled == 1
	u.CreatedAt = parseStamp(created)
	u.DisabledAt = parseStamp(disabled)
	return u, nil
}

// AddBonus grants extra checks that do not expire with the window.
func (s *Store) AddBonus(email string, n int) (User, error) {
	if n < 1 || n > 100 {
		return User{}, fmt.Errorf("quantidade invalida")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u, err := s.userByEmail(NormalizeEmail(email))
	if err != nil {
		return User{}, err
	}
	_, err = s.db.Exec(`UPDATE users SET bonus_checks = bonus_checks + ? WHERE id=?`, n, u.ID)
	if err != nil {
		return User{}, err
	}
	u.Bonus += n
	return u, nil
}

// ListUsers returns every account, newest first.
func (s *Store) ListUsers() ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, email, name, document, enabled, source, kiwify_order_id, bonus_checks, created_at, disabled_at, disabled_reason FROM users ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		var u User
		var enabled int
		var created, disabled string
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Document, &enabled, &u.Source, &u.KiwifyOrderID, &u.Bonus, &created, &disabled, &u.DisabledReason); err != nil {
			return nil, err
		}
		u.Enabled = enabled == 1
		u.CreatedAt = parseStamp(created)
		u.DisabledAt = parseStamp(disabled)
		out = append(out, u)
	}
	return out, rows.Err()
}

// SaveMagic stores a hashed one-time code.
func (s *Store) SaveMagic(email, codeHash, ip string, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO magic_codes (id, email, code_hash, expires_at, ip) VALUES (?,?,?,?,?)`,
		newID(), NormalizeEmail(email), codeHash, stamp(time.Now().Add(ttl).UTC()), ip)
	return err
}

// ConsumeMagic marks a matching unused code as used.
func (s *Store) ConsumeMagic(email, codeHash string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	email = NormalizeEmail(email)
	var id, exp string
	err := s.db.QueryRow(`SELECT id, expires_at FROM magic_codes WHERE email=? AND code_hash=? AND used_at='' ORDER BY expires_at DESC LIMIT 1`,
		email, codeHash).Scan(&id, &exp)
	if err != nil {
		return false
	}
	if !parseStamp(exp).After(now) {
		return false
	}
	_, err = s.db.Exec(`UPDATE magic_codes SET used_at=? WHERE id=? AND used_at=''`, stamp(now.UTC()), id)
	return err == nil
}

// CreateSession stores a session and returns the raw token (once) plus the CSRF token.
func (s *Store) CreateSession(userID, ip, ua string, ttl time.Duration) (raw, csrf string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw = newID() + newID()
	csrf = newID()
	sum := hashBytes(raw)
	_, err = s.db.Exec(`INSERT INTO sessions (id, user_id, token_hash, csrf, expires_at, created_at, ip, user_agent) VALUES (?,?,?,?,?,?,?,?)`,
		newID(), userID, sum, csrf, stamp(time.Now().Add(ttl).UTC()), stamp(time.Now().UTC()), ip, trim(ua, 200))
	if err != nil {
		return "", "", err
	}
	return raw, csrf, nil
}

// SessionByToken loads a live session.
func (s *Store) SessionByToken(raw string, now time.Time) (Session, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var sess Session
	var exp string
	err := s.db.QueryRow(`SELECT id, user_id, csrf, expires_at FROM sessions WHERE token_hash=?`, hashBytes(raw)).
		Scan(&sess.ID, &sess.UserID, &sess.CSRF, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, err
	}
	sess.ExpiresAt = parseStamp(exp)
	if !sess.ExpiresAt.After(now) {
		return Session{}, ErrNotFound
	}
	return sess, nil
}

// DeleteSession removes a session by its raw token.
func (s *Store) DeleteSession(raw string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`DELETE FROM sessions WHERE token_hash=?`, hashBytes(raw))
}

func hashBytes(raw string) string {
	// The caller already sends a high-entropy token. We store a hex sha-256
	// so a stolen database does not reveal live cookies. The HMAC pepper is
	// applied by the HTTP layer before this call when it matters; session
	// tokens are 256 bits, so a plain hash is enough and lets logout find them.
	sum := sha256String(raw)
	return sum
}

// CreateCheck inserts a draft.
func (s *Store) CreateCheck(c Check) (Check, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c.ID == "" {
		c.ID = newID()
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	if c.Mascot == "" {
		c.Mascot = "idle"
	}
	_, err := s.db.Exec(`INSERT INTO checks (
		id, user_id, kind, url, host, status, phase, mascot, verify_token, code_sha, code_bytes, code_excerpt, created_at
	) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.ID, c.UserID, c.Kind, c.URL, c.Host, c.Status, c.Phase, c.Mascot, c.VerifyToken, c.CodeSHA, c.CodeBytes, c.CodeExcerpt, stamp(c.CreatedAt))
	return c, err
}

// Check loads one row.
func (s *Store) Check(id string) (Check, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.check(id)
}

func (s *Store) check(id string) (Check, error) {
	var c Check
	var verified, created, started, finished string
	err := s.db.QueryRow(`SELECT id, user_id, kind, url, host, status, phase, mascot, verify_token, verify_method, verified_at,
		termo_json, termo_sha, acceptance_json, artex_task_id, quota_source, pacote_json, error, findings_seen,
		code_sha, code_bytes, code_excerpt, created_at, started_at, finished_at FROM checks WHERE id=?`, id).
		Scan(&c.ID, &c.UserID, &c.Kind, &c.URL, &c.Host, &c.Status, &c.Phase, &c.Mascot, &c.VerifyToken, &c.VerifyMethod, &verified,
			&c.TermoJSON, &c.TermoSHA, &c.AcceptanceJSON, &c.ArtexTaskID, &c.QuotaSource, &c.PacoteJSON, &c.Error, &c.FindingsSeen,
			&c.CodeSHA, &c.CodeBytes, &c.CodeExcerpt, &created, &started, &finished)
	if errors.Is(err, sql.ErrNoRows) {
		return Check{}, ErrNotFound
	}
	if err != nil {
		return Check{}, err
	}
	c.VerifiedAt = parseStamp(verified)
	c.CreatedAt = parseStamp(created)
	c.StartedAt = parseStamp(started)
	c.FinishedAt = parseStamp(finished)
	return c, nil
}

// ListChecks returns a user's checks, newest first.
func (s *Store) ListChecks(userID string) ([]Check, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id FROM checks WHERE user_id=? ORDER BY created_at DESC LIMIT 50`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]Check, 0, len(ids))
	for _, id := range ids {
		c, err := s.check(id)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// SaveCheck writes the mutable fields.
func (s *Store) SaveCheck(c Check) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE checks SET status=?, phase=?, mascot=?, verify_method=?, verified_at=?, termo_json=?, termo_sha=?,
		acceptance_json=?, artex_task_id=?, quota_source=?, pacote_json=?, error=?, findings_seen=?, code_excerpt=?, started_at=?, finished_at=? WHERE id=?`,
		c.Status, c.Phase, c.Mascot, c.VerifyMethod, stamp(c.VerifiedAt), c.TermoJSON, c.TermoSHA,
		c.AcceptanceJSON, c.ArtexTaskID, c.QuotaSource, c.PacoteJSON, c.Error, c.FindingsSeen, c.CodeExcerpt, stamp(c.StartedAt), stamp(c.FinishedAt), c.ID)
	return err
}

// PeriodicUsed counts checks that spent the rolling allowance.
func (s *Store) PeriodicUsed(userID string, since time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM checks WHERE user_id=? AND quota_source='periodic' AND started_at>=?`,
		userID, stamp(since.UTC())).Scan(&n)
	return n, err
}

// TakeQuota reserves one check. It prefers the rolling allowance and then a bonus.
func (s *Store) TakeQuota(checkID, userID string, limit int, since, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.check(checkID)
	if err != nil {
		return "", err
	}
	if c.UserID != userID {
		return "", ErrNotFound
	}
	if c.QuotaSource != "" {
		return c.QuotaSource, nil
	}
	var used, bonus int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM checks WHERE user_id=? AND quota_source='periodic' AND started_at>=?`,
		userID, stamp(since.UTC())).Scan(&used); err != nil {
		return "", err
	}
	if err := s.db.QueryRow(`SELECT bonus_checks FROM users WHERE id=?`, userID).Scan(&bonus); err != nil {
		return "", err
	}
	source := ""
	if used < limit {
		source = "periodic"
	} else if bonus > 0 {
		source = "bonus"
		if _, err := s.db.Exec(`UPDATE users SET bonus_checks = bonus_checks - 1 WHERE id=? AND bonus_checks>0`, userID); err != nil {
			return "", err
		}
	} else {
		return "", ErrQuota
	}
	_, err = s.db.Exec(`UPDATE checks SET quota_source=?, started_at=? WHERE id=? AND quota_source=''`, source, stamp(now.UTC()), checkID)
	return source, err
}

// RefundQuota gives a reserved check back. Used when the engine never started.
func (s *Store) RefundQuota(checkID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.check(checkID)
	if err != nil {
		return err
	}
	if c.QuotaSource == "bonus" {
		_, _ = s.db.Exec(`UPDATE users SET bonus_checks = bonus_checks + 1 WHERE id=?`, c.UserID)
	}
	_, err = s.db.Exec(`UPDATE checks SET quota_source='', started_at='' WHERE id=?`, checkID)
	return err
}

// Audit appends a trail line. Detail must not contain secrets or the code the buyer pasted.
func (s *Store) Audit(userID, email, action, target, ip, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, _ = s.db.Exec(`INSERT INTO audit (id, at, user_id, email, action, target, ip, detail) VALUES (?,?,?,?,?,?,?,?)`,
		newID(), stamp(time.Now().UTC()), userID, NormalizeEmail(email), action, trim(target, 200), ip, trim(detail, 500))
}

// AuditCount is how many trail lines share an action. Used by tests and support.
func (s *Store) AuditCount(action string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM audit WHERE action=?`, action).Scan(&n)
	return n, err
}

// SaveDevMail keeps a login code for the local mailbox. Never call this in production.
func (s *Store) SaveDevMail(email, code string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO dev_mail (id, email, code, at) VALUES (?,?,?,?)`,
		newID(), NormalizeEmail(email), code, stamp(time.Now().UTC()))
	return err
}

// LatestDevMail returns the newest local code for an email.
func (s *Store) LatestDevMail(email string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var code string
	err := s.db.QueryRow(`SELECT code FROM dev_mail WHERE email=? ORDER BY at DESC LIMIT 1`, NormalizeEmail(email)).Scan(&code)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return code, err
}

func trim(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Package auth owns account credentials. Callers must never persist raw tokens.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"golang.org/x/crypto/argon2"
	"regexp"
	"strings"
	"sync"
	"time"
)

type Error struct {
	Code    int
	Message string
}

func (e *Error) Error() string   { return e.Message }
func fail(c int, s string) error { return &Error{c, s} }

// ErrExpired identifies a stored token whose lifetime or idle timeout has elapsed.
var ErrExpired = &Error{401, "authentication expired"}

type Account struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	Enabled  bool   `json:"enabled"`
	Version  int    `json:"-"`
}
type Principal struct {
	Account
	Kind    string `json:"-"`
	TokenID string `json:"-"`
	CSRF    string `json:"csrf_token,omitempty"`
}
type Token struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Token   string    `json:"token,omitempty"`
	Expires time.Time `json:"expires_at"`
}
type Service struct {
	db        *sql.DB
	now       func() time.Time
	mu        sync.Mutex
	attempts  map[string]attempt
	hashSlots chan struct{}
}
type attempt struct {
	count int
	until time.Time
}

func New(db *sql.DB) *Service {
	return &Service{db: db, now: time.Now, attempts: map[string]attempt{}, hashSlots: make(chan struct{}, 2)}
}
func random() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b[:]), nil
}
func digest(raw string) string    { s := sha256.Sum256([]byte(raw)); return hex.EncodeToString(s[:]) }
func csrf(raw string) string      { return digest("vvpn-csrf:" + raw) }
func validPassword(p string) bool { return len(p) >= 12 && len(p) <= 128 }

var username = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{2,31}$`)

func (s *Service) hash(p string) (string, error) {
	select {
	case s.hashSlots <- struct{}{}:
	default:
		return "", fail(429, "password service busy; retry shortly")
	}
	defer func() { <-s.hashSlots }()
	var salt [16]byte
	if _, err := rand.Read(salt[:]); err != nil {
		return "", err
	}
	key := argon2.IDKey([]byte(p), salt[:], 3, 64*1024, 1, 32)
	return "argon2id$3$65536$1$" + base64.RawStdEncoding.EncodeToString(salt[:]) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}
func (s *Service) verify(p, encoded string) bool {
	select {
	case s.hashSlots <- struct{}{}:
	default:
		return false
	}
	defer func() { <-s.hashSlots }()
	parts := strings.Split(encoded, "$")
	salt := make([]byte, 16)
	expected := make([]byte, 32)
	valid := false
	if len(parts) == 6 && parts[0] == "argon2id" && parts[1] == "3" && parts[2] == "65536" && parts[3] == "1" {
		a, e1 := base64.RawStdEncoding.DecodeString(parts[4])
		b, e2 := base64.RawStdEncoding.DecodeString(parts[5])
		if e1 == nil && e2 == nil && len(a) == 16 && len(b) == 32 {
			salt, expected = a, b
			valid = true
		}
	}
	got := argon2.IDKey([]byte(p), salt, 3, 64*1024, 1, 32)
	return subtle.ConstantTimeCompare(got, expected) == 1 && valid
}
func (s *Service) Allow(remote string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, a := range s.attempts {
		if !now.Before(a.until) {
			delete(s.attempts, k)
		}
	}
	a := s.attempts[remote]
	if a.count >= 10 || (a.count == 0 && len(s.attempts) >= 4096) {
		return fail(429, "too many authentication attempts; retry later")
	}
	if a.count == 0 {
		a.until = now.Add(5 * time.Minute)
	}
	a.count++
	s.attempts[remote] = a
	return nil
}
func scanAccount(row *sql.Row) (Account, error) {
	var a Account
	err := row.Scan(&a.ID, &a.Username, &a.Role, &a.Enabled, &a.Version)
	return a, err
}
func (s *Service) Account(id string) (Account, error) {
	a, err := scanAccount(s.db.QueryRow("SELECT id,username,role,enabled,version FROM accounts WHERE id=?", id))
	if err == sql.ErrNoRows {
		return a, fail(401, "account unavailable")
	}
	if err != nil {
		return a, err
	}
	if !a.Enabled {
		return a, fail(401, "account disabled")
	}
	return a, nil
}
func (s *Service) FirstAdmin() (string, error) {
	var id string
	err := s.db.QueryRow("SELECT id FROM accounts WHERE role='admin' AND enabled=1 ORDER BY id LIMIT 1").Scan(&id)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return id, err
}
func (s *Service) admin(id string) error {
	a, err := s.Account(id)
	if err != nil {
		return err
	}
	if a.Role != "admin" {
		return fail(403, "administrator required")
	}
	return nil
}
func (s *Service) Invite(actor, resetID string) (Token, error) {
	if err := s.admin(actor); err != nil {
		return Token{}, err
	}
	role := "user"
	expires := s.now().Add(7 * 24 * time.Hour)
	if resetID != "" {
		if _, err := s.Account(resetID); err != nil {
			return Token{}, err
		}
		expires = s.now().Add(time.Hour)
	}
	return s.invite(role, resetID, expires)
}
func (s *Service) invite(role, reset string, expires time.Time) (Token, error) {
	raw, err := random()
	if err != nil {
		return Token{}, err
	}
	_, err = s.db.Exec("INSERT INTO invitations(hash,role,expires,reset_user) VALUES(?,?,?,?)", digest(raw), role, expires.Unix(), reset)
	return Token{ID: digest(raw), Token: raw, Expires: expires}, err
}
func (s *Service) Bootstrap() (Token, error) {
	raw, err := random()
	if err != nil {
		return Token{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Token{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	if err = tx.QueryRow("SELECT count(*) FROM accounts").Scan(&n); err != nil {
		return Token{}, err
	}
	if n != 0 {
		return Token{}, fail(409, "bootstrap is only available before the first account")
	}
	if _, err = tx.Exec("DELETE FROM invitations WHERE role='admin'"); err != nil {
		return Token{}, err
	}
	expires := s.now().Add(time.Hour)
	if _, err = tx.Exec("INSERT INTO invitations(hash,role,expires) VALUES(?,'admin',?)", digest(raw), expires.Unix()); err != nil {
		return Token{}, err
	}
	return Token{ID: digest(raw), Token: raw, Expires: expires}, tx.Commit()
}
func (s *Service) Redeem(token, name, password string) (Account, error) {
	name = strings.ToLower(strings.TrimSpace(name))
	if !validPassword(password) {
		return Account{}, fail(400, "password must contain 12 to 128 bytes")
	}
	encoded, err := s.hash(password)
	if err != nil {
		return Account{}, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return Account{}, err
	}
	defer func() { _ = tx.Rollback() }()
	var role, reset string
	var expires int64
	var used bool
	err = tx.QueryRow("SELECT role,expires,used,reset_user FROM invitations WHERE hash=?", digest(token)).Scan(&role, &expires, &used, &reset)
	if err == sql.ErrNoRows || used || expires <= s.now().Unix() {
		return Account{}, fail(400, "invitation is invalid or expired")
	}
	if err != nil {
		return Account{}, err
	}
	var a Account
	if reset != "" {
		a, err = scanAccount(tx.QueryRow("SELECT id,username,role,enabled,version FROM accounts WHERE id=?", reset))
		if err != nil {
			return a, err
		}
		if !a.Enabled {
			return a, fail(409, "account disabled")
		}
		if _, err = tx.Exec("UPDATE accounts SET password=?,version=version+1 WHERE id=?", encoded, reset); err != nil {
			return a, err
		}
		if _, err = tx.Exec("DELETE FROM auth_tokens WHERE user_id=?", reset); err != nil {
			return a, err
		}
		a.Version++
	} else {
		if !username.MatchString(name) {
			return a, fail(400, "username must be 3 to 32 lowercase letters, digits, dots, underscores or hyphens")
		}
		var n int
		if err = tx.QueryRow("SELECT count(*) FROM accounts WHERE username=?", name).Scan(&n); err != nil {
			return a, err
		}
		if n != 0 {
			return a, fail(409, "username already exists")
		}
		uid, e := random()
		if e != nil {
			return a, e
		}
		a = Account{ID: uid, Username: name, Role: role, Enabled: true, Version: 1}
		if _, err = tx.Exec("INSERT INTO accounts VALUES(?,?,?,?,1,1)", uid, name, encoded, role); err != nil {
			return a, err
		}
	}
	if _, err = tx.Exec("UPDATE invitations SET used=1 WHERE hash=?", digest(token)); err != nil {
		return a, err
	}
	return a, tx.Commit()
}
func (s *Service) Login(name, password string) (Token, Principal, error) {
	if len(password) > 128 {
		return Token{}, Principal{}, fail(401, "invalid username or password")
	}
	name = strings.ToLower(strings.TrimSpace(name))
	var encoded, id string
	err := s.db.QueryRow("SELECT id,password FROM accounts WHERE username=?", name).Scan(&id, &encoded)
	if err != nil && err != sql.ErrNoRows {
		return Token{}, Principal{}, err
	}
	valid := s.verify(password, encoded)
	if !valid || err == sql.ErrNoRows {
		return Token{}, Principal{}, fail(401, "invalid username or password")
	}
	a, err := s.Account(id)
	if err != nil {
		return Token{}, Principal{}, fail(401, "invalid username or password")
	}
	token, err := s.issue(a, "session", "browser", 8*time.Hour)
	return token, Principal{Account: a, Kind: "session", TokenID: token.ID, CSRF: csrf(token.Token)}, err
}
func (s *Service) issue(a Account, kind, name string, ttl time.Duration) (Token, error) {
	raw, err := random()
	if err != nil {
		return Token{}, err
	}
	id, err := random()
	if err != nil {
		return Token{}, err
	}
	expires := s.now().Add(ttl)
	idle := expires
	if kind == "session" {
		idle = s.now().Add(30 * time.Minute)
	}
	_, err = s.db.Exec("INSERT INTO auth_tokens VALUES(?,?,?,?,?,?,?,?,?)", id, digest(raw), a.ID, kind, name, expires.Unix(), idle.Unix(), a.Version, digest(csrf(raw)))
	return Token{ID: id, Name: name, Token: raw, Expires: expires}, err
}
func (s *Service) Authenticate(raw, kind string) (Principal, error) {
	return s.authenticate(raw, kind, true)
}

// CheckSession validates a browser session without extending its idle timeout.
func (s *Service) CheckSession(raw string) (Principal, error) {
	return s.authenticate(raw, "session", false)
}

func (s *Service) authenticate(raw, kind string, renew bool) (Principal, error) {
	if len(raw) != 43 {
		return Principal{}, fail(401, "authentication required")
	}
	var uid, id, storedKind, csrfHash string
	var expires, idle int64
	var version int
	err := s.db.QueryRow("SELECT id,user_id,kind,expires,idle_until,version,csrf FROM auth_tokens WHERE hash=?", digest(raw)).Scan(&id, &uid, &storedKind, &expires, &idle, &version, &csrfHash)
	if err == sql.ErrNoRows {
		return Principal{}, fail(401, "authentication required")
	}
	if err != nil {
		return Principal{}, err
	}
	if storedKind != kind {
		return Principal{}, fail(401, "authentication required")
	}
	if s.now().Unix() >= expires || s.now().Unix() >= idle {
		return Principal{}, ErrExpired
	}
	a, err := s.Account(uid)
	if err != nil {
		return Principal{}, err
	}
	if a.Version != version {
		return Principal{}, fail(401, "authentication revoked")
	}
	p := Principal{Account: a, Kind: kind, TokenID: id}
	if kind == "session" {
		p.CSRF = csrf(raw)
		if subtle.ConstantTimeCompare([]byte(digest(p.CSRF)), []byte(csrfHash)) != 1 {
			return Principal{}, fail(401, "invalid session")
		}
		if renew && s.now().Add(25*time.Minute).Unix() > idle {
			_, err = s.db.Exec("UPDATE auth_tokens SET idle_until=? WHERE id=?", min(s.now().Add(30*time.Minute).Unix(), expires), id)
			if err != nil {
				return Principal{}, err
			}
		}
	}
	return p, nil
}
func (s *Service) Logout(p Principal) error {
	_, err := s.db.Exec("DELETE FROM auth_tokens WHERE id=? AND user_id=?", p.TokenID, p.ID)
	return err
}
func (s *Service) IssueToken(uid, name string) (Token, error) {
	a, err := s.Account(uid)
	if err != nil {
		return Token{}, err
	}
	if strings.TrimSpace(name) == "" || len(name) > 128 {
		return Token{}, fail(400, "token name required (maximum 128 bytes)")
	}
	return s.issue(a, "api", name, 90*24*time.Hour)
}
func (s *Service) Tokens(uid string) ([]Token, error) {
	rows, err := s.db.Query("SELECT id,name,expires FROM auth_tokens WHERE user_id=? AND kind='api' AND expires>?", uid, s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Token{}
	for rows.Next() {
		var t Token
		var expires int64
		if err = rows.Scan(&t.ID, &t.Name, &expires); err != nil {
			return nil, err
		}
		t.Expires = time.Unix(expires, 0)
		out = append(out, t)
	}
	return out, rows.Err()
}
func (s *Service) RevokeToken(uid, id string) error {
	result, err := s.db.Exec("DELETE FROM auth_tokens WHERE user_id=? AND id=? AND kind='api'", uid, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fail(404, "token not found")
	}
	return nil
}
func (s *Service) Accounts(actor string) ([]Account, error) {
	if err := s.admin(actor); err != nil {
		return nil, err
	}
	rows, err := s.db.Query("SELECT id,username,role,enabled,version FROM accounts ORDER BY username")
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Account{}
	for rows.Next() {
		var a Account
		if err = rows.Scan(&a.ID, &a.Username, &a.Role, &a.Enabled, &a.Version); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func (s *Service) UpdateAccount(actor, target, role string, enabled *bool) (Account, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return Account{}, err
	}
	defer func() { _ = tx.Rollback() }()
	admin, err := scanAccount(tx.QueryRow("SELECT id,username,role,enabled,version FROM accounts WHERE id=?", actor))
	if err != nil || !admin.Enabled || admin.Role != "admin" {
		return Account{}, fail(403, "administrator required")
	}
	a, err := scanAccount(tx.QueryRow("SELECT id,username,role,enabled,version FROM accounts WHERE id=?", target))
	if err == sql.ErrNoRows {
		return a, fail(404, "account not found")
	}
	if err != nil {
		return a, err
	}
	next := a
	if role != "" {
		next.Role = role
	}
	if enabled != nil {
		next.Enabled = *enabled
	}
	if next.Role != "admin" && next.Role != "user" {
		return a, fail(400, "invalid role")
	}
	if a.Enabled && a.Role == "admin" && (!next.Enabled || next.Role != "admin") {
		var count int
		if err = tx.QueryRow("SELECT count(*) FROM accounts WHERE enabled=1 AND role='admin'").Scan(&count); err != nil {
			return a, err
		}
		if count <= 1 {
			return a, fail(409, "cannot disable or demote the last administrator")
		}
	}
	if _, err = tx.Exec("UPDATE accounts SET role=?,enabled=?,version=version+1 WHERE id=?", next.Role, next.Enabled, target); err != nil {
		return a, err
	}
	if _, err = tx.Exec("DELETE FROM auth_tokens WHERE user_id=?", target); err != nil {
		return a, err
	}
	next.Version++
	return next, tx.Commit()
}
func (s *Service) ChangePassword(uid, old, newPassword string) error {
	if !validPassword(newPassword) {
		return fail(400, "password must contain 12 to 128 bytes")
	}
	var encoded string
	var version int
	if err := s.db.QueryRow("SELECT password,version FROM accounts WHERE id=? AND enabled=1", uid).Scan(&encoded, &version); err != nil {
		return fail(401, "account unavailable")
	}
	if len(old) > 128 || !s.verify(old, encoded) {
		return fail(401, "invalid password")
	}
	replacement, err := s.hash(newPassword)
	if err != nil {
		return err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	result, err := tx.Exec("UPDATE accounts SET password=?,version=version+1 WHERE id=? AND version=?", replacement, uid, version)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return fail(409, "account changed; retry")
	}
	if _, err = tx.Exec("DELETE FROM auth_tokens WHERE user_id=?", uid); err != nil {
		return err
	}
	return tx.Commit()
}
func (s *Service) Prune() error {
	_, err := s.db.Exec("DELETE FROM auth_tokens WHERE expires<=? OR idle_until<=?; DELETE FROM invitations WHERE expires<=? OR used=1", s.now().Unix(), s.now().Unix(), s.now().Unix())
	return err
}
func (e *Error) String() string { return fmt.Sprint(e.Code, ": ", e.Message) }

type Invitation struct {
	ID        string    `json:"id"`
	Role      string    `json:"role"`
	Expires   time.Time `json:"expires_at"`
	ResetUser string    `json:"reset_user,omitempty"`
}

func (s *Service) Invitations(actor string) ([]Invitation, error) {
	if err := s.admin(actor); err != nil {
		return nil, err
	}
	rows, err := s.db.Query("SELECT hash,role,expires,reset_user FROM invitations WHERE used=0 AND expires>?", s.now().Unix())
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := []Invitation{}
	for rows.Next() {
		var v Invitation
		var expires int64
		if err = rows.Scan(&v.ID, &v.Role, &expires, &v.ResetUser); err != nil {
			return nil, err
		}
		v.Expires = time.Unix(expires, 0)
		out = append(out, v)
	}
	return out, rows.Err()
}
func (s *Service) RevokeInvitation(actor, id string) error {
	if err := s.admin(actor); err != nil {
		return err
	}
	result, err := s.db.Exec("DELETE FROM invitations WHERE hash=? AND used=0", id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return fail(404, "invitation not found")
	}
	return nil
}

package auth

import (
	"github.com/Wlczak/vlastas-vpn/storage"
	"testing"
	"time"
)

func fixture(t *testing.T) (*Service, Account) {
	t.Helper()
	db, err := storage.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s := New(db.Database())
	invite, err := s.Bootstrap()
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Redeem(invite.Token, "admin", "a long password")
	if err != nil {
		t.Fatal(err)
	}
	return s, a
}
func TestInvitationSessionsAndTokens(t *testing.T) {
	s, a := fixture(t)
	if _, err := s.Bootstrap(); err == nil {
		t.Fatal("bootstrap after registration")
	}
	inv, err := s.Invite(a.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.Redeem(inv.Token, "alice", "another long password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Redeem(inv.Token, "bob", "another long password"); err == nil {
		t.Fatal("invitation reused")
	}
	session, p, err := s.Login("alice", "another long password")
	if err != nil || p.CSRF == "" {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(session.Token, "api"); err == nil {
		t.Fatal("session accepted as bearer")
	}
	verified, err := s.Authenticate(session.Token, "session")
	if err != nil || verified.CSRF != p.CSRF {
		t.Fatal("CSRF not recoverable")
	}
	token, err := s.IssueToken(u.ID, "script")
	if err != nil {
		t.Fatal(err)
	}
	items, err := s.Tokens(u.ID)
	if err != nil || len(items) != 1 || items[0].Token != "" {
		t.Fatal("token list leaks secret")
	}
	if err = s.Logout(verified); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(session.Token, "session"); err == nil {
		t.Fatal("logout did not revoke")
	}
	if _, err = s.Authenticate(token.Token, "api"); err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeToken(a.ID, token.ID); err == nil {
		t.Fatal("other user's token revoked")
	}
	if err = s.ChangePassword(u.ID, "another long password", "a replacement password"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(token.Token, "api"); err == nil {
		t.Fatal("password change did not revoke token")
	}
	if _, _, err = s.Login("alice", "another long password"); err == nil {
		t.Fatal("old password accepted")
	}
}
func TestExpirationRolesAndDisable(t *testing.T) {
	s, a := fixture(t)
	now := s.now()
	s.now = func() time.Time { return now }
	inv, err := s.Invite(a.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.Redeem(inv.Token, "alice", "another long password")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Invite(u.ID, ""); err == nil {
		t.Fatal("user invited")
	}
	disabled := false
	if _, err = s.UpdateAccount(a.ID, a.ID, "", &disabled); err == nil {
		t.Fatal("last admin disabled")
	}
	session, _, err := s.Login("alice", "another long password")
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(31 * time.Minute)
	if _, err = s.Authenticate(session.Token, "session"); err == nil {
		t.Fatal("idle session accepted")
	}
	token, err := s.IssueToken(u.ID, "script")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.UpdateAccount(a.ID, u.ID, "", &disabled); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(token.Token, "api"); err == nil {
		t.Fatal("disabled account token accepted")
	}
	if err = s.Prune(); err != nil {
		t.Fatal(err)
	}
}
func TestRateLimit(t *testing.T) {
	s, a := fixture(t)
	_ = a
	for i := 0; i < 10; i++ {
		if err := s.Allow("client"); err != nil {
			t.Fatal(err)
		}
	}
	if s.Allow("client") == nil {
		t.Fatal("no rate limit")
	}
	now := s.now().Add(6 * time.Minute)
	s.now = func() time.Time { return now }
	if err := s.Allow("client"); err != nil {
		t.Fatal(err)
	}
}

func TestResetInvitationAndRevocation(t *testing.T) {
	s, admin := fixture(t)
	invite, err := s.Invite(admin.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.RevokeInvitation(admin.ID, invite.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Redeem(invite.Token, "alice", "a long password"); err == nil {
		t.Fatal("revoked invitation accepted")
	}
	inv, err := s.Invite(admin.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.Redeem(inv.Token, "alice", "a long password")
	if err != nil {
		t.Fatal(err)
	}
	token, err := s.IssueToken(u.ID, "script")
	if err != nil {
		t.Fatal(err)
	}
	reset, err := s.Invite(admin.ID, u.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Redeem(reset.Token, "", "replacement password"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Authenticate(token.Token, "api"); err == nil {
		t.Fatal("reset did not revoke token")
	}
	if _, _, err = s.Login("alice", "replacement password"); err != nil {
		t.Fatal(err)
	}
}

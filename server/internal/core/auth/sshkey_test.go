package auth

import (
	"path/filepath"
	"testing"
)

// vaultService opens a service with an AES key so MFA enforcement can be set.
func vaultService(t *testing.T) *Service {
	t.Helper()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	service, e := OpenServiceWithVaultKey(filepath.Join(t.TempDir(), "users.json"), key)
	if e != nil {
		t.Fatal(e)
	}
	return service
}

// TestSSHKeySignIn covers the key path at the service boundary: the store
// decides possession, the service decides policy, and only an allowed key
// yields a usable platform session.
func TestSSHKeySignIn(t *testing.T) {
	service, e := OpenService(filepath.Join(t.TempDir(), "users.json"))
	if e != nil {
		t.Fatal(e)
	}
	admin, e := service.Bootstrap("Admin.User", "a-long-password-with-12+bytes")
	if e != nil {
		t.Fatal(e)
	}
	const (
		good = "SHA256:good"
		bad  = "SHA256:bad"
	)
	service.SetSSHKeyAllowed(func(userID, fingerprint string) (string, bool) {
		if userID == admin.ID && fingerprint == good {
			return "key-synthetic", true
		}
		return "", false
	})

	if _, ok := service.SSHKeyLoginAllowed("ADMIN.USER", good); !ok {
		t.Fatal("allowed key must pass the read-only probe")
	}
	if _, ok := service.SSHKeyLoginAllowed("admin.user", bad); ok {
		t.Fatal("unknown key must be refused")
	}
	if _, e := service.AuthenticateSSHKey("admin.user", bad); e == nil {
		t.Fatal("issuing a session for an unknown key must fail")
	}
	if _, e := service.AuthenticateSSHKey("missing.user", good); e == nil {
		t.Fatal("unknown account must fail")
	}

	session, e := service.AuthenticateSSHKey("ADMIN.USER", good)
	if e != nil {
		t.Fatal(e)
	}
	if session.AccessToken == "" || session.User.ID != admin.ID {
		t.Fatalf("session = %+v", session)
	}
	user, ok := service.ValidateToken(session.AccessToken)
	if !ok || user.ID != admin.ID {
		t.Fatalf("ValidateToken() = %+v, %v", user, ok)
	}

	// Revoking the key stops new sign-ins.
	service.SetSSHKeyAllowed(func(string, string) (string, bool) { return "", false })
	if _, e := service.AuthenticateSSHKey("admin.user", good); e == nil {
		t.Fatal("revoked key must not sign in")
	}

	// Disabled accounts cannot use keys even when the key is still registered.
	service.SetSSHKeyAllowed(func(userID, fingerprint string) (string, bool) {
		return "key-synthetic", userID == admin.ID && fingerprint == good
	})
	service.mu.Lock()
	record := service.users["admin.user"]
	record.Disabled = true
	service.users["admin.user"] = record
	service.mu.Unlock()
	if _, ok := service.SSHKeyLoginAllowed("admin.user", good); ok {
		t.Fatal("disabled account must not pass the probe")
	}
	if _, e := service.AuthenticateSSHKey("admin.user", good); e == nil {
		t.Fatal("disabled account must not sign in")
	}
}

// TestSSHKeyRefusedWhenMFARequired keeps the second factor from being bypassed
// by a public key. The client falls back to password plus code instead.
func TestSSHKeyRefusedWhenMFARequired(t *testing.T) {
	service := vaultService(t)
	admin, e := service.Bootstrap("Admin.User", "a-long-password-with-12+bytes")
	if e != nil {
		t.Fatal(e)
	}
	service.SetSSHKeyAllowed(func(userID, fingerprint string) (string, bool) {
		return "key-synthetic", userID == admin.ID
	})
	if _, e = service.SetMFAEnforcement(MFAEnforcementAll); e != nil {
		t.Fatal(e)
	}
	if _, ok := service.SSHKeyLoginAllowed("admin.user", "SHA256:any"); ok {
		t.Fatal("policy-required MFA must block key sign-in")
	}
	if _, e := service.AuthenticateSSHKey("admin.user", "SHA256:any"); e == nil {
		t.Fatal("policy-required MFA must block key sign-in")
	}

	// Enrolled MFA blocks key sign-in the same way.
	if _, e = service.SetMFAEnforcement(MFAEnforcementDisabled); e != nil {
		t.Fatal(e)
	}
	service.mu.Lock()
	record := service.users["admin.user"]
	record.MFAEnabled = true
	service.users["admin.user"] = record
	service.mu.Unlock()
	if _, ok := service.SSHKeyLoginAllowed("admin.user", "SHA256:any"); ok {
		t.Fatal("enrolled MFA must block key sign-in")
	}
	if _, e := service.AuthenticateSSHKey("admin.user", "SHA256:any"); e == nil {
		t.Fatal("enrolled MFA must block key sign-in")
	}
}

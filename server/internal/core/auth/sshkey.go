package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

// SetSSHKeyAllowed binds the operator public-key store. The check returns the
// stable key ID so a successful sign-in can be attributed and audited.
func (s *Service) SetSSHKeyAllowed(check func(userID, fingerprint string) (string, bool)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sshKeyAllowed = check
}

// SSHKeyLoginAllowed reports whether the account may sign in with this key
// fingerprint. It has no side effects, so the SSH transport may call it while
// deciding whether to request a signature. Accounts that require a second
// factor are refused here on purpose: a public-key exchange carries no
// one-time code, and allowing it would bypass the MFA policy. Those clients fall
// back to password plus code.
func (s *Service) SSHKeyLoginAllowed(username, fingerprint string) (string, bool) {
	canonical, valid := normalizeUsername(username)
	if !valid || fingerprint == "" || len(fingerprint) > 128 {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	record, ok := s.users[canonical]
	if !ok || s.sshKeyAllowed == nil || record.MFAEnabled || s.requiresMFALocked(record.User) || !s.credentialUsableLocked(record) {
		return "", false
	}
	return s.sshKeyAllowed(record.ID, fingerprint)
}

// AuthenticateSSHKey issues a session after the SSH transport verified a
// signature with the registered private key. It is an in-process call on
// purpose: exposing it over HTTP would let any caller mint a token without
// proving possession of the key.
func (s *Service) AuthenticateSSHKey(username, fingerprint string) (LoginSession, error) {
	canonical, valid := normalizeUsername(username)
	if !valid || fingerprint == "" || len(fingerprint) > 128 {
		return LoginSession{}, ErrInvalidCredentials
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	record, ok := s.users[canonical]
	if !ok || s.sshKeyAllowed == nil || record.MFAEnabled || s.requiresMFALocked(record.User) || !s.credentialUsableLocked(record) {
		return LoginSession{}, ErrInvalidCredentials
	}
	if _, ok := s.sshKeyAllowed(record.ID, fingerprint); !ok {
		return LoginSession{}, ErrInvalidCredentials
	}
	now := s.now()
	for hash, session := range s.sessions {
		if !now.Before(session.expiresAt) {
			delete(s.sessions, hash)
		}
	}
	if len(s.sessions) >= maxSessions {
		return LoginSession{}, ErrSessionLimit
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return LoginSession{}, err
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	hash := sha256.Sum256([]byte(token))
	expires := now.UTC().Add(SessionTTL)
	s.sessions[hash] = activeSession{credentialStamp: loginCredentialStamp(record), user: record.User, expiresAt: expires, authenticatedAt: now.UTC()}
	if err := s.persistSessionsLocked(); err != nil {
		delete(s.sessions, hash)
		return LoginSession{}, err
	}
	return LoginSession{AccessToken: token, ExpiresAt: expires, User: record.User}, nil
}

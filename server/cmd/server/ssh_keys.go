package main

import (
	coreauth "github.com/neko233-com/jumpserver233/server/internal/core/auth"
	"github.com/neko233-com/jumpserver233/server/internal/core/sshkeys"
)

// sshKeySignIn adapts the operator key store to the native SSH server. It lives
// in the process, so a public key can never mint a token over HTTP.
type sshKeySignIn struct {
	keys *sshkeys.Service
	auth *coreauth.Service
}

func (a sshKeySignIn) Authorize(username, fingerprint string) (string, bool) {
	return a.auth.SSHKeyLoginAllowed(username, fingerprint)
}

func (a sshKeySignIn) Issue(username, fingerprint string) (string, string, error) {
	session, e := a.auth.AuthenticateSSHKey(username, fingerprint)
	if e != nil {
		return "", "", e
	}
	if id, ok := a.keys.Authorize(session.User.ID, fingerprint); ok {
		a.keys.MarkUsed(id)
	}
	return session.AccessToken, session.User.Username, nil
}

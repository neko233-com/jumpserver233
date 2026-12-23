package nativeaccess

import (
	"context"
	"errors"

	"golang.org/x/crypto/ssh"
)

// Permission keys set by PublicKeyCallback and read back after the transport
// finished verifying the client signature.
const (
	permissionUser        = "jumpserver233/user"
	permissionOrg         = "jumpserver233/org"
	permissionTarget      = "jumpserver233/target"
	permissionKeyID       = "jumpserver233/key-id"
	permissionFingerprint = "jumpserver233/fingerprint"
)

// adoptKeySession finishes a public-key sign-in: it mints the platform session,
// then binds the fixed target when the username carried one. Password
// connections pass through untouched because they already hold a token.
func (s *Server) adoptKeySession(ctx context.Context, client *apiClient, permissions *ssh.Permissions) error {
	if permissions == nil || permissions.Extensions[permissionKeyID] == "" {
		return nil
	}
	if s.keys == nil {
		return errors.New("public-key sign-in is not configured")
	}
	user := permissions.Extensions[permissionUser]
	fingerprint := permissions.Extensions[permissionFingerprint]
	token, actor, e := s.keys.Issue(user, fingerprint)
	if e != nil || token == "" {
		return errors.New("public-key sign-in rejected")
	}
	client.organization = permissions.Extensions[permissionOrg]
	client.adopt(token, actor)
	if e = client.validate(ctx); e != nil {
		client.logout()
		return e
	}
	selected := permissions.Extensions[permissionTarget]
	if selected == "" {
		return nil
	}
	if e = client.selectTarget(ctx, selected); e != nil {
		client.logout()
		return e
	}
	client.directTarget = selected
	return nil
}

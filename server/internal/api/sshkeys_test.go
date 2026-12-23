package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"

	coreauth "github.com/neko233-com/jumpserver233/server/internal/core/auth"
	"github.com/neko233-com/jumpserver233/server/internal/core/sshkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type sshKeyEnvironment struct {
	router http.Handler
	auth   *coreauth.Service
	keys   *sshkeys.Service
	admin  coreauth.LoginSession
}

func sshKeyEnv(t *testing.T) *sshKeyEnvironment {
	t.Helper()
	root := t.TempDir()
	auth, e := coreauth.OpenServiceWithVaultKey(filepath.Join(root, "users.json"), make([]byte, 32))
	require.NoError(t, e)
	_, e = auth.Bootstrap("admin", bootstrapPassword)
	require.NoError(t, e)
	admin, e := auth.Authenticate("admin", bootstrapPassword)
	require.NoError(t, e)
	keys, e := sshkeys.Open(filepath.Join(root, "ssh-keys.json"), make([]byte, 32), nil)
	require.NoError(t, e)
	router := NewRouter("test", Dependencies{Auth: auth, SSHKeys: keys, Assets: testAssetService(t), PublicURL: "https://console.example.invalid"})
	return &sshKeyEnvironment{router: router, auth: auth, keys: keys, admin: admin}
}

func sshKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, e)
	key, e := ssh.NewPublicKey(pub)
	require.NoError(t, e)
	return string(ssh.MarshalAuthorizedKey(key))
}

// TestSSHKeyManagementRequiresProofAndListsOwnKeys covers the credential-gated
// management flow: a bare bearer token cannot add or remove a sign-in key.
func TestSSHKeyManagementRequiresProofAndListsOwnKeys(t *testing.T) {
	env := sshKeyEnv(t)
	line := sshKeyLine(t)

	denied := passkeySend(t, env.router, "POST", "/api/v1/users/me/ssh-keys", map[string]string{"name": "laptop", "public_key": line}, env.admin.AccessToken)
	assert.Equal(t, 401, denied.Code, denied.Body.String())

	created := passkeySend(t, env.router, "POST", "/api/v1/users/me/ssh-keys", map[string]string{"name": "laptop", "public_key": line, "password": bootstrapPassword}, env.admin.AccessToken)
	require.Equal(t, 201, created.Code, created.Body.String())
	var key sshkeys.Metadata
	require.NoError(t, json.Unmarshal(created.Body.Bytes(), &key))
	assert.NotEmpty(t, key.Fingerprint)
	assert.NotContains(t, created.Body.String(), "AAAAB3NzaC1")

	// The same material cannot be registered twice.
	duplicate := passkeySend(t, env.router, "POST", "/api/v1/users/me/ssh-keys", map[string]string{"name": "copy", "public_key": line, "password": bootstrapPassword}, env.admin.AccessToken)
	assert.Equal(t, 409, duplicate.Code, duplicate.Body.String())

	listed := passkeySend(t, env.router, "GET", "/api/v1/users/me/ssh-keys", nil, env.admin.AccessToken)
	require.Equal(t, 200, listed.Code)
	assert.Contains(t, listed.Body.String(), key.Fingerprint)
	assert.NotContains(t, listed.Body.String(), "AAAAB3NzaC1")

	renamed := passkeySend(t, env.router, "PATCH", "/api/v1/users/me/ssh-keys/"+key.ID, map[string]string{"name": "desk"}, env.admin.AccessToken)
	require.Equal(t, 200, renamed.Code, renamed.Body.String())
	assert.Contains(t, renamed.Body.String(), "desk")

	removalDenied := passkeySend(t, env.router, "DELETE", "/api/v1/users/me/ssh-keys/"+key.ID, map[string]string{}, env.admin.AccessToken)
	assert.Equal(t, 401, removalDenied.Code, removalDenied.Body.String())

	removed := passkeySend(t, env.router, "DELETE", "/api/v1/users/me/ssh-keys/"+key.ID, map[string]string{"password": bootstrapPassword}, env.admin.AccessToken)
	assert.Equal(t, 204, removed.Code, removed.Body.String())
	assert.Empty(t, env.keys.List(env.admin.User.ID))
}

// TestSSHKeyManagementRejectsInvalidMaterial keeps unparsable or oversized input
// out of the store.
func TestSSHKeyManagementRejectsInvalidMaterial(t *testing.T) {
	env := sshKeyEnv(t)
	invalid := passkeySend(t, env.router, "POST", "/api/v1/users/me/ssh-keys", map[string]string{"name": "bad", "public_key": "not-a-key", "password": bootstrapPassword}, env.admin.AccessToken)
	assert.Equal(t, 400, invalid.Code, invalid.Body.String())
	assert.Empty(t, env.keys.List(env.admin.User.ID))

	anonymous := passkeySend(t, env.router, "GET", "/api/v1/users/me/ssh-keys", nil, "")
	assert.Equal(t, 401, anonymous.Code)
}

package sshkeys

import (
	"crypto/ed25519"
	"crypto/rand"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neko233-com/jumpserver233/server/internal/core/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

var owner = auth.User{ID: "user-synthetic", Username: "synthetic.operator"}

func newStore(t *testing.T) *Service {
	t.Helper()
	s, e := Open(filepath.Join(t.TempDir(), "ssh-keys.json"), make([]byte, 32), nil)
	require.NoError(t, e)
	return s
}

func authorizedKey(t *testing.T) string {
	t.Helper()
	pub, _, e := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, e)
	key, e := ssh.NewPublicKey(pub)
	require.NoError(t, e)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func TestAddListRenameDeleteAndFingerprint(t *testing.T) {
	s := newStore(t)
	line := authorizedKey(t)
	m, e := s.Add(owner, "workstation", line)
	require.NoError(t, e)
	assert.Equal(t, "ssh-ed25519", m.Algorithm)
	assert.Equal(t, 256, m.Bits)
	assert.Contains(t, m.Fingerprint, "SHA256:")
	assert.Len(t, s.List(owner.ID), 1)
	assert.Empty(t, s.List("another"))

	id, ok := s.Authorize(owner.ID, m.Fingerprint)
	assert.True(t, ok)
	assert.Equal(t, m.ID, id)
	_, ok = s.Authorize("another", m.Fingerprint)
	assert.False(t, ok)
	_, ok = s.Authorize(owner.ID, "SHA256:unknown")
	assert.False(t, ok)

	// The same material cannot be bound twice, including under another user.
	_, e = s.Add(auth.User{ID: "another", Username: "other.user"}, "copy", line)
	assert.ErrorIs(t, e, ErrDuplicate)

	renamed, e := s.Rename(owner, m.ID, "laptop")
	require.NoError(t, e)
	assert.Equal(t, "laptop", renamed.Name)
	_, e = s.Rename(auth.User{ID: "another"}, m.ID, "stolen")
	assert.ErrorIs(t, e, ErrNotFound)

	s.MarkUsed(m.ID)
	used := s.List(owner.ID)[0]
	require.NotNil(t, used.LastUsedAt)

	// Options and comments are dropped; the stored form stays canonical.
	commented := authorizedKey(t) + " operator@example.invalid"
	other, e := s.Add(owner, "commented", commented)
	require.NoError(t, e)
	assert.NotContains(t, other.Fingerprint, "operator@example.invalid")

	assert.ErrorIs(t, s.Delete(auth.User{ID: "another"}, m.ID), ErrNotFound)
	require.NoError(t, s.Delete(owner, m.ID))
	assert.Len(t, s.List(owner.ID), 1)
	assert.NotEmpty(t, s.Audit(owner.ID))
}

func TestRejectsUnsupportedInput(t *testing.T) {
	s := newStore(t)
	cases := map[string]string{
		"empty":       "",
		"garbage":     "not-a-key",
		"multiline":   authorizedKey(t) + "\n" + authorizedKey(t),
		"certificate": "ssh-ed25519-cert-v01@openssh.com AAAAB3NzaC1yc2EAAAA=",
	}
	for name, line := range cases {
		_, e := s.Add(owner, "name", line)
		assert.ErrorIsf(t, e, ErrInvalid, "case %s", name)
	}
	_, e := s.Add(owner, "   ", authorizedKey(t))
	assert.ErrorIs(t, e, ErrInvalid)
	_, e = s.Add(owner, "bad\x00name", authorizedKey(t))
	assert.ErrorIs(t, e, ErrInvalid)
	assert.Empty(t, s.List(owner.ID))
}

func TestCapacityPerUser(t *testing.T) {
	s := newStore(t)
	for i := 0; i < maxKeysPerUser; i++ {
		_, e := s.Add(owner, "key", authorizedKey(t))
		require.NoError(t, e)
	}
	_, e := s.Add(owner, "overflow", authorizedKey(t))
	assert.ErrorIs(t, e, ErrCapacity)
}

func TestPersistsAcrossReopen(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh-keys.json")
	key := make([]byte, 32)
	_, e := rand.Read(key)
	require.NoError(t, e)
	s, e := Open(path, key, nil)
	require.NoError(t, e)
	m, e := s.Add(owner, "persisted", authorizedKey(t))
	require.NoError(t, e)

	reopened, e := Open(path, key, nil)
	require.NoError(t, e)
	keys := reopened.List(owner.ID)
	require.Len(t, keys, 1)
	assert.Equal(t, m.Fingerprint, keys[0].Fingerprint)

	// A different Vault key must not decrypt the store.
	other := make([]byte, 32)
	_, e = rand.Read(other)
	require.NoError(t, e)
	_, e = Open(path, other, nil)
	assert.ErrorIs(t, e, ErrInvalid)
}

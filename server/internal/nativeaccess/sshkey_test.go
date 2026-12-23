package nativeaccess

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

const testSessionToken = "session-synthetic"

type stubKeys struct {
	allowed bool
	mu      sync.Mutex
	seen    []string
	issued  atomic.Int32
}

func (s *stubKeys) Authorize(username, fingerprint string) (string, bool) {
	if !s.allowed || username != "operator" {
		return "", false
	}
	s.mu.Lock()
	s.seen = append(s.seen, fingerprint)
	s.mu.Unlock()
	return "key-synthetic", true
}

func (s *stubKeys) Issue(username, fingerprint string) (string, string, error) {
	if !s.allowed || username != "operator" {
		return "", "", ssh.ErrNoAuth
	}
	s.issued.Add(1)
	return testSessionToken, "operator", nil
}

// sessionHandler stands in for the API: it only answers /users/me when the
// native server has bound the minted session token.
func sessionHandler(seen *atomic.Int32) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testSessionToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		seen.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	})
}

func startNative(t *testing.T, keys KeyAuthenticator) (net.Addr, *Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	server, e := New(sessionHandler(&hits), []byte("0123456789abcdef0123456789abcdef"), nil, WithSSHKeys(keys))
	require.NoError(t, e)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, e)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() {
		_ = server.Close()
		_ = listener.Close()
	})
	return listener.Addr(), server, &hits
}

func clientKey(t *testing.T) ssh.Signer {
	t.Helper()
	pub, priv, e := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, e)
	_ = pub
	signer, e := ssh.NewSignerFromKey(priv)
	require.NoError(t, e)
	return signer
}

// TestNativePublicKeySignInBindsSession proves the key exchange mints a session
// only after the signature is verified, and that the token immediately works
// against the API.
func TestNativePublicKeySignInBindsSession(t *testing.T) {
	keys := &stubKeys{allowed: true}
	addr, _, hits := startNative(t, keys)
	signer := clientKey(t)

	client, e := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	require.NoError(t, e)
	defer client.Close()
	require.Eventually(t, func() bool { return hits.Load() > 0 }, 5*time.Second, 20*time.Millisecond)
	require.Equal(t, int32(1), keys.issued.Load())
	keys.mu.Lock()
	require.Contains(t, keys.seen[0], "SHA256:")
	keys.mu.Unlock()
}

func TestNativePublicKeySignInRejectsUnknownKey(t *testing.T) {
	keys := &stubKeys{allowed: false}
	addr, _, hits := startNative(t, keys)
	_, e := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientKey(t))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	require.Error(t, e)
	require.Zero(t, keys.issued.Load())
	require.Zero(t, hits.Load())
}

func TestNativePublicKeySignInDisabledWithoutStore(t *testing.T) {
	addr, _, _ := startNative(t, nil)
	_, e := ssh.Dial("tcp", addr.String(), &ssh.ClientConfig{
		User:            "operator",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(clientKey(t))},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         10 * time.Second,
	})
	require.Error(t, e)
}

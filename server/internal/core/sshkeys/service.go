package sshkeys

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/neko233-com/jumpserver233/server/internal/core/auth"
	"github.com/neko233-com/jumpserver233/server/internal/storage"
	"golang.org/x/crypto/ssh"
)

var (
	ErrInvalid   = errors.New("invalid SSH public key request or store")
	ErrNotFound  = errors.New("SSH public key not found")
	ErrDuplicate = errors.New("SSH public key is already registered")
	ErrCapacity  = errors.New("SSH public key capacity reached")
)

const (
	maxKeysPerUser = 20
	maxKeys        = 10000
	maxAudit       = 1000
	maxKeyBytes    = 8192
	maxNameBytes   = 120
)

// Metadata is what the console shows. The key material itself never leaves the
// store except to match an incoming authentication attempt.
type Metadata struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Algorithm   string     `json:"algorithm"`
	Fingerprint string     `json:"fingerprint"`
	Bits        int        `json:"bits,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
}

type Record struct {
	Metadata
	UserID    string `json:"user_id"`
	Username  string `json:"username"`
	PublicKey string `json:"public_key"`
	Version   int    `json:"version"`
}

type Audit struct {
	At          time.Time `json:"at"`
	ActorID     string    `json:"actor_id"`
	Actor       string    `json:"actor"`
	Kind        string    `json:"kind"`
	KeyID       string    `json:"key_id,omitempty"`
	Name        string    `json:"name,omitempty"`
	Fingerprint string    `json:"fingerprint,omitempty"`
}

type persisted struct {
	Records map[string]Record
	Audit   []Audit
}

type envelope struct {
	Version           int
	Nonce, Ciphertext []byte
}

// Service stores operator SSH public keys. Keys are public material, but the
// store is sealed with the same Vault-derived key as other credential stores so
// a leaked data directory alone cannot be used to enumerate who may sign in.
type Service struct {
	mu        sync.Mutex
	path      string
	aead      cipher.AEAD
	documents *storage.Documents
	data      persisted
	now       func() time.Time
}

func Open(path string, key []byte, documents *storage.Documents) (*Service, error) {
	block, e := aes.NewCipher(key)
	if e != nil {
		return nil, e
	}
	aead, e := cipher.NewGCM(block)
	if e != nil {
		return nil, e
	}
	s := &Service{path: path, aead: aead, documents: documents, data: persisted{Records: map[string]Record{}, Audit: []Audit{}}, now: time.Now}
	var raw []byte
	if documents != nil {
		raw, e = documents.LoadOrImport("sshkeys", path)
	} else {
		raw, e = os.ReadFile(path)
		if errors.Is(e, os.ErrNotExist) {
			e = nil
		}
	}
	if e != nil {
		return nil, e
	}
	if len(raw) == 0 {
		return s, nil
	}
	var env envelope
	if json.Unmarshal(raw, &env) != nil || env.Version != 1 || len(env.Nonce) != aead.NonceSize() {
		return nil, ErrInvalid
	}
	plain, e := aead.Open(nil, env.Nonce, env.Ciphertext, []byte("jms233/sshkeys/v1"))
	if e != nil || json.Unmarshal(plain, &s.data) != nil || s.data.Records == nil || len(s.data.Records) > maxKeys || len(s.data.Audit) > maxAudit {
		return nil, ErrInvalid
	}
	seen := map[string]bool{}
	for id, r := range s.data.Records {
		if len(id) > 128 || r.ID != id || r.UserID == "" || r.Fingerprint == "" || r.Version < 1 || !validName(r.Name) || seen[r.Fingerprint] || len(r.PublicKey) > maxKeyBytes {
			return nil, ErrInvalid
		}
		seen[r.Fingerprint] = true
	}
	return s, nil
}

// List returns the caller's own keys oldest first.
func (s *Service) List(userID string) []Metadata {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Metadata{}
	for _, r := range s.data.Records {
		if r.UserID == userID {
			out = append(out, r.Metadata)
		}
	}
	slices.SortFunc(out, func(a, b Metadata) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out
}

func (s *Service) Audit(userID string) []Audit {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Audit{}
	for _, a := range s.data.Audit {
		if userID == "" || a.ActorID == userID {
			out = append(out, a)
		}
	}
	slices.Reverse(out)
	return out
}

// Add parses one authorized_keys style line. Options and comments are dropped;
// the stored value is the canonical wire form of the key.
func (s *Service) Add(user auth.User, name, line string) (Metadata, error) {
	name = strings.TrimSpace(name)
	line = strings.TrimSpace(line)
	if !validName(name) || line == "" || len(line) > maxKeyBytes || strings.ContainsAny(line, "\r\n\x00") {
		return Metadata{}, ErrInvalid
	}
	pub, _, _, _, e := ssh.ParseAuthorizedKey([]byte(line))
	if e != nil || !supportedType(pub.Type()) {
		return Metadata{}, ErrInvalid
	}
	record := Record{
		Metadata:  Metadata{Name: name, Algorithm: pub.Type(), Fingerprint: ssh.FingerprintSHA256(pub)},
		UserID:    user.ID,
		Username:  user.Username,
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		Version:   1,
	}
	record.Bits = keyBits(pub)
	id, e := randomValue()
	if e != nil {
		return Metadata{}, e
	}
	record.ID = id
	record.CreatedAt = s.now().UTC()

	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, r := range s.data.Records {
		if r.Fingerprint == record.Fingerprint {
			return Metadata{}, ErrDuplicate
		}
		if r.UserID == user.ID {
			count++
		}
	}
	if count >= maxKeysPerUser || len(s.data.Records) >= maxKeys {
		return Metadata{}, ErrCapacity
	}
	next := s.data
	next.Records = copyRecords(s.data.Records)
	next.Records[id] = record
	event(&next, s.now(), user.ID, user.Username, "add", record)
	if e = s.persist(next); e != nil {
		return Metadata{}, e
	}
	s.data = next
	return record.Metadata, nil
}

func (s *Service) Delete(user auth.User, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.data.Records[id]
	if !ok || r.UserID != user.ID {
		return ErrNotFound
	}
	next := s.data
	next.Records = copyRecords(s.data.Records)
	delete(next.Records, id)
	event(&next, s.now(), user.ID, user.Username, "delete", r)
	if e := s.persist(next); e != nil {
		return e
	}
	s.data = next
	return nil
}

func (s *Service) Rename(user auth.User, id, name string) (Metadata, error) {
	name = strings.TrimSpace(name)
	if !validName(name) {
		return Metadata{}, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.data.Records[id]
	if !ok || r.UserID != user.ID {
		return Metadata{}, ErrNotFound
	}
	next := s.data
	next.Records = copyRecords(s.data.Records)
	r.Name = name
	next.Records[id] = r
	event(&next, s.now(), user.ID, user.Username, "rename", r)
	if e := s.persist(next); e != nil {
		return Metadata{}, e
	}
	s.data = next
	return r.Metadata, nil
}

// Authorize is the read-only lookup used while the SSH transport decides
// whether to ask the client for a signature. It never mutates state.
func (s *Service) Authorize(userID, fingerprint string) (string, bool) {
	if userID == "" || fingerprint == "" || len(fingerprint) > 128 {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.data.Records {
		if r.UserID == userID && r.Fingerprint == fingerprint {
			return r.ID, true
		}
	}
	return "", false
}

// MarkUsed records a successful sign-in. It is best effort: a failed write must
// not invalidate an otherwise legitimate session.
func (s *Service) MarkUsed(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.data.Records[id]
	if !ok {
		return
	}
	next := s.data
	next.Records = copyRecords(s.data.Records)
	now := s.now().UTC()
	r.LastUsedAt = &now
	r.Version++
	next.Records[id] = r
	event(&next, now, r.UserID, r.Username, "login", r)
	if e := s.persist(next); e != nil {
		return
	}
	s.data = next
}

func supportedType(kind string) bool {
	switch kind {
	case "ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com":
		return true
	}
	return false
}

func keyBits(pub ssh.PublicKey) int {
	switch pub.Type() {
	case "ssh-ed25519":
		return 256
	case "ssh-rsa":
		if k, ok := pub.(ssh.CryptoPublicKey); ok {
			if rsa, ok := k.CryptoPublicKey().(interface{ Size() int }); ok {
				return rsa.Size() * 8
			}
		}
	case "ecdsa-sha2-nistp256":
		return 256
	case "ecdsa-sha2-nistp384":
		return 384
	case "ecdsa-sha2-nistp521":
		return 521
	}
	return 0
}

func event(data *persisted, at time.Time, actorID, actor, kind string, r Record) {
	data.Audit = append(append([]Audit{}, data.Audit...), Audit{At: at.UTC(), ActorID: actorID, Actor: actor, Kind: kind, KeyID: r.ID, Name: r.Name, Fingerprint: r.Fingerprint})
	if len(data.Audit) > maxAudit {
		data.Audit = data.Audit[len(data.Audit)-maxAudit:]
	}
}

func copyRecords(in map[string]Record) map[string]Record {
	out := make(map[string]Record, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func validName(v string) bool {
	if v == "" || len(v) > maxNameBytes || !utf8.ValidString(v) || strings.TrimSpace(v) != v {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func randomValue() (string, error) {
	var raw [32]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", e
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func (s *Service) persist(next persisted) error {
	plain, e := json.Marshal(next)
	if e != nil {
		return e
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, e = rand.Read(nonce); e != nil {
		return e
	}
	raw, e := json.Marshal(envelope{Version: 1, Nonce: nonce, Ciphertext: s.aead.Seal(nil, nonce, plain, []byte("jms233/sshkeys/v1"))})
	if e != nil {
		return e
	}
	if s.documents != nil {
		return s.documents.Save("sshkeys", raw)
	}
	if e = os.MkdirAll(filepath.Dir(s.path), 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(s.path), ".sshkeys-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(raw)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), s.path)
}

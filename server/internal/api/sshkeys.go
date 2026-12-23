package api

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/neko233-com/jumpserver233/server/internal/core/sshkeys"
)

// registerSSHKeyRoutes exposes the caller's own public keys. Sign-in itself is
// handled in-process by the native SSH server, never through these routes.
func registerSSHKeyRoutes(mux *http.ServeMux, d Dependencies) {
	protect := func(h http.HandlerFunc) http.Handler { return protectAuthenticatedAPI(h, d.AdminToken, d.Auth) }
	attempts := newLoginFailures()
	reserve := func(w http.ResponseWriter, key string) bool {
		if retry, ok := attempts.reserve(key, time.Now()); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			writeJSON(w, 429, map[string]string{"detail": "SSH key attempt limit reached"})
			return false
		}
		return true
	}
	mux.Handle("GET /api/v1/users/me/ssh-keys", protect(func(w http.ResponseWriter, r *http.Request) {
		setNoStore(w)
		u, _ := PrincipalFromContext(r.Context())
		writeJSON(w, 200, map[string]any{"keys": d.SSHKeys.List(u.ID)})
	}))
	mux.Handle("POST /api/v1/users/me/ssh-keys", protect(func(w http.ResponseWriter, r *http.Request) {
		setNoStore(w)
		u, _ := PrincipalFromContext(r.Context())
		if !reserve(w, "manage:"+u.ID) {
			return
		}
		var in struct {
			Name      string `json:"name"`
			PublicKey string `json:"public_key"`
			Password  string `json:"password"`
			OTP       string `json:"otp"`
		}
		if decodeRequestJSON(w, r, &in) != nil {
			writeSSHKeyError(w, sshkeys.ErrInvalid)
			return
		}
		if e := d.Auth.VerifyPasskeyManagement(u.ID, in.Password, in.OTP, requestSessionToken(r)); e != nil {
			attempts.failed("manage:"+u.ID, time.Now())
			writeSSHKeyError(w, e)
			return
		}
		out, e := d.SSHKeys.Add(u, in.Name, in.PublicKey)
		if e != nil {
			attempts.failed("manage:"+u.ID, time.Now())
			writeSSHKeyError(w, e)
			return
		}
		attempts.succeeded("manage:" + u.ID)
		writeJSON(w, 201, out)
	}))
	mux.Handle("PATCH /api/v1/users/me/ssh-keys/{id}", protect(func(w http.ResponseWriter, r *http.Request) {
		setNoStore(w)
		u, _ := PrincipalFromContext(r.Context())
		var in struct {
			Name string `json:"name"`
		}
		if decodeRequestJSON(w, r, &in) != nil {
			writeSSHKeyError(w, sshkeys.ErrInvalid)
			return
		}
		out, e := d.SSHKeys.Rename(u, r.PathValue("id"), in.Name)
		if e != nil {
			writeSSHKeyError(w, e)
			return
		}
		writeJSON(w, 200, out)
	}))
	mux.Handle("DELETE /api/v1/users/me/ssh-keys/{id}", protect(func(w http.ResponseWriter, r *http.Request) {
		setNoStore(w)
		u, _ := PrincipalFromContext(r.Context())
		if !reserve(w, "manage:"+u.ID) {
			return
		}
		var in struct {
			Password string `json:"password"`
			OTP      string `json:"otp"`
		}
		if decodeRequestJSON(w, r, &in) != nil {
			writeSSHKeyError(w, sshkeys.ErrInvalid)
			return
		}
		if e := d.Auth.VerifyPasskeyManagement(u.ID, in.Password, in.OTP, requestSessionToken(r)); e != nil {
			attempts.failed("manage:"+u.ID, time.Now())
			writeSSHKeyError(w, e)
			return
		}
		if e := d.SSHKeys.Delete(u, r.PathValue("id")); e != nil {
			writeSSHKeyError(w, e)
			return
		}
		attempts.succeeded("manage:" + u.ID)
		w.WriteHeader(204)
	}))
}

// writeSSHKeyError maps store errors and reuses the credential-proof mapping for
// password/one-time-code rejections raised by the auth service.
func writeSSHKeyError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, sshkeys.ErrInvalid):
		writeJSON(w, 400, map[string]string{"detail": "Invalid SSH public key request"})
	case errors.Is(e, sshkeys.ErrNotFound):
		writeJSON(w, 404, map[string]string{"detail": "SSH public key not found"})
	case errors.Is(e, sshkeys.ErrDuplicate):
		writeJSON(w, 409, map[string]string{"detail": "SSH public key is already registered"})
	case errors.Is(e, sshkeys.ErrCapacity):
		writeJSON(w, 429, map[string]string{"detail": "SSH public key limit reached"})
	default:
		writePasskeyError(w, e)
	}
}

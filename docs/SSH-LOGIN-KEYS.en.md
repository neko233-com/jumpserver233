# Operator SSH public key sign-in

> [中文](./SSH-LOGIN-KEYS.md) | English

Operators can register their own SSH public keys in the profile page and then sign in to the native port 22222 with a private key, with no platform password. This closes the "operator personal public key" gap that [SSH private key credentials](./SSHKEYS.en.md) deliberately excluded. The two are independent: those keys are held by the platform to reach target assets, these keys belong to the operator and only authenticate to the bastion itself.

## Client usage

```sh
# Land on the host/asset menu
ssh -i ~/.ssh/id_ed25519 operator@bastion.example.com -p 22222

# A username carrying an account ID connects straight to that asset
ssh -i ~/.ssh/id_ed25519 'operator#<account-id>'@bastion.example.com -p 22222

# Multi-organization deployments can append an organization
ssh -i ~/.ssh/id_ed25519 'operator%<organization-id>'@bastion.example.com -p 22222
```

Only the first authentication step changes. Asset search, grants, reviews, audit, file transfer and monitoring behave exactly as they do after a password sign-in.

The listen port comes from `JMS_SSH_ADDR` (there is no code default). Examples use 22222 throughout: 2222 is the habitual Gitea SSH port, and the two fight over it on a shared host. Registering an asset also grants administrators `connect`/`sftp`/`view` automatically (`system:auto-grant`, idempotent), so a newly recorded host can run commands right away without a manual grant step.

## Registering and revoking

The panel lives under Profile (`/profile`) as "SSH public keys".

- **Proof of identity**: local accounts need the current password; accounts backed by an external identity provider need a recent single sign-on session; accounts with MFA enabled also need a one-time code. A bare login session is not enough to add or remove a key.
- **Input**: paste one public key line (for example from `id_ed25519.pub`). Option prefixes and comments are dropped; the canonical key and its SHA256 fingerprint are stored.
- **Limits**: 20 keys per account; a fingerprint can only be bound once globally, so one private key cannot impersonate several identities.
- **Revocation** takes effect immediately. Established SSH connections end with their connection; no new connection can be made with that key afterwards.
- The console shows label, algorithm and size, fingerprint and last use. It never echoes the key body back.

## How authentication works

1. The client sends a public key probe (no signature yet).
2. The platform only answers "does this account allow this fingerprint" — it mints nothing.
3. The SSH transport (`x/crypto/ssh`) verifies the signature.
4. After authentication completes, the session is issued in-process and bound to the connection with a 12-hour platform lifetime; closing the connection revokes it.
5. The session lives only in that connection's memory. No HTTP endpoint mints it, and no plaintext token is written to disk.

So holding someone's public key (public by definition) cannot buy a token: issuance happens after signature verification and only in-process.

## Multi-factor and security boundaries

- When the account **has MFA enabled**, or policy requires MFA for it, public key sign-in is refused and the client falls back to password plus one-time code. This is not a silent downgrade: a key exchange cannot carry a one-time code, so allowing it would bypass the policy.
- External identity users may use keys, but remain subject to identity-source allowance, disabled/expired/archived state and the "password reset required" flag.
- The platform never inspects or stores private keys; protecting them (passphrase, file mode, hardware key) is the operator's job. Prefer a passphrase-protected key.
- Key sessions and browser sessions are independent; revoking one does not revoke the other.

## Supported algorithms and limits

- Allowed: `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256/384/521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`.
- Refused: DSA, SSH certificates (`*-cert-v01@openssh.com`), multi-line input, more than 8 KiB, NUL/control characters, and over-long labels.
- Labels are at most 120 bytes and cannot start or end with whitespace.

## Storage and audit

Public keys are public material, but they are stored like every other credential store: AES-GCM with a key derived from the Vault key (domain-separated label `jms233/sshkeys/v1`), in `ssh-keys.json` (0600) for standalone mode or the shared document store in cluster mode. A mismatched Vault key refuses to open the store instead of silently recreating it.

Audit records `add`, `rename`, `delete` and `login` with actor, label and fingerprint. Last-used time is written after a successful issuance; a failed write never invalidates an established session.

## Verification

- **Go/Testify**: the store covers parsing, duplicates, capacity, per-user isolation, reopen and a wrong Vault key; the auth layer covers probing, issuance, revocation, disabled accounts and both MFA cases; the native entry uses a real SSH handshake to prove "token only after signature verification", unknown key rejection and unconfigured rejection; the API covers credential proof, duplicate 409, unauthenticated 401 and responses that never contain the key body.
- **Playwright**: registration, duplicate rejection, missing-password rejection and immediate revocation in the profile page.
- Full `go test ./...`, `go vet ./...` and `go build ./...` run with `CGO_ENABLED=0`.

## Known limits

- A key has no per-key expiry, source-address restriction or usage quota yet.
- SSH certificates issued by a CA cannot be used as a sign-in credential; asset-side certificates are covered by [SSH user certificates](./SSH-CERTIFICATES.en.md).
- Key sign-in offers no interactive second factor, so accounts that require MFA must use password plus code.
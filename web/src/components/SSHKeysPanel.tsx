import { useCallback, useEffect, useState, type FormEvent } from "react";
import { useNavigate } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { useAuth } from "../auth/AuthContext";
import "../i18n/locales/features/ssh-keys/register";
type Key = {
  id: string;
  name: string;
  algorithm: string;
  fingerprint: string;
  bits?: number;
  created_at: string;
  last_used_at?: string;
};
const endpoint = "/api/v1/users/me/ssh-keys";
export default function SSHKeysPanel({
  user,
}: {
  user: { source?: string; mfa_enabled: boolean };
}) {
  const { t, i18n } = useTranslation();
  const { accessToken, setAccessToken } = useAuth();
  const navigate = useNavigate();
  const [keys, setKeys] = useState<Key[]>([]);
  const [name, setName] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [password, setPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(false);
  const [message, setMessage] = useState("");
  const [editing, setEditing] = useState("");
  const [editName, setEditName] = useState("");
  const request = useCallback(
    (path: string, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      if (accessToken) headers.set("Authorization", `Bearer ${accessToken}`);
      if (init?.body) headers.set("Content-Type", "application/json");
      return fetch(endpoint + path, { ...init, headers });
    },
    [accessToken],
  );
  const load = useCallback(
    async (signal?: AbortSignal) => {
      try {
        const r = await request("", { signal });
        if (r.status === 401) {
          await r.text();
          setAccessToken("");
          navigate("/login", { replace: true });
          return;
        }
        if (!r.ok) throw new Error("SSH keys unavailable");
        const data = (await r.json()) as { keys: Key[] };
        if (!signal?.aborted) {
          setKeys(data.keys);
          setError(false);
        }
      } catch {
        if (!signal?.aborted) setError(true);
      }
    },
    [request, navigate, setAccessToken],
  );
  useEffect(() => {
    const c = new AbortController();
    queueMicrotask(() => {
      if (!c.signal.aborted) void load(c.signal);
    });
    return () => c.abort();
  }, [load]);
  async function add(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(false);
    setMessage("");
    try {
      const r = await request("", {
        method: "POST",
        body: JSON.stringify({ name, public_key: publicKey, password, otp }),
      });
      if (!r.ok) throw new Error("Registration rejected");
      setName("");
      setPublicKey("");
      await load();
      setMessage("added");
    } catch {
      setError(true);
    } finally {
      setPassword("");
      setOtp("");
      setBusy(false);
    }
  }
  async function remove(key: Key) {
    if (!window.confirm(t("sshKey.removeConfirm", { name: key.name }))) return;
    setBusy(true);
    setMessage("");
    try {
      const r = await request("/" + encodeURIComponent(key.id), {
        method: "DELETE",
        body: JSON.stringify({ password, otp }),
      });
      if (!r.ok) throw new Error("Removal rejected");
      await load();
      setMessage("removed");
    } catch {
      setError(true);
    } finally {
      setPassword("");
      setOtp("");
      setBusy(false);
    }
  }
  async function rename(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    try {
      const r = await request("/" + encodeURIComponent(editing), {
        method: "PATCH",
        body: JSON.stringify({ name: editName }),
      });
      if (!r.ok) throw new Error("Rename rejected");
      await r.json();
      setEditing("");
      await load();
      setMessage("renamed");
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="profile-section ssh-keys-panel">
      <h2>{t("sshKey.title")}</h2>
      <p>{t("sshKey.hint")}</p>
      {error && (
        <p role="alert" className="login-error">
          {t("sshKey.manageError")}
        </p>
      )}
      {message && <p role="status">{t(`sshKey.${message}`)}</p>}
      <p>{t("sshKey.mfaNote")}</p>
      <div className="jobs-table-scroll">
        <table className="jobs-table">
          <thead>
            <tr>
              <th>{t("sshKey.name")}</th>
              <th>{t("sshKey.state")}</th>
              <th>{t("sshKey.fingerprint")}</th>
              <th>{t("sshKey.lastUsed")}</th>
              <th>{t("sshKey.actions")}</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((key) => (
              <tr key={key.id}>
                <td>{key.name}</td>
                <td>
                  {key.algorithm}
                  {key.bits ? ` ${key.bits}` : ""}
                </td>
                <td>
                  <code>{key.fingerprint}</code>
                </td>
                <td>
                  {key.last_used_at
                    ? new Date(key.last_used_at).toLocaleString(i18n.language)
                    : t("sshKey.never")}
                </td>
                <td>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      setEditing(key.id);
                      setEditName(key.name);
                    }}
                  >
                    {t("sshKey.rename")}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => {
                      void remove(key);
                    }}
                  >
                    {t("sshKey.remove")}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {keys.length === 0 && <p>{t("sshKey.empty")}</p>}
      {editing && (
        <form
          className="rbac-form"
          onSubmit={(e) => {
            void rename(e);
          }}
        >
          <label>
            {t("sshKey.newName")}
            <input
              required
              maxLength={120}
              value={editName}
              onChange={(e) => setEditName(e.target.value)}
            />
          </label>
          <button disabled={busy}>{t("sshKey.saveName")}</button>
          <button type="button" onClick={() => setEditing("")}>
            {t("sshKey.cancel")}
          </button>
        </form>
      )}
      <form
        className="rbac-form"
        onSubmit={(e) => {
          void add(e);
        }}
      >
        <h3>{t("sshKey.proof")}</h3>
        <p>{t(user.source ? "sshKey.externalProof" : "sshKey.localProof")}</p>
        {!user.source && (
          <label>
            {t("sshKey.password")}
            <input
              type="password"
              autoComplete="current-password"
              required
              maxLength={256}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>
        )}
        {user.mfa_enabled && (
          <label>
            {t("sshKey.otp")}
            <input
              autoComplete="one-time-code"
              maxLength={128}
              value={otp}
              onChange={(e) => setOtp(e.target.value)}
            />
          </label>
        )}
        <label>
          {t("sshKey.name")}
          <input
            required
            maxLength={120}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          {t("sshKey.publicKey")}
          <textarea
            required
            rows={4}
            maxLength={8192}
            spellCheck={false}
            placeholder="ssh-ed25519 AAAA... you@host"
            value={publicKey}
            onChange={(e) => setPublicKey(e.target.value)}
          />
        </label>
        <p>
          <small>{t("sshKey.publicKeyHint")}</small>
        </p>
        <button disabled={busy}>{t("sshKey.add")}</button>
      </form>
    </section>
  );
}
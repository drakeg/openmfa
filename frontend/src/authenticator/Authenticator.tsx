import { useCallback, useEffect, useState } from "react";
import { api } from "../api";
import { Err, Icon, Logo, ThemeToggle, useConfirm } from "../ui";

/* Device key: non-extractable ECDSA P-256 kept in IndexedDB. Server only ever sees the public key. */
type Account = { credential_id: number; serial: string; username: string; display_name: string; org: string };
type Stored = Account & { key: CryptoKeyPair };

function idb(): Promise<IDBDatabase> {
  return new Promise((res, rej) => {
    const r = indexedDB.open("openmfa-authenticator", 1);
    r.onupgradeneeded = () => r.result.createObjectStore("accounts", { keyPath: "credential_id" });
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
async function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await idb();
  return new Promise((res, rej) => {
    const r = fn(db.transaction("accounts", mode).objectStore("accounts"));
    r.onsuccess = () => res(r.result);
    r.onerror = () => rej(r.error);
  });
}
const loadAll = () => tx<Stored[]>("readonly", (s) => s.getAll() as IDBRequest<Stored[]>);
const save = (a: Stored) => tx("readwrite", (s) => s.put(a));
const drop = (id: number) => tx("readwrite", (s) => s.delete(id));

const b64 = (buf: ArrayBuffer) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const fromB64url = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const pushSupported = () => "serviceWorker" in navigator && "PushManager" in window && "Notification" in window;

async function subscribeAll(accounts: Stored[]) {
  const reg = await navigator.serviceWorker.ready;
  const { public_key } = await api("/api/device/vapid-public-key");
  let sub = await reg.pushManager.getSubscription();
  if (!sub) sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: fromB64url(public_key) });
  const json = sub.toJSON();
  for (const a of accounts) {
    const ts = Math.floor(Date.now() / 1000);
    await api("/api/device/subscribe", { body: { credential_id: a.credential_id, ts, subscription: json, signature: await sign(a.key.privateKey, `subscribe|${a.credential_id}|${ts}`) } });
  }
}
async function sign(key: CryptoKey, msg: string) {
  return b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(msg)));
}

export default function Authenticator() {
  const [accounts, setAccounts] = useState<Stored[]>([]);
  const [pairToken, setPairToken] = useState(() => new URLSearchParams(location.hash.slice(1)).get("pair") || "");
  const [requests, setRequests] = useState<{ acct: Stored; req: any }[]>([]);
  const [err, setErr] = useState("");
  const [done, setDone] = useState("");
  const [busy, setBusy] = useState(false);
  const confirm = useConfirm();
  const [notif, setNotif] = useState<string>(() => (pushSupported() ? Notification.permission : "unsupported"));

  async function enableNotifications(list = accounts) {
    if (!pushSupported() || !list.length) return;
    try {
      const perm = await Notification.requestPermission();
      setNotif(perm);
      if (perm === "granted") await subscribeAll(list);
    } catch {
      setNotif("unsupported");
    }
  }
  useEffect(() => {
    if (notif === "granted" && accounts.length) subscribeAll(accounts).catch(() => setNotif("unsupported"));
  }, [accounts, notif]);

  useEffect(() => {
    if ("serviceWorker" in navigator) navigator.serviceWorker.register("/sw.js").catch(() => {});
    loadAll().then(setAccounts).catch(() => setErr("This browser can't store keys (private mode?)."));
  }, []);

  const poll = useCallback(async () => {
    const out: { acct: Stored; req: any }[] = [];
    for (const a of accounts) {
      const ts = Math.floor(Date.now() / 1000);
      try {
        const r = await api("/api/device/pending", { body: { credential_id: a.credential_id, ts, signature: await sign(a.key.privateKey, `pending|${a.credential_id}|${ts}`) } });
        r.requests.forEach((req: any) => out.push({ acct: a, req }));
      } catch (e: any) {
        if (e.status === 404) setErr(`${a.username}: this device was removed by your administrator.`);
      }
    }
    setRequests(out);
  }, [accounts]);

  useEffect(() => {
    if (!accounts.length) return;
    poll();
    const t = window.setInterval(() => document.visibilityState === "visible" && poll(), 2500);
    return () => window.clearInterval(t);
  }, [accounts, poll]);

  async function pair() {
    setBusy(true);
    setErr("");
    try {
      const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      const pub = b64(await crypto.subtle.exportKey("spki", key.publicKey));
      const ua = navigator.userAgent;
      const device = /iPhone/.test(ua) ? "iPhone" : /iPad/.test(ua) ? "iPad" : /Android/.test(ua) ? "Android phone" : "Browser";
      const r = await api<Account>("/api/device/pair", { body: { token: pairToken, public_key: pub, device_name: device } });
      const acct = { ...r, key };
      await save(acct);
      const all = await loadAll();
      setAccounts(all);
      if (pushSupported() && Notification.permission !== "denied") enableNotifications(all);
      setPairToken("");
      history.replaceState(null, "", "/authenticator");
      setDone(`Paired. You'll approve ${r.org} sign-ins here.`);
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  async function respond(acct: Stored, req: any, decision: "approve" | "deny", choice?: number) {
    const ts = Math.floor(Date.now() / 1000);
    const msg = choice !== undefined ? `${req.id}|approve|${choice}|${ts}` : `${req.id}|${decision}|${ts}`;
    try {
      const r = await api("/api/device/respond", { body: { credential_id: acct.credential_id, push_id: req.id, decision, choice, ts, signature: await sign(acct.key.privateKey, msg) } });
      setDone(r.wrong_number ? "That wasn't the number shown. The sign-in was blocked." : decision === "approve" ? "Approved" : "Denied and reported to your administrator");
      setTimeout(() => setDone(""), 3000);
    } catch (e: any) {
      setErr(e.message);
    }
    poll();
  }

  async function unpair(a: Stored) {
    if (!(await confirm({ title: `Remove ${a.username}?`, body: "This device stops receiving sign-in requests for this account.", confirm: "Remove", danger: true }))) return;
    const ts = Math.floor(Date.now() / 1000);
    await api("/api/device/unpair", { body: { credential_id: a.credential_id, ts, signature: await sign(a.key.privateKey, `unpair|${a.credential_id}|${ts}`) } }).catch(() => {});
    await drop(a.credential_id);
    setAccounts(await loadAll());
  }

  return (
    <div className="authn">
      <div style={{ maxWidth: 460, margin: "0 auto" }} className="stack">
        <div className="spread"><div className="row"><Logo /><div><b>Authenticator</b><div className="small" style={{ color: "#8ea0d6" }}>OpenMFA</div></div></div><ThemeToggle style={{ color: "#c7d2fe" }} /></div>
        <Err e={err} />
        {done && <div className="alert ok">{done}</div>}

        {pairToken && (
          <div className="req stack">
            <h2>Pair this phone</h2>
            <p className="muted">This phone will receive sign-in requests for your account. A security key is created on this device and never leaves it.</p>
            <button className="btn primary lg block" disabled={busy} onClick={pair}>{busy ? "Pairing…" : "Pair this phone"}</button>
          </div>
        )}

        {requests.map(({ acct, req }) => (
          <div key={req.id} className="req stack">
            <div className="row"><span className="ico"><Icon n="bell" /></span><div><b>Sign-in request</b><div className="small muted">{acct.org} · {acct.username}</div></div></div>
            <dl className="kv">
              <dt>Application</dt><dd>{req.context.app || "—"}</dd>
              {req.context.ip && <><dt>From</dt><dd className="mono">{req.context.ip}</dd></>}
              <dt>Expires</dt><dd>in {req.expires_in}s</dd>
            </dl>
            <p className="small muted">Only approve if you're signing in right now.</p>
            {req.choices?.length ? (
              <>
                <b>Tap the number shown on your sign-in screen</b>
                <div className="grid g3">
                  {req.choices.map((c: number) => <button key={c} className="btn lg" style={{ fontSize: 26, padding: "16px 0" }} onClick={() => respond(acct, req, "approve", c)}>{c}</button>)}
                </div>
                <button className="btn danger block" onClick={() => respond(acct, req, "deny")}><Icon n="x" />It wasn't me — deny</button>
              </>
            ) : (
              <div className="grid g2">
                <button className="btn lg danger" onClick={() => respond(acct, req, "deny")}><Icon n="x" />Deny</button>
                <button className="btn lg primary" onClick={() => respond(acct, req, "approve")}><Icon n="check" />Approve</button>
              </div>
            )}
          </div>
        ))}

        {!pairToken && accounts.length > 0 && requests.length === 0 && (
          <div style={{ textAlign: "center", padding: "40px 0", color: "#8ea0d6" }}>
            <div className="pulse"><Icon n="shield" size={44} /></div>
            <p>No pending requests.{notif === "granted" ? " You'll get a notification when one arrives." : " Keep this app open while you sign in."}</p>
          </div>
        )}

        {accounts.length > 0 && notif !== "granted" && (
          <div className="card stack">
            <b>Get notified of sign-in requests</b>
            {notif === "unsupported" ? (
              <p className="small muted">This browser can't receive notifications. On iPhone, tap Share → <b>Add to Home Screen</b>, then open the Authenticator from your home screen. Until then, keep this page open while you sign in.</p>
            ) : notif === "denied" ? (
              <p className="small muted">Notifications are blocked for this site. Allow them in your browser or phone settings.</p>
            ) : (
              <button className="btn primary" onClick={() => enableNotifications()}>Turn on notifications</button>
            )}
          </div>
        )}

        {accounts.length > 0 && (
          <div className="card stack">
            <h3>Accounts on this device</h3>
            {accounts.map((a) => (
              <div key={a.credential_id} className="spread">
                <div><b>{a.display_name}</b><div className="small muted">{a.org} · {a.serial}</div></div>
                <button className="btn sm ghost" onClick={() => unpair(a)}>Remove</button>
              </div>
            ))}
          </div>
        )}

        {!pairToken && accounts.length === 0 && (
          <div className="card stack">
            <h2>No accounts yet</h2>
            <p className="muted">Sign in to the self-service portal on your computer, choose <b>Add a method → Push notification</b>, and scan the QR code with this phone.</p>
          </div>
        )}
        <p className="small" style={{ color: "#6f80b8", textAlign: "center" }}>Tip: use your browser's “Add to Home Screen” to install this app.</p>
      </div>
    </div>
  );
}

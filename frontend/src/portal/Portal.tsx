import { useEffect, useState } from "react";
import { ago, api, fmtDate, METHOD_LABEL, session } from "../api";
import { Badge, CodeInput, Err, Icon, Logo, METHOD_ICON, Modal, Empty, SkeletonCard, Status, ThemeToggle, useBrand, useConfirm, useLoad, useToast } from "../ui";
import AddMethod from "./AddMethod";
import Login from "./Login";

export default function Portal({ inviteToken }: { inviteToken?: string }) {
  const [token, setToken] = useState(session.get("user"));
  const [inviteErr, setInviteErr] = useState("");
  useEffect(() => {
    if (!inviteToken) return;
    api(`/api/portal/invite/${encodeURIComponent(inviteToken)}`)
      .then((r) => { session.set("user", r.token); setToken(r.token); history.replaceState(null, "", "/"); })
      .catch((e) => setInviteErr(e.message));
  }, [inviteToken]);
  useEffect(() => {
    const h = (e: Event) => (e as CustomEvent).detail === "user" && setToken("");
    window.addEventListener("omfa:signedout", h);
    return () => window.removeEventListener("omfa:signedout", h);
  }, []);
  if (!token)
    return (
      <>
        {inviteErr && <div className="alert err" style={{ position: "fixed", top: 12, left: 12, right: 12, zIndex: 5 }}>{inviteErr}</div>}
        <Login onDone={(t) => { session.set("user", t); setToken(t); }} />
      </>
    );
  return <Dashboard onSignOut={() => { session.clear("user"); setToken(""); }} />;
}

function Dashboard({ onSignOut }: { onSignOut: () => void }) {
  const b = useBrand();
  const toast = useToast();
  const confirm = useConfirm();
  const me = useLoad(() => api("/api/portal/me", { realm: "user" }));
  const act = useLoad(() => api<any[]>("/api/portal/activity", { realm: "user" }));
  const [adding, setAdding] = useState(false);
  const [testing, setTesting] = useState<any>(null);
  const [renaming, setRenaming] = useState<any>(null);
  const [lost, setLost] = useState(false);
  const [swap, setSwap] = useState<{ c: any; replace: boolean } | null>(null);

  if (!me.data) return <div className="portal-wrap stack">{me.error ? <Err e={me.error} /> : <><SkeletonCard /><SkeletonCard lines={4} /></>}</div>;
  const { user, credentials, policy } = me.data;
  const real = credentials.filter((c: any) => c.status !== "pending");
  const reload = () => { me.reload(); act.reload(); };
  const active = real.filter((c: any) => c.status === "active" && c.type !== "backup_codes");
  const since = real.reduce((min: string | null, c: any) => (!min || c.created_at < min ? c.created_at : min), null);
  const lastUsed = real.reduce((max: string | null, c: any) => (c.last_used_at && (!max || c.last_used_at > max) ? c.last_used_at : max), null);
  async function swapped() {
    const old = swap!;
    setSwap(null);
    if (old.replace) {
      try { await api(`/api/portal/credentials/${old.c.id}`, { realm: "user", method: "DELETE" }); toast(`Replaced. "${old.c.name}" no longer works.`); }
      catch (e: any) { toast(`New method added, but removing the old one failed: ${e.message}`, true); }
    } else toast("Added");
    reload();
  }

  async function remove(c: any) {
    const last = real.filter((x: any) => x.status === "active" && x.type !== "backup_codes").length <= 1 && c.type !== "backup_codes";
    if (!(await confirm(last
      ? { title: "Remove your only sign-in method?", body: "You won't be able to sign in to protected apps until you add another.", confirm: "Remove anyway", danger: true }
      : { title: `Remove "${c.name}"?`, confirm: "Remove", danger: true }))) return;
    try { await api(`/api/portal/credentials/${c.id}`, { realm: "user", method: "DELETE" }); toast("Removed"); reload(); } catch (e: any) { toast(e.message, true); }
  }

  return (
    <>
      <div className="portal-top">
        <div className="in">
          <div className="row"><Logo size={28} /><b>{b.product_name}</b><span className="faint">·</span><span className="muted">{b.org_name}</span></div>
          <div className="row"><span className="muted small">{user.display_name}</span><ThemeToggle /><button className="btn sm" onClick={onSignOut}><Icon n="logout" size={15} />Sign out</button></div>
        </div>
      </div>
      <div className="portal-wrap stack">
        <div className="spread wrap">
          <div><h1>Your sign-in methods</h1><p className="muted" style={{ margin: 0 }}>{b.portal_message}</p></div>
          {policy.allow_self_enroll && <button className="btn primary" onClick={() => setAdding(true)}><Icon n="plus" size={16} />Add a method</button>}
        </div>

        <div className={"card status-card " + (active.length ? "on" : "off")}>
          <span className="ico"><Icon n={active.length ? "shield" : "alert"} /></span>
          <div style={{ flex: 1 }}>
            <b>Two-step verification is {active.length ? "on" : "not set up"}</b>
            <div className="small muted">{active.length ? <>{active.length} active method{active.length === 1 ? "" : "s"} · set up since {fmtDate(since)} · last used {ago(lastUsed)}</> : "Add a method below to keep signing in to VPN and other protected apps."}</div>
          </div>
        </div>
        {real.length === 0 && (
          <div className="alert warn">You haven't set up two-step verification yet. Add a method now so you can keep signing in to VPN and other protected apps.</div>
        )}
        {real.length === 1 && real[0].type !== "backup_codes" && (
          <div className="alert info">Tip: add a second method or backup codes so you can still sign in if you lose your phone.</div>
        )}

        <div className="card flush">
          {real.length === 0 ? <Empty icon="key" title="No sign-in methods yet">Add one to protect your account.</Empty> : (
            <div className="t-scroll"><table className="t">
              <tbody>
                {real.map((c: any) => (
                  <tr key={c.id}>
                    <td style={{ width: 56 }}><span className="ico"><Icon n={METHOD_ICON[c.type]} /></span></td>
                    <td>
                      <b>{c.name}</b> {c.status !== "active" && <Status s={c.status} />}
                      <div className="small muted">
                        {c.type_label}{c.phone && <> · {c.phone}</>}{c.device && <> · {c.device}</>}
                        {c.type === "backup_codes" && <> · {c.remaining} remaining</>} · <span className="mono">{c.serial}</span>
                      </div>
                    </td>
                    <td className="small muted">Last used {ago(c.last_used_at)}</td>
                    <td style={{ textAlign: "right" }}>
                      <div className="row" style={{ justifyContent: "flex-end" }}>
                        {!["backup_codes", "webauthn"].includes(c.type) && c.status === "active" && <button className="btn sm" onClick={() => setTesting(c)}>Test</button>}
                        {c.type === "backup_codes" && <button className="btn sm" onClick={() => setAdding(true)}>Regenerate</button>}
                        {["totp", "push"].includes(c.type) && c.status === "active" && policy.allow_self_enroll && <>
                          <button className="btn sm" title="Set up a new phone. This one stops working as soon as the new one is verified." onClick={() => setSwap({ c, replace: true })}>Replace phone</button>
                          <button className="btn sm ghost" title="Add a second phone or tablet. This one keeps working." onClick={() => setSwap({ c, replace: false })}>Add another device</button>
                        </>}
                        <button className="btn sm ghost" onClick={() => setRenaming(c)}>Rename</button>
                        <button className="btn sm danger" onClick={() => remove(c)}>Remove</button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></div>
          )}
        </div>

        <div className="grid g2">
          <div className="card">
            <div className="spread"><h2>Recent activity</h2><span className="small faint">Last 50 events</span></div>
            <ul className="timeline">
              {(act.data || []).slice(0, 8).map((e, i) => (
                <li key={i}>
                  <Status s={e.result} />
                  <div style={{ flex: 1 }}>
                    <b>{e.action.replace(/_/g, " ")}</b> {e.method && <span className="muted">via {METHOD_LABEL[e.method] || e.method}</span>}
                    <div className="small faint">{fmtDate(e.ts)} {e.client && `· ${e.client}`} {e.source_ip && `· ${e.source_ip}`}</div>
                  </div>
                </li>
              ))}
              {act.data?.length === 0 && <li className="faint">No activity yet.</li>}
            </ul>
            <p className="small muted" style={{ marginTop: 10 }}>Don't recognize something? Remove the method and contact the help desk.</p>
          </div>
          <ConnectedApps />
          <div className="card stack">
            <h2>Lost or replaced your phone?</h2>
            <p className="muted">Turn off the authenticator app and push methods on your old phone right away. Your other methods keep working.</p>
            <div><button className="btn danger" onClick={() => setLost(true)}>Report lost phone</button></div>
            {(b.support_phone || b.support_email) && <p className="small muted">Help desk: {b.support_phone} {b.support_email && <a href={`mailto:${b.support_email}`}>{b.support_email}</a>}</p>}
            <div><button className="btn sm" onClick={async () => { await api("/api/portal/forget-devices", { realm: "user", method: "POST" }); try { localStorage.removeItem(`omfa.device.${user.username.toLowerCase()}`); } catch { /* ignore */ } toast("Remembered devices forgotten"); }}>Forget remembered devices</button></div>
            <Badge kind="info">Signed in as {user.username}</Badge>
          </div>
        </div>
      </div>
      {swap && <AddMethod allowed={policy.allowed_methods} initialType={swap.c.type} onClose={() => setSwap(null)} onAdded={swapped}
        title={swap.replace ? `Replace "${swap.c.name}"` : "Add another device"} />}
      {adding && <AddMethod allowed={policy.allowed_methods} onClose={() => setAdding(false)} onAdded={() => { setAdding(false); reload(); }} />}
      {testing && <TestMethod cred={testing} onClose={() => { setTesting(null); reload(); }} />}
      {renaming && <Rename cred={renaming} onClose={() => { setRenaming(null); reload(); }} />}
      {lost && (
        <Modal title="Report a lost phone" onClose={() => setLost(false)} footer={<>
          <button className="btn" onClick={() => setLost(false)}>Cancel</button>
          <button className="btn danger" onClick={async () => { const r = await api("/api/portal/report-lost", { realm: "user", method: "POST" }); toast(`Disabled ${r.disabled} method(s)`); setLost(false); reload(); }}>Disable phone methods</button>
        </>}>
          <p>This disables your authenticator app and push methods. Text message, voice, hardware tokens and backup codes keep working. You can remove the disabled methods and add new ones after.</p>
        </Modal>
      )}
    </>
  );
}

function TestMethod({ cred, onClose }: { cred: any; onClose: () => void }) {
  const [code, setCode] = useState("");
  const [result, setResult] = useState<"" | "ok" | "bad">("");
  const [err, setErr] = useState("");
  const [status, setStatus] = useState("");
  const [number, setNumber] = useState<number | null>(null);
  const sendable = ["sms", "voice", "push"].includes(cred.type);
  useEffect(() => {
    if (!sendable) return;
    api(`/api/portal/credentials/${cred.id}/send`, { realm: "user", method: "POST" }).then((r) => {
      if (!r.push_id) return setStatus("sent");
      setStatus("waiting");
      setNumber(r.number ?? null);
      const t = window.setInterval(async () => {
        const s = await api(`/api/portal/push/${r.push_id}`, { realm: "user" });
        if (s.status !== "pending") { window.clearInterval(t); setResult(s.status === "approved" ? "ok" : "bad"); setStatus(s.status); }
      }, 1500);
    }).catch((e) => setErr(e.message));
  }, [cred.id, sendable]);
  const check = async () => {
    const r = await api(`/api/portal/credentials/${cred.id}/test`, { realm: "user", body: { code } });
    setResult(r.ok ? "ok" : "bad");
  };
  return (
    <Modal title={`Test ${cred.name}`} onClose={onClose}>
      <div className="stack">
        <Err e={err} />
        {result === "ok" && <div className="alert ok">It works. This method is ready to use.</div>}
        {result === "bad" && <div className="alert err">{cred.type === "push" ? `The request was ${status}.` : "That code didn't match."}</div>}
        {cred.type === "push" ? (
          !result && <div className="alert info row"><span className="pulse"><Icon n="bell" /></span> {number !== null ? <>Tap <b style={{ fontSize: 20 }}>{number}</b> in the Authenticator.</> : "Approve the test request on your phone."}</div>
        ) : (
          <>
            {status === "sent" && <div className="alert info">Code sent to {cred.phone}.</div>}
            <CodeInput value={code} onChange={(v) => { setCode(v); setResult(""); }} />
            <button className="btn primary" disabled={code.length < 6} onClick={check}>Check code</button>
          </>
        )}
      </div>
    </Modal>
  );
}

function Rename({ cred, onClose }: { cred: any; onClose: () => void }) {
  const [name, setName] = useState(cred.name);
  return (
    <Modal title="Rename" onClose={onClose} footer={<>
      <button className="btn" onClick={onClose}>Cancel</button>
      <button className="btn primary" onClick={async () => { await api(`/api/portal/credentials/${cred.id}`, { realm: "user", method: "PATCH", body: { name } }); onClose(); }}>Save</button>
    </>}>
      <input autoFocus value={name} onChange={(e) => setName(e.target.value)} />
    </Modal>
  );
}

/** Apps that keep the user signed in or that the user has approved. Disconnecting signs the user out of that app. */
function ConnectedApps() {
  const apps = useLoad(() => api<{ apps: { client_id: string; name: string; signed_in: boolean; keeps_signed_in: boolean; approved_at: string | null }[]; saml: { app_id: number; name: string; signed_in_at: string }[] }>("/api/portal/apps", { realm: "user" }));
  const confirm = useConfirm();
  const toast = useToast();
  const oidc = apps.data?.apps || [];
  const saml = apps.data?.saml || [];
  if (!oidc.length && !saml.length) return null;
  async function signOutAll() {
    if (!(await confirm({ title: "Sign out of all apps?", body: "You'll be signed out of every app you signed in to with single sign-on. Your browser may visit some apps briefly.", confirm: "Sign out", danger: true }))) return;
    try {
      const r = await api<{ next: string }>("/api/saml/logout", { realm: "user", method: "POST" });
      location.assign(r.next);
    } catch (e: any) { toast(e.message); }
  }
  async function disconnect(a: { client_id: string; name: string }) {
    if (!(await confirm({ title: `Disconnect ${a.name}?`, body: `You'll be signed out of ${a.name} and asked to sign in again next time.`, confirm: "Disconnect", danger: true }))) return;
    await api(`/api/portal/apps/${encodeURIComponent(a.client_id)}`, { realm: "user", method: "DELETE" });
    toast(`${a.name} disconnected`);
    apps.reload();
  }
  return (
    <div className="card stack">
      <h2>Connected apps</h2>
      <ul className="list">
        {saml.map((a) => (
          <li key={`saml-${a.app_id}`} className="spread">
            <div><b>{a.name}</b> <Badge kind="ok">signed in</Badge><div className="small faint">Signed in {fmtDate(a.signed_in_at)}</div></div>
          </li>
        ))}
        {oidc.map((a) => (
          <li key={a.client_id} className="spread">
            <div><b>{a.name}</b> {a.keeps_signed_in ? <Badge kind="ok">stays signed in</Badge> : a.signed_in && <Badge kind="ok">signed in</Badge>}
              {a.approved_at && <div className="small faint">Approved {fmtDate(a.approved_at)}</div>}</div>
            <button className="btn sm" onClick={() => disconnect(a)}>Disconnect</button>
          </li>
        ))}
      </ul>
      {(saml.length > 0 || oidc.some((a) => a.signed_in)) && <div><button className="btn sm" onClick={signOutAll}>Sign out of all apps</button></div>}
    </div>
  );
}

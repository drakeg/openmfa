import { useEffect, useState } from "react";
import { Link, Route, Routes, useNavigate, useParams } from "react-router-dom";
import { ago, api, fmtDate, METHOD_LABEL } from "../api";
import { Can, staffCtx } from "../staff/ctx";
import { NavItem, PageHead, Shell, StaffGate } from "../staff/Shell";
import { EmergencyButton } from "../staff/Emergency";
import { Reports } from "./Reports";
import { Badge, CodeInput, Empty, Err, Field, Icon, METHOD_ICON, Modal, SkeletonCard, SkeletonRows, Sort, SortTh, Selection, CheckAll, CheckOne, sortRows, Status, useConfirm, useLoad, useToast } from "../ui";

const NAV: NavItem[] = [
  { to: "/helpdesk", label: "Find a user", icon: "search" },
  { to: "/helpdesk/locked", label: "Locked users", icon: "lock" },
  { to: "/helpdesk/reports", label: "Reports", icon: "chart" },
  { to: "/admin", label: "Admin console", icon: "gear", minRole: "admin" },
];

export default function Helpdesk() {
  return (
    <StaffGate title="Help Desk" minRole="auditor">
      {(s) => (
        <staffCtx.Provider value={s}>
          <Shell staff={s} title="Help Desk" nav={NAV}>
            <Routes>
              <Route index element={<Search />} />
              <Route path="locked" element={<Search locked />} />
              <Route path="reports" element={<Reports base="/helpdesk" />} />
              <Route path="users/:id" element={<UserDetail base="/helpdesk" />} />
            </Routes>
          </Shell>
        </staffCtx.Provider>
      )}
    </StaffGate>
  );
}

export const USER_SORT_GET: Record<string, (u: any) => unknown> = {
  username: (u) => (u.display_name || u.username).toLowerCase(), status: (u) => (u.locked ? "locked" : u.status),
  credential_count: (u) => u.credential_count, last_auth_at: (u) => u.last_auth_at, source: (u) => u.source,
};

export function UserTable({ users, base, sort, onSort, sel }: { users: any[] | null; base: string; sort?: Sort; onSort?: (s: Sort) => void; sel?: Selection }) {
  const nav = useNavigate();
  const th = (label: string, k: string, extra: { desc?: boolean; className?: string } = {}) =>
    sort && onSort ? <SortTh label={label} k={k} sort={sort} onSort={onSort} {...extra} /> : <th className={extra.className}>{label}</th>;
  if (users && !users.length) return <Empty icon="search" title="No users match">Try a username, name, email or phone number, or clear the filters.</Empty>;
  const ids = users?.map((u) => u.id) ?? [];
  return (
    <div className="t-scroll">
      <table className="t">
        <thead><tr>{sel && <CheckAll s={sel} ids={ids} />}{th("User", "username")}{th("Status", "status")}{th("Methods", "credential_count", { desc: true })}{th("Last sign-in", "last_auth_at", { desc: true, className: "hide-sm" })}{th("Source", "source", { className: "hide-sm" })}</tr></thead>
        <tbody>
          {!users && <SkeletonRows cols={sel ? 6 : 5} />}
          {users?.map((u) => (
            <tr key={u.id} className={"click" + (sel?.sel.has(u.id) ? " sel" : "")} onClick={() => nav(`${base}/users/${u.id}`)}>
              {sel && <CheckOne s={sel} id={u.id} label={u.username} />}
              <td><b>{u.display_name || u.username}</b><div className="small muted">{u.username}{u.email && ` · ${u.email}`}</div></td>
              <td>{u.locked ? <Status s="locked" /> : <Status s={u.status} />}</td>
              <td>{u.credential_count === 0 ? <Badge kind="warn">Not enrolled</Badge> : u.credential_types.map((t: string) => <span key={t} title={METHOD_LABEL[t]} className="faint" style={{ marginRight: 6 }}><Icon n={METHOD_ICON[t]} size={16} /></span>)}</td>
              <td className="small muted hide-sm">{ago(u.last_auth_at)}</td>
              <td className="hide-sm"><Badge>{u.source}</Badge></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Search({ locked }: { locked?: boolean }) {
  const [q, setQ] = useState("");
  const [qd, setQd] = useState("");
  const [sort, setSort] = useState<Sort>({ k: "username", dir: "asc" });
  useEffect(() => { const t = setTimeout(() => setQd(q), 250); return () => clearTimeout(t); }, [q]);
  const res = useLoad(() => api<any[]>(`/api/helpdesk/users?q=${encodeURIComponent(qd)}${locked ? "&status=locked" : ""}`, { realm: "staff" }), [qd, locked]);
  return (
    <>
      <PageHead title={locked ? "Locked users" : "Find a user"} sub={locked ? "Users locked out after too many failed attempts." : "Search by username, name, email or phone number."} actions={<EmergencyButton />} />
      <div className="card flush">
        <div className="card-h">
          <div className="row" style={{ flex: 1, minWidth: 0 }}><Icon n="search" /><input autoFocus placeholder="Search users…" value={q} onChange={(e) => setQ(e.target.value)} className="search-input" /></div>
          <span className="small faint">{res.data?.length ?? 0} shown</span>
        </div>
        <Err e={res.error} />
        {!res.error && <UserTable users={sortRows(res.data, sort, USER_SORT_GET)} base="/helpdesk" sort={sort} onSort={setSort} />}
      </div>
    </>
  );
}

export function UserDetail({ base }: { base: string }) {
  const { id } = useParams();
  const d = useLoad(() => api(`/api/helpdesk/users/${id}`, { realm: "staff" }), [id]);
  const toast = useToast();
  const confirm = useConfirm();
  const [modal, setModal] = useState<"" | "verify" | "temp" | "hardware" | "invite" | "backup" | "assist">("");
  const [today, setToday] = useState(false);
  const [resync, setResync] = useState<any>(null);
  const [allEvents, setAllEvents] = useState(false);
  const [notes, setNotes] = useState<string | null>(null);
  if (d.error) return <Err e={d.error} />;
  if (!d.data) return d.error ? <Err e={d.error} /> : <div className="stack"><SkeletonCard lines={4} /><SkeletonCard lines={5} /></div>;
  const { user: u, credentials, events, temp_codes, policy } = d.data;
  const act = async (path: string, msg: string, method = "POST") => {
    try { await api(path, { realm: "staff", method }); toast(msg); d.reload(); } catch (e: any) { toast(e.message, true); }
  };
  return (
    <>
      <div className="small" style={{ marginBottom: 8 }}><Link to={base}>← Back to search</Link></div>
      <PageHead
        title={u.display_name || u.username}
        sub={<span className="row wrap" style={{ gap: 8 }}>
          <span className="mono">{u.username}</span>
          {u.locked ? <Status s="locked" /> : <Status s={u.status} />}
          <Badge>{u.source}</Badge>
          <Badge kind="info">Policy: {policy.name}</Badge>
          {u.group && <Badge>Group: {u.group}</Badge>}
          <span className="small muted">Last sign-in {ago(u.last_auth_at)}</span>
        </span>}
        actions={<Can role="helpdesk">
          <button className="btn primary" onClick={() => setModal("verify")}><Icon n="shield" size={16} />Verify identity</button>
          {u.locked && <button className="btn" onClick={() => act(`/api/helpdesk/users/${u.id}/unlock`, "User unlocked")}><Icon n="lock" size={16} />Unlock</button>}
          <button className="btn" onClick={() => setModal("temp")}>Temporary code</button>
          <button className="btn" onClick={() => setModal("invite")}>Enrollment link</button>
          <button className="btn" onClick={() => setModal("assist")}>Set up authenticator</button>
          <button className="btn" onClick={() => setModal("hardware")}>Assign token</button>
          <button className="btn" onClick={async () => (await confirm({ title: "Forget remembered devices?", body: "The user needs MFA again on every device that was remembered.", confirm: "Forget devices" })) && act(`/api/helpdesk/users/${u.id}/forget-devices`, "Remembered devices forgotten")}>Forget devices</button>
        </Can>}
      />
      {u.locked && <div className="alert err" style={{ marginBottom: 16 }}>Locked after {u.failed_attempts} failed attempts{u.locked_until ? `, unlocks automatically ${fmtDate(u.locked_until)}` : " — stays locked until unlocked here"}.</div>}
      {credentials.length === 0 && <div className="alert warn" style={{ marginBottom: 16 }}>This user has no sign-in methods. Send an enrollment link or issue a temporary code.</div>}

      <div className="detail-grid">
        <div className="stack">
          <div className="card flush">
            <div className="card-h"><h2 style={{ margin: 0 }}>Sign-in methods</h2><span className="small faint">Allowed: {policy.allowed_methods.map((m: string) => METHOD_LABEL[m]).join(", ")}</span></div>
            {credentials.length === 0 ? <Empty icon="key" title="No sign-in methods">Send an enrollment link or assign a hardware token.</Empty> : (
              <table className="t stack-sm"><tbody>
                {credentials.map((c: any) => (
                  <tr key={c.id}>
                    <td style={{ width: 50 }}><span className="ico"><Icon n={METHOD_ICON[c.type]} /></span></td>
                    <td className="grow"><b>{c.name}</b> <Status s={c.status} /><div className="small muted">{c.type_label} · <span className="mono">{c.serial}</span>{c.phone && ` · ${c.phone}`}{c.type === "backup_codes" && ` · ${c.remaining} left`}</div></td>
                    <td className="small muted full">used {ago(c.last_used_at)}<br />added {fmtDate(c.created_at)}</td>
                    <td className="full" style={{ textAlign: "right" }}><Can role="helpdesk"><div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                      {["hardware", "totp"].includes(c.type) && <button className="btn sm" onClick={() => setResync(c)}>Resync</button>}
                      {c.status === "active"
                        ? <button className="btn sm" onClick={() => act(`/api/helpdesk/credentials/${c.id}/disable`, "Disabled")}>Disable</button>
                        : <button className="btn sm" onClick={() => act(`/api/helpdesk/credentials/${c.id}/enable`, "Enabled")}>Enable</button>}
                      <button className="btn sm danger" onClick={async () => (await confirm({ title: `Remove ${c.name}?`, body: <>{c.serial && <code>{c.serial}</code>} {c.type === "hardware" ? "The token returns to inventory." : "The user can no longer sign in with it."}</>, confirm: "Remove", danger: true })) && act(`/api/helpdesk/credentials/${c.id}`, "Removed", "DELETE")}>Remove</button>
                    </div></Can></td>
                  </tr>
                ))}
              </tbody></table>
            )}
          </div>
          <div className="card">
            <div className="spread"><h2>Activity</h2><div className="row"><label className="chk"><input type="checkbox" checked={today} onChange={(e) => setToday(e.target.checked)} />Today only</label><Can role="admin"><a className="small" href={`/admin/audit?username=${encodeURIComponent(u.username)}`}>Full audit log →</a></Can></div></div>
            <table className="t stack-sm"><tbody>
              {(() => { const list = today ? events.filter((e: any) => new Date(e.ts + (e.ts.endsWith("Z") ? "" : "Z")).toDateString() === new Date().toDateString()) : events; return allEvents ? list : list.slice(0, 10); })().map((e: any, i: number) => (
                <tr key={i}>
                  <td className="small muted" style={{ whiteSpace: "nowrap" }}>{fmtDate(e.ts)}</td>
                  <td><Status s={e.result} /></td>
                  <td className="grow full"><b>{e.action.replace(/_/g, " ")}</b>{e.method && <span className="muted"> · {METHOD_LABEL[e.method] || e.method}</span>}<div className="small faint">{[e.client, e.source_ip, e.actor !== u.username && e.actor, e.detail].filter(Boolean).join(" · ")}</div></td>
                </tr>
              ))}
              {events.length === 0 && <tr><td colSpan={9} className="empty">No activity yet</td></tr>}
            </tbody></table>
            {events.length > 10 && <button className="btn sm ghost block" onClick={() => setAllEvents(!allEvents)}>{allEvents ? "Show less" : `Show all ${events.length}`}</button>}
          </div>
        </div>
        <div className="stack">
          <div className="card">
            <h2>Details</h2>
            <dl className="kv">
              <dt>Email</dt><dd>{u.email || "—"}</dd>
              <dt>Phone</dt><dd>{u.phone || "—"}</dd>
              <dt>Last sign-in</dt><dd>{fmtDate(u.last_auth_at)}</dd>
              <dt>Created</dt><dd>{fmtDate(u.created_at)}</dd>
              <dt>Failed attempts</dt><dd>{u.failed_attempts}</dd>
            </dl>
          </div>
          <div className="card stack">
            <div className="spread"><h2 style={{ margin: 0 }}>Temporary codes</h2>{temp_codes.length > 0 && <Can role="helpdesk"><button className="btn sm danger" onClick={() => act(`/api/helpdesk/users/${u.id}/temp-codes`, "Revoked", "DELETE")}>Revoke all</button></Can>}</div>
            {temp_codes.length === 0 ? <div className="small faint">None active</div> : temp_codes.map((t: any) => (
              <div key={t.id} className="small"><b>{t.uses_remaining} use(s)</b> until {fmtDate(t.expires_at)}<div className="faint">by {t.issued_by}{t.reason && ` — ${t.reason}`}</div></div>
            ))}
          </div>
          <div className="card stack">
            <h2 style={{ margin: 0 }}>Notes</h2>
            <textarea rows={4} value={notes ?? u.notes} onChange={(e) => setNotes(e.target.value)} placeholder="Internal notes for the help desk" />
            {notes !== null && notes !== u.notes && <Can role="helpdesk"><button className="btn sm" onClick={async () => { await api(`/api/helpdesk/users/${u.id}/notes`, { realm: "staff", method: "PATCH", body: { notes } }); toast("Saved"); setNotes(null); d.reload(); }}>Save notes</button></Can>}
          </div>
        </div>
      </div>

      {modal === "verify" && <VerifyIdentity user={u} creds={credentials} onClose={() => { setModal(""); d.reload(); }} />}
      {modal === "temp" && <TempCode user={u} max={policy.temp_code_max_hours} onClose={() => { setModal(""); d.reload(); }} />}
      {modal === "assist" && <AssistedSetup user={u} onClose={() => { setModal(""); d.reload(); }} />}
      {modal === "invite" && <Invite user={u} onClose={() => { setModal(""); d.reload(); }} />}
      {modal === "hardware" && <AssignToken user={u} onClose={() => { setModal(""); d.reload(); }} />}
      {resync && <Resync cred={resync} onClose={() => { setResync(null); d.reload(); }} />}
    </>
  );
}

function VerifyIdentity({ user, creds, onClose }: { user: any; creds: any[]; onClose: () => void }) {
  const types = new Set(creds.filter((c) => c.status === "active").map((c) => c.type));
  const [state, setState] = useState<"" | "waiting" | "sent" | "ok" | "bad">("");
  const [number, setNumber] = useState<number | null>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  async function push() {
    setErr("");
    try {
      const r = await api(`/api/helpdesk/users/${user.id}/verify-identity`, { realm: "staff", body: { method: "push" } });
      setState("waiting");
      setNumber(r.number ?? null);
      const t = window.setInterval(async () => {
        const s = await api(`/api/helpdesk/users/${user.id}/push/${r.push_id}`, { realm: "staff" });
        if (s.status !== "pending") { window.clearInterval(t); setState(s.status === "approved" ? "ok" : "bad"); }
      }, 1500);
    } catch (e: any) { setErr(e.message); }
  }
  async function send(method: string) {
    try { await api(`/api/helpdesk/users/${user.id}/verify-identity`, { realm: "staff", body: { method } }); setState("sent"); } catch (e: any) { setErr(e.message); }
  }
  async function check() {
    const r = await api(`/api/helpdesk/users/${user.id}/verify-identity`, { realm: "staff", body: { code } });
    setState(r.verified ? "ok" : "bad");
  }
  return (
    <Modal title={`Verify ${user.display_name || user.username}`} onClose={onClose}>
      <div className="stack">
        <p className="muted">Confirm the caller controls this account before making changes.</p>
        <Err e={err} />
        {state === "ok" && <div className="alert ok"><b>Identity verified.</b> You can proceed with the request.</div>}
        {state === "bad" && <div className="alert err"><b>Not verified.</b> The request was denied, expired, or the code was wrong.</div>}
        {state === "waiting" && <div className="alert info row"><span className="pulse"><Icon n="bell" /></span>{number !== null ? <>Read the caller this number to tap: <b style={{ fontSize: 20, marginLeft: 6 }}>{number}</b></> : "Waiting for the user to approve on their phone…"}</div>}
        <div className="row wrap">
          {types.has("push") && <button className="btn" onClick={push}>Send push</button>}
          {types.has("sms") && <button className="btn" onClick={() => send("sms")}>Text a code</button>}
          {types.has("voice") && <button className="btn" onClick={() => send("voice")}>Call with a code</button>}
        </div>
        <Field label="Or ask the caller to read a code" hint="From their authenticator app, hardware token, a backup code, or the code you just sent.">
          <CodeInput value={code} onChange={setCode} autoFocus={false} />
        </Field>
        <button className="btn primary" disabled={code.length < 6} onClick={check}>Check code</button>
      </div>
    </Modal>
  );
}

function TempCode({ user, max, onClose }: { user: any; max: number; onClose: () => void }) {
  const [hours, setHours] = useState(Math.min(8, max));
  const [uses, setUses] = useState(1);
  const [reason, setReason] = useState("");
  const [emailUser, setEmailUser] = useState(false);
  const [code, setCode] = useState("");
  const [emailed, setEmailed] = useState(false);
  const [err, setErr] = useState("");
  async function go() {
    try { const r = await api(`/api/helpdesk/users/${user.id}/temp-code`, { realm: "staff", body: { hours, uses, reason, email_user: emailUser } }); setCode(r.code); setEmailed(r.emailed); } catch (e: any) { setErr(e.message); }
  }
  return (
    <Modal title="Issue a temporary security code" onClose={onClose} footer={code ? <button className="btn primary" onClick={onClose}>Done</button> : <><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={go} disabled={!reason}>Issue code</button></>}>
      {code ? (
        <div className="stack" style={{ textAlign: "center" }}>
          <p>{emailed ? `Emailed to ${user.email}. You can also read it to the user.` : "Read this code to the user."} It works in place of their usual security code.</p>
          <div className="mono" style={{ fontSize: 34, letterSpacing: ".2em", fontWeight: 700 }}>{code.slice(0, 4)} {code.slice(4)}</div>
          <p className="small muted">Valid for {hours} hour(s), {uses} use(s). It won't be shown again.</p>
        </div>
      ) : (
        <div className="stack">
          <Err e={err} />
          <div className="grid g2">
            <Field label="Valid for (hours)" hint={`Policy maximum: ${max}`}><input type="number" min={1} max={max} value={hours} onChange={(e) => setHours(+e.target.value)} /></Field>
            <Field label="Number of uses"><input type="number" min={1} max={100} value={uses} onChange={(e) => setUses(+e.target.value)} /></Field>
          </div>
          <Field label="Reason (required, recorded in the audit log)"><input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. Forgot phone at home, ticket #1234" /></Field>
          {user.email && <label className="chk" style={{ alignSelf: "flex-start" }}><input type="checkbox" checked={emailUser} onChange={(e) => setEmailUser(e.target.checked)} />Also email it to {user.email}</label>}
        </div>
      )}
    </Modal>
  );
}

/** Help-desk-assisted authenticator setup: for desktop authenticators or users who can't enroll themselves. */
function AssistedSetup({ user, onClose }: { user: any; onClose: () => void }) {
  const [replace, setReplace] = useState(false);
  const [name, setName] = useState("Authenticator");
  const [res, setRes] = useState<any>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  async function start() {
    try { setErr(""); setRes(await api(`/api/helpdesk/users/${user.id}/assisted-totp`, { realm: "staff", body: { name } })); } catch (e: any) { setErr(e.message); }
  }
  async function confirm() {
    try {
      const r = await api(`/api/helpdesk/users/${user.id}/assisted-totp/confirm`, { realm: "staff", body: { credential_id: res.credential.id, code, replace } });
      toast(r.replaced.length ? `Authenticator set up; replaced ${r.replaced.length}` : "Authenticator set up"); onClose();
    } catch (e: any) { setErr(e.message); }
  }
  return (
    <Modal title="Set up an authenticator" onClose={onClose} footer={res
      ? <><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={code.length < 6} onClick={confirm}>Verify and activate</button></>
      : <><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={start}>Generate secret</button></>}>
      <div className="stack">
        <Err e={err} />
        {!res ? <>
          <p className="muted">For desktop authenticator apps, browser extensions, or a user who can't finish self-service enrollment. You generate the secret here, the user adds it, then reads back a code by phone or in person.</p>
          <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
          <div className="field"><span>What should happen to their current authenticator?</span>
            <div className="row wrap" style={{ gap: 6 }}>
              <label className="chk"><input type="radio" checked={!replace} onChange={() => setReplace(false)} />Keep it (add as another device)</label>
              <label className="chk"><input type="radio" checked={replace} onChange={() => setReplace(true)} />Replace it</label>
            </div>
            {replace && <div className="hint">Their other authenticator apps and push devices are removed once this one is verified. Old codes stop working.</div>}
          </div>
        </> : <>
          <div className="alert warn">Share this only with the verified user. It isn't shown again.</div>
          <div style={{ textAlign: "center" }}><img className="qr" src={res.qr} alt="Authenticator QR code" /></div>
          <Field label="Or enter this key manually"><div className="secret mono">{res.secret.match(/.{1,4}/g).join(" ")}</div></Field>
          <Field label="Code from the user's app"><CodeInput value={code} onChange={setCode} /></Field>
        </>}
      </div>
    </Modal>
  );
}

function Invite({ user, onClose }: { user: any; onClose: () => void }) {
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState("");
  return (
    <Modal title="Enrollment link" onClose={onClose} footer={res ? <button className="btn primary" onClick={onClose}>Done</button> : <button className="btn primary" onClick={async () => { try { setRes(await api(`/api/helpdesk/users/${user.id}/invite`, { realm: "staff", method: "POST" })); } catch (e: any) { setErr(e.message); } }}>Create link{user.email ? " and email it" : ""}</button>}>
      <div className="stack">
        <Err e={err} />
        <p className="muted">The link signs the user straight into the self-service portal so they can add a sign-in method. Use it for new users or users who lost every method.</p>
        {res && <>
          <div className="alert ok">{res.emailed ? `Emailed to ${user.email}.` : "Link created. Share it with the user securely."} Expires in {res.expires_in_hours} hours.</div>
          <div style={{ textAlign: "center" }}><img className="qr" src={res.qr} alt="Enrollment QR code" /><div className="small muted">The user can scan this with their phone to enroll right now.</div></div>
          <div className="secret mono small">{res.url}</div>
          <button className="btn sm" onClick={() => navigator.clipboard.writeText(res.url)}>Copy link</button>
        </>}
      </div>
    </Modal>
  );
}

function AssignToken({ user, onClose }: { user: any; onClose: () => void }) {
  const [serial, setSerial] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  return (
    <Modal title="Assign a hardware token" onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={!serial} onClick={async () => { try { await api(`/api/helpdesk/users/${user.id}/hardware`, { realm: "staff", body: { serial, code } }); toast("Token assigned"); onClose(); } catch (e: any) { setErr(e.message); } }}>Assign</button></>}>
      <div className="stack">
        <Err e={err} />
        <Field label="Token serial number"><input autoFocus value={serial} onChange={(e) => setSerial(e.target.value.toUpperCase())} /></Field>
        <Field label="Current code (recommended)" hint="Verifies the token is the right one and in sync."><CodeInput value={code} onChange={setCode} autoFocus={false} /></Field>
      </div>
    </Modal>
  );
}

function Resync({ cred, onClose }: { cred: any; onClose: () => void }) {
  const [c1, setC1] = useState("");
  const [c2, setC2] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  return (
    <Modal title={`Synchronize ${cred.serial}`} onClose={onClose} footer={<><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" disabled={c1.length < 6 || c2.length < 6} onClick={async () => { try { await api(`/api/helpdesk/credentials/${cred.id}/resync`, { realm: "staff", body: { code1: c1, code2: c2 } }); toast("Token synchronized"); onClose(); } catch (e: any) { setErr(e.message); } }}>Synchronize</button></>}>
      <div className="stack">
        <p className="muted">Ask the user for two consecutive codes. For time-based tokens, wait for the code to change before reading the second.</p>
        <Err e={err} />
        <Field label="First code"><CodeInput value={c1} onChange={setC1} /></Field>
        <Field label="Next code"><CodeInput value={c2} onChange={setC2} autoFocus={false} /></Field>
      </div>
    </Modal>
  );
}

import { useEffect, useRef, useState } from "react";
import { Route, Routes, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { ago, api, download, fmtDate, METHOD_LABEL } from "../api";
import { UserDetail, UserTable } from "../helpdesk/Helpdesk";
import { can } from "../staff/Shell";
import { EmergencyButton } from "../staff/Emergency";
import { Reports } from "../helpdesk/Reports";
import { Can, staffCtx, useStaff } from "../staff/ctx";
import { NavItem, PageHead, Shell, StaffGate } from "../staff/Shell";
import { Badge, BulkBar, CheckAll, CheckOne, Empty, Err, Field, Icon, Modal, SkeletonCard, SkeletonRows, Sort, SortTh, sortRows, Status, useSelection, useBrand, useBrandReload, useConfirm, useLoad, useToast } from "../ui";
import { EditModal, FormFields, Spec } from "./Form";
import LdapApps from "./LdapApps";
import GoLive from "./GoLive";
import Pilot from "./Pilot";
import UnknownDevices from "./UnknownDevices";
import SsoApps from "./SsoApps";

const NAV: NavItem[] = [
  { to: "/admin", label: "Dashboard", icon: "chart", section: "Overview" },
  { to: "/admin/go-live", label: "Go-live check", icon: "check", section: "Overview" },
  { to: "/admin/pilot", label: "VPN pilot", icon: "server", section: "Overview" },
  { to: "/admin/users", label: "Users", icon: "users", section: "Identity" },
  { to: "/admin/groups", label: "Groups", icon: "layers", section: "Identity" },
  { to: "/admin/directories", label: "Directories", icon: "folder", section: "Identity" },
  { to: "/admin/tokens", label: "Hardware tokens", icon: "token", section: "Identity" },
  { to: "/admin/policies", label: "Policies", icon: "policy", section: "Access" },
  { to: "/admin/radius", label: "RADIUS clients", icon: "server", section: "Access" },
  { to: "/admin/apps", label: "Apps (single sign-on)", icon: "key", section: "Access" },
  { to: "/admin/ldap", label: "LDAP apps", icon: "server", section: "Access" },
  { to: "/admin/reports", label: "Reports", icon: "chart", section: "Monitoring" },
  { to: "/admin/audit", label: "Audit log", icon: "log", section: "Monitoring" },
  { to: "/admin/staff", label: "Staff accounts", icon: "lock", section: "System", minRole: "admin" },
  { to: "/admin/api-keys", label: "API keys", icon: "api", section: "System", minRole: "admin" },
  { to: "/admin/settings", label: "Settings", icon: "gear", section: "System", minRole: "admin" },
  { to: "/helpdesk", label: "Help desk console", icon: "help", section: "System" },
];
const METHODS = ["push", "totp", "webauthn", "hardware", "sms", "voice", "backup_codes"];

export default function Admin() {
  return (
    <StaffGate title="Administration" minRole="admin">
      {(s) => (
        <staffCtx.Provider value={s}>
          <Shell staff={s} title="Administration" nav={NAV}>
            <Routes>
              <Route index element={<Dashboard />} />
              <Route path="go-live" element={<GoLive />} />
              <Route path="pilot" element={<Pilot />} />
              <Route path="users" element={<Users />} />
              <Route path="users/:id" element={<AdminUser />} />
              <Route path="groups" element={<Groups />} />
              <Route path="directories" element={<Directories />} />
              <Route path="tokens" element={<Tokens />} />
              <Route path="policies" element={<Policies />} />
              <Route path="radius" element={<RadiusClients />} />
              <Route path="apps" element={<SsoApps />} />
              <Route path="ldap" element={<LdapApps />} />
              <Route path="audit" element={<Audit />} />
              <Route path="reports" element={<Reports base="/admin" />} />
              <Route path="staff" element={<StaffAccounts />} />
              <Route path="api-keys" element={<ApiKeys />} />
              <Route path="settings" element={<Settings />} />
            </Routes>
          </Shell>
        </staffCtx.Provider>
      )}
    </StaffGate>
  );
}

/* ---------------- dashboard ---------------- */
function Dashboard() {
  const d = useLoad(() => api("/api/admin/dashboard", { realm: "staff" }));
  if (d.error) return <Err e={d.error} />;
  if (!d.data) return d.error ? <Err e={d.error} /> : <div className="stack"><div className="grid g4">{[0, 1, 2, 3].map((i) => <SkeletonCard key={i} lines={2} />)}</div><SkeletonCard lines={6} /></div>;
  const x = d.data;
  const max = Math.max(1, ...x.daily.map((r: any) => r.success + r.failure));
  const mtotal = Object.values(x.methods as Record<string, number>).reduce((a, b) => a + b, 0) || 1;
  return (
    <>
      <PageHead title="Dashboard" sub="Authentication health across all RADIUS clients and portals." actions={<EmergencyButton />} />
      <div className="grid g4">
        <div className="card stat"><div className="lbl">Users</div><div className="num">{x.users}</div><div className="sub">{x.radius_clients} RADIUS clients</div></div>
        <div className="card stat"><div className="lbl">Enrolled</div><div className="num">{x.enrollment_rate}%</div><div className="meter" style={{ marginTop: 6 }}><div style={{ width: `${x.enrollment_rate}%` }} /></div><div className="sub">{x.enrolled_users} of {x.users} have a method</div></div>
        <div className="card stat"><div className="lbl">Sign-ins, last 24h</div><div className="num">{x.auth_24h.success}</div><div className="sub" style={{ color: x.auth_24h.failure ? "var(--bad)" : undefined }}>{x.auth_24h.failure} failed</div></div>
        <div className="card stat"><div className="lbl">Locked users</div><div className="num" style={{ color: x.locked_users ? "var(--bad)" : undefined }}>{x.locked_users}</div><div className="sub">{x.push_denied_7d} push denials in 7 days</div></div>
      </div>
      <div className="grid" style={{ gridTemplateColumns: "minmax(0,2fr) minmax(0,1fr)", marginTop: 16 }}>
        <div className="card">
          <div className="spread"><h2>Authentications, last 14 days</h2><div className="row small"><span className="row" style={{ gap: 4 }}><span className="dot" style={{ color: "var(--brand)" }} />success</span><span className="row" style={{ gap: 4 }}><span className="dot" style={{ color: "#f0959a" }} />failed</span></div></div>
          <div className="bars">
            {x.daily.map((r: any) => (
              <div className="col" key={r.date} title={`${r.date}: ${r.success} ok, ${r.failure} failed`}>
                <div className="f" style={{ height: `${(r.failure / max) * 100}%` }} />
                <div className="s" style={{ height: `${(r.success / max) * 100}%` }} />
              </div>
            ))}
          </div>
          <div className="bars-x">{x.daily.map((r: any) => <span key={r.date}>{r.date.slice(8)}</span>)}</div>
        </div>
        <div className="card stack">
          <h2>Methods used</h2>
          {Object.entries(x.methods as Record<string, number>).sort((a, b) => b[1] - a[1]).map(([k, v]) => (
            <div key={k}><div className="spread small"><span>{METHOD_LABEL[k] || k}</span><b>{v}</b></div><div className="meter"><div style={{ width: `${(v / mtotal) * 100}%` }} /></div></div>
          ))}
          {Object.keys(x.methods).length === 0 && <div className="faint small">No sign-ins yet.</div>}
        </div>
      </div>
      <div className="grid g2" style={{ marginTop: 16 }}>
        <div className="card">
          <h2>Active credentials</h2>
          <table className="t"><tbody>
            {METHODS.map((m) => <tr key={m}><td>{METHOD_LABEL[m]}</td><td style={{ textAlign: "right" }}><b>{x.credentials_by_type[m] || 0}</b></td></tr>)}
            <tr><td className="muted">Hardware tokens in stock</td><td style={{ textAlign: "right" }}>{x.hardware_in_stock}</td></tr>
          </tbody></table>
        </div>
        <div className="card">
          <h2>Most failures, last 7 days</h2>
          {x.top_failures.length === 0 ? <div className="faint small">None</div> : (
            <table className="t"><tbody>{x.top_failures.map((f: any) => <tr key={f.username}><td>{f.username || <span className="faint">(unknown)</span>}</td><td style={{ textAlign: "right" }}><Badge kind="bad">{f.count}</Badge></td></tr>)}</tbody></table>
          )}
        </div>
      </div>
    </>
  );
}

/* ---------------- users ---------------- */
function useRefs() {
  const policies = useLoad(() => api<any[]>("/api/admin/policies", { realm: "staff" }));
  const groups = useLoad(() => api<any[]>("/api/admin/groups", { realm: "staff" }));
  return {
    policyOpts: [{ value: null, label: "— inherit —" }, ...(policies.data || []).map((p) => ({ value: p.id, label: p.name }))],
    groupOpts: [{ value: null, label: "— none —" }, ...(groups.data || []).map((g) => ({ value: g.id, label: g.name }))],
  };
}

function Users() {
  const [q, setQ] = useState("");
  const [qd, setQd] = useState("");
  const [page, setPage] = useState(0);
  const [f, setF] = useState({ status: "", enrolled: "", source: "", group_id: "" });
  const [sort, setSort] = useState<Sort>({ k: "username", dir: "asc" });
  const [adding, setAdding] = useState(false);
  const [importing, setImporting] = useState(false);
  const [busy, setBusy] = useState(false);
  const staff = useStaff();
  const isAdmin = can(staff, "admin");
  const sel = useSelection();
  const toast = useToast();
  const confirm = useConfirm();
  useEffect(() => { const t = setTimeout(() => { setQd(q); setPage(0); }, 250); return () => clearTimeout(t); }, [q]);
  const qs = new URLSearchParams({ q: qd, ...f, sort: sort.k, dir: sort.dir, offset: String(page * 100), limit: "100" });
  [...qs.keys()].forEach((k) => !qs.get(k) && qs.delete(k));
  const res = useLoad(() => api(`/api/admin/users?${qs}`, { realm: "staff" }), [qs.toString()]);
  const refs = useRefs();
  const setFilter = (k: keyof typeof f, v: string) => { setF({ ...f, [k]: v }); setPage(0); sel.clear(); };
  const filtered = Object.values(f).some(Boolean) || !!qd;
  const userSpecs: Spec[] = [
    { key: "username", label: "Username" }, { key: "display_name", label: "Display name" },
    { key: "email", label: "Email" }, { key: "phone", label: "Mobile phone", hint: "E.164, e.g. +15551234567" },
    { key: "password", label: "Password (local users)", type: "password", hint: "Optional if a directory validates passwords, or the policy is OTP-only." },
    { key: "group_id", label: "Group", type: "select", options: refs.groupOpts }, { key: "policy_id", label: "Policy override", type: "select", options: refs.policyOpts },
  ];
  async function bulk(action: string, verb: string) {
    const n = sel.count;
    if (action === "delete" && !(await confirm({ title: `Delete ${n} user${n === 1 ? "" : "s"}?`, body: "All their sign-in methods are removed. Hardware tokens return to inventory. This can't be undone.", confirm: `Delete ${n}`, danger: true }))) return;
    if (action === "disable" && !(await confirm({ title: `Disable ${n} user${n === 1 ? "" : "s"}?`, body: "They can't sign in anywhere until enabled again.", confirm: "Disable", danger: true }))) return;
    setBusy(true);
    try {
      const r = await api("/api/admin/users/bulk", { realm: "staff", body: { ids: sel.ids, action } });
      toast(action === "invite" ? `Enrollment links sent to ${r.emailed} of ${r.count} (others have no email address)` : `${verb} ${r.count} user${r.count === 1 ? "" : "s"}`);
      sel.clear(); res.reload();
    } catch (e: any) { toast(e.message, true); } finally { setBusy(false); }
  }
  async function resetMfa() {
    const n = sel.count;
    if (!(await confirm({ title: `Reset MFA for ${n} user${n === 1 ? "" : "s"}?`, body: "All their sign-in methods are removed; the accounts stay. They enroll again at next sign-in. Hardware tokens return to inventory.", confirm: "Reset MFA", danger: true }))) return;
    setBusy(true);
    try { const r = await api("/api/helpdesk/users/reset-mfa", { realm: "staff", body: { ids: sel.ids } }); toast(`MFA reset for ${r.count} user${r.count === 1 ? "" : "s"}`); sel.clear(); res.reload(); }
    catch (e: any) { toast(e.message, true); } finally { setBusy(false); }
  }
  const total = res.data?.total;
  return (
    <>
      <PageHead title="Users" sub={`${total ?? "…"} users${filtered ? " match" : ""}`} actions={<Can role="admin">
        <button className="btn" onClick={() => download("/api/admin/reports/users.csv", "openmfa-users.csv")}><Icon n="download" size={16} />Credential report</button>
        <button className="btn" onClick={() => setImporting(true)}>Import CSV</button>
        <button className="btn primary" onClick={() => setAdding(true)}><Icon n="plus" size={16} />Add user</button>
      </Can>} />
      <div className="card flush">
        <div className="card-h"><div className="row" style={{ flex: 1, minWidth: 0 }}><Icon n="search" /><input placeholder="Search users…" value={q} onChange={(e) => setQ(e.target.value)} className="search-input" /></div>
          <div className="row"><button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button><span className="small faint">Page {page + 1}</span><button className="btn sm" disabled={(res.data?.items.length || 0) < 100} onClick={() => setPage(page + 1)}>Next</button></div></div>
        <div className="filters">
          <select aria-label="Status" value={f.status} onChange={(e) => setFilter("status", e.target.value)}><option value="">Any status</option><option value="active">Active</option><option value="disabled">Disabled</option><option value="locked">Locked</option></select>
          <select aria-label="Enrollment" value={f.enrolled} onChange={(e) => setFilter("enrolled", e.target.value)}><option value="">Enrolled or not</option><option value="yes">Enrolled</option><option value="no">Not enrolled</option></select>
          <select aria-label="Source" value={f.source} onChange={(e) => setFilter("source", e.target.value)}><option value="">Any source</option><option value="local">Local</option><option value="directory">Directory</option></select>
          <select aria-label="Group" value={f.group_id} onChange={(e) => setFilter("group_id", e.target.value)}><option value="">Any group</option>{refs.groupOpts.filter((g) => g.value != null).map((g) => <option key={g.value} value={g.value!}>{g.label}</option>)}</select>
          {Object.values(f).some(Boolean) && <button className="btn sm ghost" onClick={() => { setF({ status: "", enrolled: "", source: "", group_id: "" }); sel.clear(); }}>Clear filters</button>}
        </div>
        {isAdmin && <BulkBar s={sel} noun="user">
          <button className="btn sm" disabled={busy} onClick={() => bulk("enable", "Enabled")}>Enable</button>
          <button className="btn sm" disabled={busy} onClick={() => bulk("disable", "Disabled")}>Disable</button>
          <button className="btn sm" disabled={busy} onClick={() => bulk("unlock", "Unlocked")}>Unlock</button>
          <button className="btn sm" disabled={busy} onClick={() => bulk("invite", "Invited")}>Send enrollment link</button>
          <button className="btn sm" disabled={busy} onClick={resetMfa}>Reset MFA</button>
          <button className="btn sm danger" disabled={busy} onClick={() => bulk("delete", "Deleted")}>Delete</button>
        </BulkBar>}
        <Err e={res.error} />
        {!res.error && <UserTable users={res.data?.items ?? null} base="/admin" sort={sort} onSort={(x) => { setSort(x); setPage(0); }} sel={isAdmin ? sel : undefined} />}
      </div>
      {adding && <EditModal title="Add user" path="/api/admin/users" specs={userSpecs} initial={{}} onClose={(s) => { setAdding(false); s && res.reload(); }} />}
      {importing && <ImportModal title="Import users" path="/api/admin/users/import" help={<>CSV with a header row: <code>username,email,display_name,phone,group</code>. Existing usernames are skipped. Users then enroll through the portal or an enrollment link.</>} onClose={() => { setImporting(false); res.reload(); }} />}
    </>
  );
}

function AdminUser() {
  const { id } = useParams();
  const nav = useNavigate();
  const toast = useToast();
  const confirm = useConfirm();
  const [edit, setEdit] = useState<any>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [key, setKey] = useState(0);
  const refs = useRefs();
  const specs: Spec[] = [
    { key: "display_name", label: "Display name" }, { key: "email", label: "Email" }, { key: "phone", label: "Mobile phone" },
    { key: "status", label: "Status", type: "select", options: [{ value: "active", label: "Active" }, { value: "disabled", label: "Disabled" }] },
    { key: "group_id", label: "Group", type: "select", options: refs.groupOpts }, { key: "policy_id", label: "Policy override", type: "select", options: refs.policyOpts },
    { key: "password", label: "Set new password (local users only)", type: "password" },
  ];
  async function openEdit() {
    const d = await api(`/api/helpdesk/users/${id}`, { realm: "staff" });
    const u = d.user;
    setEdit({ id: u.id, display_name: u.display_name, email: u.email, phone: u.phone, status: u.status, group_id: u.group_id, policy_id: u.policy_id });
  }
  return (
    <>
      <UserDetail key={key} base="/admin/users" />
      <Can role="admin">
        <div className="card row wrap" style={{ marginTop: 16 }}>
          <b style={{ flex: 1 }}>Administration</b>
          <button className="btn" onClick={openEdit}>Edit profile, group & policy</button>
          <button className="btn" onClick={async () => { const r = await api(`/api/helpdesk/users/${id}/backup-codes`, { realm: "staff", method: "POST" }); setCodes(r.codes); setKey(key + 1); }}>Generate backup codes</button>
          <button className="btn danger" onClick={async () => { if (!(await confirm({ title: "Delete this user?", body: "All their sign-in methods are removed. Hardware tokens return to inventory.", confirm: "Delete user", danger: true }))) return; await api(`/api/admin/users/${id}`, { realm: "staff", method: "DELETE" }); toast("User deleted"); nav("/admin/users"); }}>Delete user</button>
        </div>
      </Can>
      {codes && (
        <Modal title="Backup codes" onClose={() => setCodes(null)} footer={<>
          <button className="btn" onClick={() => { navigator.clipboard?.writeText(codes.join("\n")); toast("Copied"); }}>Copy</button>
          <button className="btn primary" onClick={() => setCodes(null)}>Done</button>
        </>}>
          <div className="alert warn" style={{ marginBottom: 12 }}>Shown once. Share them with the user securely; each code works one time.</div>
          <div className="codes">{codes.map((c) => <span key={c}>{c}</span>)}</div>
        </Modal>
      )}
      {edit && <EditModal title="Edit user" path="/api/admin/users" specs={specs} initial={edit} onClose={(s) => { setEdit(null); s && setKey(key + 1); }} />}
    </>
  );
}

function ImportModal({ title, path, help, onClose, psk }: { title: string; path: string; help: React.ReactNode; onClose: () => void; psk?: boolean }) {
  const f = useRef<HTMLInputElement>(null);
  const [key, setKey] = useState("");
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState("");
  async function go() {
    const file = f.current?.files?.[0];
    if (!file) return;
    const fd = new FormData();
    fd.append("file", file);
    if (psk) fd.append("psk", key);
    try { setRes(await api(path, { realm: "staff", form: fd, method: "POST" })); } catch (e: any) { setErr(e.message); }
  }
  return (
    <Modal title={title} onClose={onClose} footer={res ? <button className="btn primary" onClick={onClose}>Done</button> : <><button className="btn" onClick={onClose}>Cancel</button><button className="btn primary" onClick={go}>Import</button></>}>
      <div className="stack">
        <p className="muted">{help}</p>
        <Err e={err} />
        <input type="file" accept={psk ? ".csv,.xml,.pskc,text/csv,text/xml" : ".csv,text/csv"} ref={f} />
        {psk && <Field label="Pre-shared key (hex), for encrypted PSKC files" hint="Leave blank for CSV or unencrypted PSKC."><input className="mono" value={key} onChange={(e) => setKey(e.target.value)} /></Field>}
        {res && <div className="alert ok">Imported {res.created}{res.skipped !== undefined && `, skipped ${res.skipped}`}.{res.errors?.length > 0 && <ul>{res.errors.map((e: string) => <li key={e}>{e}</li>)}</ul>}</div>}
      </div>
    </Modal>
  );
}

/* ---------------- generic config list ---------------- */
function ConfigList({ title, sub, path, specs, columns, blank, extraActions, editExtra, prefill, onSaved }: {
  title: string; sub: string; path: string; specs: Spec[]; blank: any;
  columns: { label: string; render: (r: any) => React.ReactNode }[];
  extraActions?: (r: any, reload: () => void) => React.ReactNode;
  editExtra?: (v: any, set: (v: any) => void) => React.ReactNode;
  prefill?: any; // a new object opens the Add form with these values
  onSaved?: () => void;
}) {
  const list = useLoad(() => api<any[]>(path, { realm: "staff" }));
  const [edit, setEdit] = useState<any>(null);
  const toast = useToast();
  const confirm = useConfirm();
  useEffect(() => { if (prefill) setEdit({ ...blank, ...prefill }); }, [prefill]);
  return (
    <>
      <PageHead title={title} sub={sub} actions={<Can role="admin"><button className="btn primary" onClick={() => setEdit(blank)}><Icon n="plus" size={16} />Add</button></Can>} />
      <div className="card flush">
        <Err e={list.error} />
        {list.data?.length === 0 ? <Empty title={`No ${title.toLowerCase()} yet`}>Add one to get started.</Empty> : (
          <table className="t">
            <thead><tr>{columns.map((c) => <th key={c.label}>{c.label}</th>)}<th /></tr></thead>
            <tbody>
              {!list.data && <SkeletonRows cols={columns.length + 1} />}{list.data?.map((r) => (
                <tr key={r.id}>
                  {columns.map((c) => <td key={c.label}>{c.render(r)}</td>)}
                  <td style={{ textAlign: "right" }}><Can role="admin"><div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                    {extraActions?.(r, list.reload)}
                    <button className="btn sm" onClick={() => setEdit(r)}>Edit</button>
                    <button className="btn sm danger" onClick={async () => { if (!(await confirm({ title: `Delete ${r.name}?`, confirm: "Delete", danger: true }))) return; try { await api(`${path}/${r.id}`, { realm: "staff", method: "DELETE" }); list.reload(); } catch (e: any) { toast(e.message, true); } }}>Delete</button>
                  </div></Can></td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      {edit && <EditModal title={edit.id ? `Edit ${edit.name}` : `Add to ${title.toLowerCase()}`} path={path} specs={specs} initial={edit} extra={editExtra} onClose={(s) => { setEdit(null); if (s) { list.reload(); onSaved?.(); } }} />}
    </>
  );
}

function Policies() {
  const specs: Spec[] = [
    { key: "name", label: "Name" }, { key: "description", label: "Description" },
    { key: "allowed_methods", label: "Allowed sign-in methods", type: "multi", full: true, options: METHODS.map((m) => ({ value: m, label: METHOD_LABEL[m] })) },
    { key: "first_factor", label: "First factor", type: "select", options: [{ value: "directory", label: "Password (directory or local) + second factor" }, { value: "none", label: "Second factor only (password checked elsewhere)" }] },
    { key: "radius_mode", label: "RADIUS second-factor prompt", type: "select", options: [{ value: "both", label: "Challenge, or code appended to password" }, { value: "challenge", label: "Challenge only (prompt for code)" }, { value: "append", label: "Appended code only (password+123456)" }] },
    { key: "auto_push", label: "Send push automatically when the user has a push device", type: "bool", full: true },
    { key: "push_number_match", label: "Number matching: user must tap the number shown at sign-in", type: "bool", full: true, hint: "Stops approvals of push requests the user didn't start. Over RADIUS this adds one step: the VPN shows the number, the user taps it, then presses Enter." },
    { key: "push_timeout", label: "Push timeout (seconds)", type: "number", hint: "Keep below your VPN/NAS RADIUS timeout." },
    { key: "no_credential_action", label: "Users with no sign-in method", type: "select", options: [{ value: "reject", label: "Reject" }, { value: "allow", label: "Allow (password only) — rollout grace" }, { value: "allow_until", label: "Allow until a date" }] },
    { key: "grace_until", label: "Grace period ends", type: "datetime", show: (v) => v.no_credential_action === "allow_until" },
    { key: "lockout_threshold", label: "Lock after failed attempts", type: "number", hint: "0 disables lockout" },
    { key: "lockout_minutes", label: "Auto-unlock after (minutes)", type: "number", hint: "0 = stay locked until the help desk unlocks" },
    { key: "allow_self_enroll", label: "Users can add methods in the self-service portal", type: "bool" },
    { key: "enroll_requires_invite", label: "Users with no methods need an enrollment link (password alone isn't enough)", type: "bool" },
    { key: "max_credentials", label: "Max methods per user", type: "number" },
    { key: "remember_device_days", label: "Portal: remember device for (days)", type: "number", hint: "0 = always ask for MFA in the self-service portal. Never applies to RADIUS." },
    { key: "temp_code_max_hours", label: "Max temporary code validity (hours)", type: "number" },
    { key: "is_default", label: "Default policy", type: "bool", hint: "Applies when no user, group or RADIUS client policy matches." },
  ];
  return <ConfigList title="Policies" sub="Control which methods are allowed, how RADIUS prompts users, lockout and enrollment. Precedence: user → group → RADIUS client → default."
    path="/api/admin/policies" specs={specs}
    blank={{ name: "", allowed_methods: METHODS, first_factor: "directory", radius_mode: "both", push_timeout: 25, no_credential_action: "reject", lockout_threshold: 5, lockout_minutes: 15, allow_self_enroll: true, max_credentials: 5, temp_code_max_hours: 24, auto_push: false }}
    columns={[
      { label: "Policy", render: (r) => <><b>{r.name}</b> {r.is_default && <Badge kind="info">default</Badge>}<div className="small muted">{r.description}</div></> },
      { label: "Methods", render: (r) => <span className="small">{r.allowed_methods.map((m: string) => METHOD_LABEL[m]).join(", ")}</span> },
      { label: "RADIUS", render: (r) => <span className="small">{r.first_factor === "none" ? "OTP only" : "password + "}{r.radius_mode}{r.auto_push && ", auto-push"}{r.push_number_match && ", number match"}</span> },
      { label: "Lockout", render: (r) => <span className="small">{r.lockout_threshold ? `${r.lockout_threshold} tries / ${r.lockout_minutes || "∞"} min` : "off"}</span> },
    ]} />;
}

function Groups() {
  const refs = useRefs();
  return <ConfigList title="Groups" sub="Group users to apply a policy. Directory users can map from an LDAP group DN." path="/api/admin/groups"
    specs={[{ key: "name", label: "Name" }, { key: "description", label: "Description" }, { key: "policy_id", label: "Policy", type: "select", options: refs.policyOpts }, { key: "ldap_group_dn", label: "LDAP group DN (optional)", full: true, hint: "Direct members of this directory group join this group at sign-in and at each sync, and leave it when they are removed there." },
      { key: "reply_attributes", label: "RADIUS reply attributes on Access-Accept", type: "kv", hint: "One per line, e.g. Class = vpn-admins, Filter-Id = full-access, Tunnel-Private-Group-Id = 20. Use attribute names from the FreeRADIUS dictionary." }]}
    blank={{ name: "", policy_id: null, reply_attributes: {} }}
    columns={[{ label: "Group", render: (r) => <><b>{r.name}</b><div className="small muted">{r.description}</div></> }, { label: "Policy", render: (r) => refs.policyOpts.find((p) => p.value === r.policy_id)?.label },
      { label: "Reply attributes", render: (r) => <span className="small mono">{Object.entries(r.reply_attributes || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "—"}</span> }]} />;
}

function RadiusClients() {
  const refs = useRefs();
  const toast = useToast();
  const [prefill, setPrefill] = useState<any>(null);
  const [saves, setSaves] = useState(0);
  return (
    <>
      <UnknownDevices key={saves} onAdd={(address) => setPrefill({ address })} />
      <ConfigList title="RADIUS clients" prefill={prefill} onSaved={() => setSaves((n) => n + 1)} sub="VPN concentrators, firewalls, Wi-Fi controllers and other NAS devices allowed to send requests. Changes sync to FreeRADIUS within 30 seconds."
        path="/api/admin/radius-clients"
        specs={[
          { key: "name", label: "Short name", hint: "Letters, numbers, - and _" }, { key: "address", label: "IP address or CIDR", hint: "e.g. 10.0.0.5 or 10.0.0.0/24" },
          { key: "secret", label: "Shared secret", type: "password", hint: "Use a long random secret; enter the same one on the device." },
          { key: "nas_type", label: "Device type", type: "select", options: ["other", "cisco", "paloalto", "fortinet", "juniper", "citrix", "pfsense", "ubiquiti", "aruba", "meraki"].map((x) => ({ value: x, label: x })) },
          { key: "policy_id", label: "Policy for this client", type: "select", options: refs.policyOpts }, { key: "enabled", label: "Enabled", type: "bool" },
          { key: "limit_callers", label: "Limit wrong guesses per caller", type: "bool", full: true, hint: "By the address the device sends for each user (Calling-Station-Id). Turn this off if the device sends the same one for everybody." },
          { key: "description", label: "Description", full: true },
        ]}
        blank={{ name: "", address: "", secret: "", nas_type: "other", policy_id: null, enabled: true, limit_callers: true }}
        editExtra={(v, set) => !v.id && <button className="btn sm" onClick={async () => set({ ...v, secret: (await api("/api/admin/radius-clients/generate-secret", { realm: "staff" })).secret })}>Generate a strong secret</button>}
        extraActions={(r) => <button className="btn sm" onClick={async () => { const s = await api(`/api/admin/radius-clients/${r.id}/reveal-secret`, { realm: "staff", method: "POST" }); await navigator.clipboard.writeText(s.secret).catch(() => {}); toast("Secret copied to clipboard"); }}>Copy secret</button>}
        columns={[
          { label: "Client", render: (r) => <><b>{r.name}</b><div className="small muted">{r.description}</div></> },
          { label: "Address", render: (r) => <span className="mono">{r.address}</span> },
          { label: "Type", render: (r) => r.nas_type }, { label: "Policy", render: (r) => refs.policyOpts.find((p) => p.value === r.policy_id)?.label },
          { label: "Status", render: (r) => <Status s={r.enabled ? "active" : "disabled"} /> },
        ]} />
      <div className="card" style={{ marginTop: 16 }}>
        <h2>Device settings</h2>
        <p className="muted small">Point the device at this server on UDP 1812 (auth) and 1813 (accounting), protocol <b>PAP</b>, timeout <b>≥ 30 seconds</b> (60 recommended for push). Users answer the challenge with a code, or type <code>1</code> for push, <code>2</code> for a text, <code>3</code> for a call. Devices that can't show challenges can use an "append" policy: password followed by the 6-digit code.</p>
      </div>
    </>
  );
}

function Directories() {
  const toast = useToast();
  const [test, setTest] = useState<any>(null);
  return (
    <>
      <ConfigList title="Directories" sub="Validate passwords against Active Directory / LDAP and import users. Users are created automatically on first successful sign-in."
        path="/api/admin/directories"
        specs={[
          { key: "name", label: "Name" }, { key: "kind", label: "Type", type: "select", options: [{ value: "ad", label: "Active Directory" }, { value: "ldap", label: "OpenLDAP / other" }, { value: "radius", label: "RADIUS server (NPS, FreeRADIUS…) — password check only" }] },
          { key: "url", label: "Server URL", hint: "LDAP: ldaps://dc1.corp.example.com:636 · RADIUS: 10.0.0.5:1812 (add OpenMFA as a RADIUS client there)", full: true },
          { key: "bind_dn", label: "Service account DN / UPN" }, { key: "bind_password", label: "Service account password / RADIUS shared secret", type: "password" },
          { key: "base_dn", label: "Base DN", full: true }, { key: "user_filter", label: "User lookup filter", hint: "{username} is replaced", full: true },
          { key: "sync_filter", label: "Sync filter", full: true }, { key: "required_group_dn", label: "Only members of group DN (optional)", full: true },
          { key: "nested_groups", label: "Include nested groups", type: "bool", full: true, show: (v) => v.kind !== "radius", hint: "Also count groups inside groups, and Active Directory's primary group. This can let more people in: check the required group and your groups first." },
          { key: "username_attr", label: "Username attribute" }, { key: "display_attr", label: "Display name attribute" },
          { key: "email_attr", label: "Email attribute" }, { key: "phone_attr", label: "Mobile attribute" },
          { key: "start_tls", label: "Use StartTLS (ldap://)", type: "bool" }, { key: "verify_tls", label: "Verify TLS certificate", type: "bool" },
          { key: "auto_provision", label: "Auto-create users on first sign-in", type: "bool" }, { key: "enabled", label: "Enabled", type: "bool" },
          { key: "priority", label: "Priority (lower first)", type: "number" },
          { key: "sync_interval_minutes", label: "Automatic sync every (minutes)", type: "number", hint: "0 = manual only. 60 is a good default." },
        ]}
        blank={{ name: "", kind: "ad", url: "ldaps://", sync_interval_minutes: 60, base_dn: "", user_filter: "(&(objectClass=user)(sAMAccountName={username}))", sync_filter: "(&(objectClass=user)(objectCategory=person))", username_attr: "sAMAccountName", display_attr: "displayName", email_attr: "mail", phone_attr: "mobile", verify_tls: true, nested_groups: true, auto_provision: true, enabled: true, priority: 10 }}
        extraActions={(r, reload) => <>
          <button className="btn sm" onClick={() => setTest(r)}>Test</button>
          <button className="btn sm" onClick={async () => { toast("Sync started…"); const s = await api(`/api/admin/directories/${r.id}/sync`, { realm: "staff", method: "POST" }); toast(s.message, !s.ok); reload(); }}>Sync now</button>
        </>}
        columns={[
          { label: "Directory", render: (r) => <><b>{r.name}</b><div className="small muted mono">{r.url}</div></> },
          { label: "Base DN", render: (r) => <span className="small mono">{r.base_dn}</span> },
          { label: "Last sync", render: (r) => <span className="small">{r.last_sync_at ? `${ago(r.last_sync_at)} — ${r.last_sync_result}` : "never"}</span> },
          { label: "Status", render: (r) => <Status s={r.enabled ? "active" : "disabled"} /> },
        ]} />
      {test && <DirTest d={test} onClose={() => setTest(null)} />}
    </>
  );
}

function DirTest({ d, onClose }: { d: any; onClose: () => void }) {
  const [u, setU] = useState("");
  const [r, setR] = useState<any>(null);
  return (
    <Modal title={`Test ${d.name}`} onClose={onClose} footer={<button className="btn primary" onClick={async () => setR(await api(`/api/admin/directories/${d.id}/test`, { realm: "staff", body: { username: u } }))}>Run test</button>}>
      <div className="stack">
        <Field label="Look up a username (optional)"><input value={u} onChange={(e) => setU(e.target.value)} /></Field>
        {r && <div className={"alert " + (r.ok ? "ok" : "err")}>{r.message}</div>}
        {r?.user && <pre className="secret small">{JSON.stringify(r.user, null, 2)}</pre>}
      </div>
    </Modal>
  );
}

/* ---------------- hardware tokens ---------------- */
function Tokens() {
  const [state, setState] = useState("all");
  const [q, setQ] = useState("");
  const list = useLoad(() => api<any[]>(`/api/admin/tokens?state=${state}&q=${encodeURIComponent(q)}`, { realm: "staff" }), [state, q]);
  const [imp, setImp] = useState(false);
  const [sort, setSort] = useState<Sort>({ k: "serial", dir: "asc" });
  const toast = useToast();
  const confirm = useConfirm();
  const sel = useSelection();
  const isAdmin = can(useStaff(), "admin");
  const rows = sortRows(list.data, sort, { serial: (t) => t.serial, model: (t) => t.model, type: (t) => (t.period ? "TOTP" : "HOTP"), username: (t) => t.username, last_used_at: (t) => t.last_used_at });
  const free = (list.data || []).filter((t) => !t.username).map((t) => t.id);
  async function bulkDelete() {
    const n = sel.count;
    if (!(await confirm({ title: `Delete ${n} token${n === 1 ? "" : "s"}?`, body: "They're removed from inventory and their seeds are destroyed. Assigned tokens are skipped.", confirm: `Delete ${n}`, danger: true }))) return;
    try { const r = await api("/api/admin/tokens/bulk-delete", { realm: "staff", body: { ids: sel.ids } }); toast(`Deleted ${r.deleted}${r.skipped ? `, skipped ${r.skipped} assigned` : ""}`); sel.clear(); list.reload(); }
    catch (e: any) { toast(e.message, true); }
  }
  const th = (label: string, k: string, extra: { desc?: boolean; className?: string } = {}) => <SortTh label={label} k={k} sort={sort} onSort={setSort} {...extra} />;
  return (
    <>
      <PageHead title="Hardware tokens" sub="OATH HOTP/TOTP key fobs and cards. Import seed files from your vendor, then assign to users (help desk) or let users self-register by serial number."
        actions={<Can role="admin"><button className="btn primary" onClick={() => setImp(true)}>Import seed file</button></Can>} />
      <div className="card flush">
        <div className="card-h">
          <div className="tabs" style={{ margin: 0, border: 0 }}>{["all", "unassigned", "assigned"].map((s) => <button key={s} className={state === s ? "on" : ""} onClick={() => { setState(s); sel.clear(); }}>{s}</button>)}</div>
          <input placeholder="Serial…" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 220 }} />
        </div>
        {isAdmin && <BulkBar s={sel} noun="token"><button className="btn sm danger" onClick={bulkDelete}>Delete</button></BulkBar>}
        {list.data?.length === 0 ? <Empty icon="token" title={q || state !== "all" ? "No tokens match" : "No hardware tokens"}>{q || state !== "all" ? "Try another serial or tab." : "Import a seed file from your token vendor to add tokens."}</Empty> : (
          <div className="t-scroll"><table className="t">
            <thead><tr>{isAdmin && <CheckAll s={sel} ids={free} />}{th("Serial", "serial")}{th("Model", "model", { className: "hide-sm" })}{th("Type", "type", { className: "hide-sm" })}{th("Assigned to", "username")}{th("Last used", "last_used_at", { desc: true, className: "hide-sm" })}<th /></tr></thead>
            <tbody>{!rows && <SkeletonRows cols={isAdmin ? 7 : 6} />}{rows?.map((t) => (
              <tr key={t.id} className={sel.sel.has(t.id) ? "sel" : ""}>
                {isAdmin && (t.username ? <td className="t-check" /> : <CheckOne s={sel} id={t.id} label={t.serial} />)}
                <td className="mono">{t.serial}</td><td className="hide-sm">{t.model || "—"}</td>
                <td className="small hide-sm">{t.period ? `TOTP ${t.period}s` : "HOTP"} · {t.digits} digits</td>
                <td>{t.username ? <a href={`/admin/users/${t.user_id}`}>{t.username}</a> : <Badge kind="ok">in stock</Badge>}</td>
                <td className="small muted hide-sm">{ago(t.last_used_at)}</td>
                <td style={{ textAlign: "right" }}>{!t.username && <Can role="admin"><button className="btn sm danger" onClick={async () => { if (await confirm({ title: `Delete token ${t.serial}?`, body: "It is removed from inventory.", confirm: "Delete", danger: true })) { await api(`/api/admin/tokens/${t.id}`, { realm: "staff", method: "DELETE" }); toast("Deleted"); list.reload(); } }}>Delete</button></Can>}</td>
              </tr>
            ))}</tbody>
          </table></div>
        )}
      </div>
      {imp && <ImportModal psk title="Import token seeds" path="/api/admin/tokens/import" onClose={() => { setImp(false); list.reload(); }}
        help={<>PSKC (RFC 6030) XML from your token vendor, plain or encrypted with a pre-shared key, or CSV: <code>serial,secret,format,type,digits,period,algorithm,model</code>. <code>format</code> is <code>hex</code> or <code>base32</code>; <code>type</code> is <code>totp</code> or <code>hotp</code>. Seeds are encrypted at rest. Delete the seed file after import.</>} />}
    </>
  );
}

/* ---------------- audit ---------------- */
function Audit() {
  const [sp] = useSearchParams();
  const [f, setF] = useState({ q: "", category: "", result: "", username: sp.get("username") || "", days: 7 });
  const [page, setPage] = useState(0);
  const toast = useToast();
  const [sort, setSortState] = useState<Sort>({ k: "ts", dir: "desc" });
  const sel = useSelection();
  const qs = `q=${encodeURIComponent(f.q)}&category=${f.category}&result=${f.result}&username=${encodeURIComponent(f.username)}&days=${f.days}`;
  const res = useLoad(() => api(`/api/admin/audit?${qs}&sort=${sort.k}&dir=${sort.dir}&offset=${page * 100}&limit=100`, { realm: "staff" }), [qs, page, sort.k, sort.dir]);
  const setSort = (x: Sort) => { setSortState(x); setPage(0); };
  const th = (label: string, k: string, extra: { desc?: boolean; className?: string } = {}) => <SortTh label={label} k={k} sort={sort} onSort={setSort} {...extra} />;
  const items: any[] = res.data?.items || [];
  function exportSelected() {
    const cols = ["ts", "category", "action", "result", "actor_type", "actor", "username", "method", "source_ip", "client", "detail"];
    const esc = (v: unknown) => { const x = v == null ? "" : String(v); return /[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x; };
    const rows = items.filter((e) => sel.sel.has(e.id));
    const blob = new Blob([[cols.join(","), ...rows.map((e) => cols.map((c) => esc(e[c])).join(","))].join("\n")], { type: "text/csv" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "openmfa-audit-selected.csv"; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  return (
    <>
      <PageHead title="Audit log" sub="Every authentication, self-service change, help desk action and admin change." actions={<button className="btn" onClick={() => download(`/api/admin/audit/export.csv?${qs}`, "openmfa-audit.csv")}><Icon n="download" size={16} />Export CSV</button>} />
      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row wrap" style={{ gap: 6, marginBottom: 12 }}>
          <span className="small muted">Quick filters:</span>
          {AUDIT_PRESETS.map(([label, p]) => <button key={label} className="btn sm" onClick={() => { setF({ q: "", category: "", result: "", username: f.username, days: 30, ...p }); setPage(0); sel.clear(); }}>{label}</button>)}
        </div>
        <div className="grid g4">
          <Field label="Search"><input value={f.q} onChange={(e) => { setF({ ...f, q: e.target.value }); setPage(0); }} placeholder="action, IP, client…" /></Field>
          <Field label="User"><input value={f.username} onChange={(e) => { setF({ ...f, username: e.target.value }); setPage(0); }} /></Field>
          <Field label="Category"><select value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })}><option value="">All</option>{["auth", "portal", "helpdesk", "admin", "system"].map((c) => <option key={c}>{c}</option>)}</select></Field>
          <div className="grid g2">
            <Field label="Result"><select value={f.result} onChange={(e) => setF({ ...f, result: e.target.value })}><option value="">All</option><option>success</option><option>failure</option><option>info</option></select></Field>
            <Field label="Period"><select value={f.days} onChange={(e) => setF({ ...f, days: +e.target.value })}>{[1, 7, 30, 90, 365].map((d) => <option key={d} value={d}>{d} days</option>)}</select></Field>
          </div>
        </div>
      </div>
      <div className="card flush">
        <div className="card-h"><span className="small muted">{res.data?.total ?? 0} events</span><div className="row"><button className="btn sm" disabled={page === 0} onClick={() => setPage(page - 1)}>Prev</button><button className="btn sm" disabled={(res.data?.items.length || 0) < 100} onClick={() => setPage(page + 1)}>Next</button></div></div>
        <BulkBar s={sel} noun="event">
          <button className="btn sm" onClick={exportSelected}><Icon n="download" size={14} />Export selected</button>
          <button className="btn sm" onClick={() => { navigator.clipboard?.writeText(items.filter((e) => sel.sel.has(e.id)).map((e) => `${e.ts}\t${e.action}\t${e.result}\t${e.username}\t${e.actor}\t${e.source_ip}\t${e.detail}`).join("\n")); toast("Copied"); }}>Copy</button>
        </BulkBar>
        {res.data && items.length === 0 ? <Empty icon="log" title="No events match">Widen the period or clear the filters.</Empty> : <div className="t-scroll"><table className="t">
          <thead><tr><CheckAll s={sel} ids={items.map((e) => e.id)} />{th("Time", "ts", { desc: true })}{th("Event", "action")}{th("User", "username")}{th("Actor", "actor", { className: "hide-sm" })}{th("Source", "source_ip", { className: "hide-sm" })}<th className="hide-sm">Detail</th></tr></thead>
          <tbody>{!res.data && <SkeletonRows cols={7} />}{items.map((e: any) => (
            <tr key={e.id} className={sel.sel.has(e.id) ? "sel" : ""}>
              <CheckOne s={sel} id={e.id} label={e.action} />
              <td className="small" style={{ whiteSpace: "nowrap" }}>{fmtDate(e.ts)}</td>
              <td><Status s={e.result} /> <b className="small">{e.action.replace(/_/g, " ")}</b>{e.method && <div className="small muted">{METHOD_LABEL[e.method] || e.method}</div>}</td>
              <td className="small">{e.username}</td>
              <td className="small hide-sm">{e.actor}<div className="faint">{e.actor_type}</div></td>
              <td className="small mono hide-sm">{e.source_ip}<div className="faint">{e.client}</div></td>
              <td className="small muted hide-sm" style={{ maxWidth: 300 }}>{e.detail}</td>
            </tr>
          ))}</tbody>
        </table></div>}
      </div>
    </>
  );
}

/* ---------------- staff ---------------- */
function StaffAccounts() {
  const list = useLoad(() => api<any[]>("/api/admin/staff", { realm: "staff" }));
  const [edit, setEdit] = useState<any>(null);
  const toast = useToast();
  const confirm = useConfirm();
  const roles = [{ value: "helpdesk", label: "Help desk" }, { value: "admin", label: "Administrator" }, { value: "superadmin", label: "Super administrator" }, { value: "auditor", label: "Auditor (read-only)" }];
  const call = async (path: string, method = "POST", msg = "Done") => { try { await api(path, { realm: "staff", method }); toast(msg); list.reload(); } catch (e: any) { toast(e.message, true); } };
  return (
    <>
      <PageHead title="Staff accounts" sub="Help desk agents, administrators and auditors. Staff always sign in with an authenticator app." actions={<Can role="superadmin"><button className="btn primary" onClick={() => setEdit({ role: "helpdesk" })}><Icon n="plus" size={16} />Add staff</button></Can>} />
      <div className="card flush">
        <table className="t">
          <thead><tr><th>Name</th><th>Role</th><th>MFA</th><th>Last sign-in</th><th>Status</th><th /></tr></thead>
          <tbody>{!list.data && <SkeletonRows cols={6} />}{list.data?.map((s) => (
            <tr key={s.id}>
              <td><b>{s.display_name || s.username}</b><div className="small muted">{s.username} {s.email && `· ${s.email}`}</div></td>
              <td><Badge kind="info">{s.role}</Badge></td>
              <td>{s.mfa_enrolled ? <Badge kind="ok">enrolled</Badge> : <Badge kind="warn">at next sign-in</Badge>}{s.passkeys > 0 && <> <Badge>{s.passkeys} passkey{s.passkeys > 1 ? "s" : ""}</Badge></>}</td>
              <td className="small muted">{ago(s.last_login_at)}</td>
              <td><Status s={s.active ? "active" : "disabled"} /></td>
              <td style={{ textAlign: "right" }}><Can role="superadmin"><div className="row" style={{ justifyContent: "flex-end", gap: 6 }}>
                <button className="btn sm" onClick={() => setEdit({ id: s.id, display_name: s.display_name, email: s.email, role: s.role, active: s.active })}>Edit</button>
                <button className="btn sm" onClick={async () => (await confirm({ title: `Reset MFA for ${s.username}?`, body: "Their authenticator and passkeys are removed. They enroll again at next sign-in.", confirm: "Reset MFA", danger: true })) && call(`/api/admin/staff/${s.id}/reset-mfa`, "POST", "MFA reset")}>Reset MFA</button>
                <button className="btn sm danger" onClick={async () => (await confirm({ title: `Delete ${s.username}?`, confirm: "Delete", danger: true })) && call(`/api/admin/staff/${s.id}`, "DELETE", "Deleted")}>Delete</button>
              </div></Can></td>
            </tr>
          ))}</tbody>
        </table>
      </div>
      {edit && <EditModal title={edit.id ? "Edit staff account" : "Add staff account"} path="/api/admin/staff" initial={edit} onClose={(s) => { setEdit(null); s && list.reload(); }}
        specs={[
          ...(edit.id ? [] : [{ key: "username", label: "Username" } as Spec]),
          { key: "display_name", label: "Display name" }, { key: "email", label: "Email" },
          { key: "role", label: "Role", type: "select", options: roles },
          { key: "password", label: edit.id ? "Set temporary password" : "Temporary password", type: "password", hint: "12+ characters. They must change it at first sign-in." },
          ...(edit.id ? [{ key: "active", label: "Active", type: "bool" } as Spec] : []),
        ]} />}
    </>
  );
}

function ApiKeys() {
  const list = useLoad(() => api<any[]>("/api/admin/api-keys", { realm: "staff" }));
  const [name, setName] = useState("");
  const [created, setCreated] = useState("");
  const toast = useToast();
  const confirm = useConfirm();
  return (
    <>
      <PageHead title="API keys" sub="Keys for additional FreeRADIUS servers and integrations. A key with the radius scope can call /api/radius/*." />
      <Can role="superadmin">
        <div className="card row" style={{ marginBottom: 16 }}>
          <input placeholder="Key name, e.g. freeradius-dr-site" value={name} onChange={(e) => setName(e.target.value)} />
          <button className="btn primary" disabled={!name} onClick={async () => { try { const r = await api("/api/admin/api-keys", { realm: "staff", body: { name, scopes: ["radius"] } }); setCreated(r.key); setName(""); list.reload(); } catch (e: any) { toast(e.message, true); } }}>Create key</button>
        </div>
      </Can>
      {created && <div className="alert warn stack" style={{ marginBottom: 16 }}><b>Copy this key now. It won't be shown again.</b><div className="secret mono">{created}</div></div>}
      <div className="card flush">
        <table className="t">
          <thead><tr><th>Name</th><th>Prefix</th><th>Scopes</th><th>Created</th><th>Last used</th><th /></tr></thead>
          <tbody>{!list.data && <SkeletonRows cols={6} />}{list.data?.map((k) => (
            <tr key={k.id}>
              <td><b>{k.name}</b> {k.revoked && <Badge kind="bad">revoked</Badge>}</td><td className="mono">{k.prefix}…</td><td>{k.scopes.join(", ")}</td>
              <td className="small">{fmtDate(k.created_at)}<div className="faint">{k.created_by}</div></td><td className="small muted">{ago(k.last_used_at)}</td>
              <td style={{ textAlign: "right" }}>{!k.revoked && <Can role="superadmin"><button className="btn sm danger" onClick={async () => { if (await confirm({ title: "Revoke this API key?", body: "Anything using it stops working immediately.", confirm: "Revoke", danger: true })) { await api(`/api/admin/api-keys/${k.id}/revoke`, { realm: "staff", method: "POST" }); list.reload(); } }}>Revoke</button></Can>}</td>
            </tr>
          ))}</tbody>
        </table>
        {list.data?.length === 0 && <Empty icon="api" title="No API keys">The default FreeRADIUS container uses <code>OPENMFA_RADIUS_API_KEY</code>. Create keys here for other integrations.</Empty>}
      </div>
    </>
  );
}

function PortalQr() {
  const q = useLoad(() => api("/api/admin/portal-qr", { realm: "staff" }));
  if (!q.data) return null;
  const print = () => {
    const w = window.open("", "_blank");
    if (!w) return;
    w.document.write(`<html><body style="font-family:system-ui;text-align:center;padding:40px"><h1>Set up sign-in verification</h1><p style="font-size:18px">Scan with your phone camera, sign in, and add a sign-in method.</p><img src="${q.data.qr}" style="width:320px"/><p style="font-size:16px">${q.data.url}</p></body></html>`);
    w.document.close();
    w.print();
  };
  return (
    <div className="card row wrap" style={{ marginBottom: 16, alignItems: "center" }}>
      <img className="qr" src={q.data.qr} alt="Portal QR code" />
      <div className="stack" style={{ flex: 1 }}>
        <h2 style={{ margin: 0 }}>Enrollment QR code</h2>
        <p className="muted">Users scan this to open the self-service portal, sign in and add a sign-in method. Put it on posters, onboarding emails or badges. Personal one-time QR codes come from the help desk's <b>Enrollment link</b>.</p>
        <div className="mono small">{q.data.url}</div>
        <div className="row"><button className="btn primary" onClick={print}>Print poster</button><a className="btn" href={q.data.qr} download="enroll-qr.svg">Download QR</a></div>
      </div>
    </div>
  );
}

const AUDIT_PRESETS: [string, Partial<{ q: string; category: string; result: string; days: number }>][] = [
  ["Methods added", { q: "credential_added" }], ["Enrollment links", { q: "enrollment_invite_sent" }],
  ["Temporary codes", { q: "temp_code" }], ["MFA resets", { q: "mfa_reset" }], ["Users deleted", { q: "user_deleted" }],
  ["Emergency mode", { q: "emergency" }], ["Rejected sign-ins today", { category: "auth", result: "failure", days: 1 }],
];

/* ---------------- settings ---------------- */
function LogoUpload() {
  const brand = useBrand();
  const reload = useBrandReload();
  const toast = useToast();
  const confirm = useConfirm();
  const f = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  async function upload(file: File) {
    if (file.size > 256 * 1024) return toast("Logo must be 256 KB or smaller", true);
    const fd = new FormData();
    fd.append("file", file);
    setBusy(true);
    try { await api("/api/admin/settings/branding/logo", { realm: "staff", method: "POST", form: fd }); toast("Logo updated"); reload(); }
    catch (e: any) { toast(e.message, true); }
    finally { setBusy(false); if (f.current) f.current.value = ""; }
  }
  async function remove() {
    if (!(await confirm({ title: "Remove the logo?", body: "Sign-in pages and consoles go back to the default mark.", confirm: "Remove", danger: true }))) return;
    try { await api("/api/admin/settings/branding/logo", { realm: "staff", method: "DELETE" }); toast("Logo removed"); reload(); } catch (e: any) { toast(e.message, true); }
  }
  return (
    <div className="card row wrap" style={{ marginBottom: 16 }}>
      <div className="logo-preview">{brand.logo_url ? <img src={brand.logo_url} alt="Current logo" /> : <span className="faint small">No logo</span>}</div>
      <div style={{ flex: 1, minWidth: 200 }}><b>Logo</b><div className="small muted">PNG, JPEG or WebP, up to 256 KB. Shown on sign-in pages, the user portal and the consoles. A wide logo about 40 px tall works best.</div></div>
      <input ref={f} type="file" accept="image/png,image/jpeg,image/webp" hidden onChange={(e) => e.target.files?.[0] && upload(e.target.files[0])} />
      <button className="btn" disabled={busy} onClick={() => f.current?.click()}>{brand.logo_url ? "Replace" : "Upload"}</button>
      {brand.logo_url && <button className="btn danger" onClick={remove}>Remove</button>}
    </div>
  );
}

function Settings() {
  const s = useLoad(() => api("/api/admin/settings", { realm: "staff" }));
  const [tab, setTab] = useState("branding");
  const [v, setV] = useState<any>(null);
  const [testTo, setTestTo] = useState("");
  const toast = useToast();
  useEffect(() => { if (s.data) setV(s.data[tab]); }, [s.data, tab]);
  const specs: Record<string, Spec[]> = {
    branding: [
      { key: "org_name", label: "Organization name" }, { key: "product_name", label: "Portal title" },
      { key: "primary_color", label: "Brand color", hint: "Hex, e.g. #1f4fd1" }, { key: "support_email", label: "Help desk email" },
      { key: "support_phone", label: "Help desk phone" }, { key: "portal_message", label: "Portal welcome message", full: true },
    ],
    sms: [
      { key: "provider", label: "Provider", type: "select", options: [{ value: "console", label: "Console (log only — testing)" }, { value: "twilio", label: "Twilio (SMS and voice)" }, { value: "webhook", label: "HTTP gateway (SMS and voice)" }] },
      { key: "webhook_url", label: "Gateway address", hint: "Each message is sent as a JSON POST: type, to, message, code.", full: true, show: (x) => x.provider === "webhook" },
      { key: "webhook_token", label: "Bearer token", type: "password", hint: "Optional. Sent in the Authorization header.", show: (x) => x.provider === "webhook" },
      { key: "twilio_from", label: "From number", show: (x) => x.provider === "twilio" },
      { key: "twilio_sid", label: "Account SID", show: (x) => x.provider === "twilio" }, { key: "twilio_token", label: "Auth token", type: "password", show: (x) => x.provider === "twilio" },
      { key: "message", label: "Text message template", full: true, hint: "{org} and {code} are replaced" },
    ],
    email: [
      { key: "provider", label: "Provider", type: "select", options: [{ value: "console", label: "Console (log only — testing)" }, { value: "smtp", label: "SMTP" }] },
      { key: "from_addr", label: "From address" }, { key: "host", label: "SMTP host" }, { key: "port", label: "Port", type: "number" },
      { key: "username", label: "Username" }, { key: "password", label: "Password", type: "password" }, { key: "starttls", label: "Use STARTTLS", type: "bool" },
    ],
    enrollment: [{ key: "invite_hours", label: "Enrollment link validity (hours)", type: "number" }, { key: "issuer", label: "Name shown in authenticator apps" }],
    alerts: [
      { key: "emails", label: "Email alerts to", hint: "Comma-separated addresses. Uses the Email settings.", full: true },
      { key: "webhook_url", label: "Webhook URL", hint: "Slack or Teams incoming webhook, or any endpoint accepting JSON.", full: true },
      { key: "on_push_denied", label: "A user denies a push or picks the wrong number", type: "bool", full: true },
      { key: "on_lockout", label: "A user is locked out", type: "bool", full: true },
      { key: "on_staff_login_failure", label: "A staff sign-in fails", type: "bool", full: true },
      { key: "on_temp_code", label: "The help desk issues a temporary code", type: "bool", full: true },
    ],
    syslog: [
      { key: "enabled", label: "Forward audit events to syslog / SIEM", type: "bool", full: true },
      { key: "host", label: "Host" }, { key: "port", label: "Port", type: "number" },
      { key: "protocol", label: "Protocol", type: "select", options: [{ value: "udp", label: "UDP" }, { value: "tcp", label: "TCP" }] },
      { key: "format", label: "Format", type: "select", options: [{ value: "rfc5424", label: "RFC 5424" }, { value: "rfc3164", label: "RFC 3164 (BSD)" }] },
    ],
  };
  if (!s.data || !v) return s.error ? <Err e={s.error} /> : <SkeletonCard lines={6} />;
  return (
    <>
      <PageHead title="Settings" />
      <div className="tabs">{[["branding", "Branding"], ["sms", "SMS & voice"], ["email", "Email"], ["enrollment", "Enrollment"], ["alerts", "Alerts"], ["syslog", "Syslog / SIEM"]].map(([k, l]) => <button key={k} className={tab === k ? "on" : ""} onClick={() => setTab(k)}>{l}</button>)}</div>
      {tab === "enrollment" && <PortalQr />}
      {tab === "branding" && <LogoUpload />}
      <div className="card stack">
        <FormFields specs={specs[tab]} value={v} onChange={setV} />
        <div className="row">
          <button className="btn primary" onClick={async () => { try { await api(`/api/admin/settings/${tab}`, { realm: "staff", method: "PUT", body: v }); toast("Settings saved"); s.reload(); } catch (e: any) { toast(e.message, true); } }}>Save</button>
          {(tab === "alerts" || tab === "syslog") && <>
            <span style={{ flex: 1 }} />
            <span className="small faint">Save first, then</span>
            <button className="btn" onClick={async () => { const r = await api(`/api/admin/settings/test/${tab === "alerts" ? "alert" : "syslog"}`, { realm: "staff", body: { to: "" } }); toast(r.message, !r.ok); }}>Send test</button>
          </>}
          {(tab === "sms" || tab === "email") && <>
            <span style={{ flex: 1 }} />
            <input style={{ maxWidth: 240 }} placeholder={tab === "sms" ? "+15551234567" : "you@example.com"} value={testTo} onChange={(e) => setTestTo(e.target.value)} />
            {(tab === "sms" ? ["sms", "voice"] : ["email"]).map((k) => <button key={k} className="btn" disabled={!testTo} onClick={async () => { const r = await api(`/api/admin/settings/test/${k}`, { realm: "staff", body: { to: testTo } }); toast(r.message, !r.ok); }}>Send test {k}</button>)}
          </>}
        </div>
      </div>
    </>
  );
}

import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ago, api, fmtDate } from "../api";
import { useStaff } from "../staff/ctx";
import { can, PageHead } from "../staff/Shell";
import { Badge, BulkBar, CheckAll, CheckOne, Empty, Err, Icon, SkeletonCard, Sort, SortTh, sortRows, useConfirm, useLoad, useSelection, useToast } from "../ui";

function csv(name: string, cols: string[], rows: Record<string, unknown>[]) {
  const esc = (v: unknown) => { const x = v == null ? "" : String(v); return /[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x; };
  const a = document.createElement("a");
  a.href = URL.createObjectURL(new Blob([[cols.join(","), ...rows.map((r) => cols.map((c) => esc(r[c])).join(","))].join("\n")], { type: "text/csv" }));
  a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

/** Section card with a title, optional actions, and a "show more" for long tables. */
function Section({ title, sub, actions, children }: { title: string; sub?: string; actions?: React.ReactNode; children: React.ReactNode }) {
  return <div className="card flush" style={{ marginBottom: 16 }}>
    <div className="card-h"><div><h2 style={{ margin: 0 }}>{title}</h2>{sub && <div className="small muted">{sub}</div>}</div>{actions && <div className="row wrap">{actions}</div>}</div>
    {children}
  </div>;
}
function More({ n, shown, setShown }: { n: number; shown: number; setShown: (n: number) => void }) {
  return n > shown ? <button className="btn sm ghost block" onClick={() => setShown(shown + 200)}>Show more ({n - shown} left)</button> : null;
}

export function Reports({ base }: { base: string }) {
  const [days, setDays] = useState(90);
  const r = useLoad(() => api<any>(`/api/helpdesk/reports?days=${days}`, { realm: "staff" }), [days]);
  if (!r.data) return <><PageHead title="Reports" />{r.error ? <Err e={r.error} /> : <><SkeletonCard lines={2} /><SkeletonCard lines={8} /></>}</>;
  const d = r.data;
  const s = d.summary;
  const tiles: [string, number, string?][] = [
    ["Users", s.total], ["Enrolled", s.enrolled, "ok"], ["Not enrolled", s.not_enrolled, s.not_enrolled ? "warn" : undefined],
    ["Enrolled, last 7 days", s.enrolled_7d], ["Last 30 days", s.enrolled_30d], ["Last 90 days", s.enrolled_90d],
    ["Stale (no sign-in 90+ days)", s.stale_90d], ["Active temporary codes", s.active_temp_codes, s.active_temp_codes ? "warn" : undefined], ["Unassigned tokens", s.unassigned_tokens],
  ];
  return (
    <>
      <PageHead title="Reports" sub="Enrollment status and help desk activity" />
      <div className="kpis">{tiles.map(([l, v, k]) => <div key={l} className={"kpi" + (k ? " " + k : "")}><b>{v}</b><span>{l}</span></div>)}</div>
      <EnrollmentStatus users={d.users} base={base} reload={r.reload} />
      <Stale rows={d.stale} base={base} />
      <Section title="Help desk activity by agent" sub={`Last ${days} days`} actions={<select value={days} onChange={(e) => setDays(+e.target.value)} style={{ width: "auto" }}>{[7, 30, 90, 365].map((n) => <option key={n} value={n}>Last {n} days</option>)}</select>}>
        {d.agents.length === 0 ? <Empty title="No help desk activity in this period" /> : <div className="t-scroll"><table className="t">
          <thead><tr><th>Agent</th><th>Registrations</th><th>Links sent</th><th>Temp codes issued</th><th>Temp codes revoked</th><th>MFA resets</th><th>All actions</th><th className="hide-sm">Last action</th></tr></thead>
          <tbody>{d.agents.map((a: any) => <tr key={a.agent}><td><b>{a.agent}</b></td><td>{a.registrations}</td><td>{a.links}</td><td>{a.temp_issued}</td><td>{a.temp_revoked}</td><td>{a.resets}</td><td>{a.total}</td><td className="small muted hide-sm">{ago(a.last)}</td></tr>)}</tbody>
        </table></div>}
      </Section>
      <EventTable title="Temporary codes issued" sub="Latest 100" rows={d.temp_codes} file="openmfa-temp-codes.csv" cols={["User", "Issued by", "Details", "Issued"]} />
      <EventTable title="Recent enrollments" sub="Latest 50 sign-in methods added" rows={d.enrollments} file="openmfa-enrollments.csv" cols={["User", "Added by", "Method", "When"]} />
    </>
  );
}

function EnrollmentStatus({ users, base, reload }: { users: any[]; base: string; reload: () => void }) {
  const [q, setQ] = useState("");
  const [f, setF] = useState("");
  const [sort, setSort] = useState<Sort>({ k: "display_name", dir: "asc" });
  const [shown, setShown] = useState(200);
  const sel = useSelection();
  const nav = useNavigate();
  const toast = useToast();
  const confirm = useConfirm();
  const staff = useStaff();
  const writer = can(staff, "helpdesk");
  const ql = q.toLowerCase();
  const rows = sortRows(users.filter((u) => (!f || (f === "yes") === u.enrolled) && (!ql || [u.username, u.display_name, u.email].some((x) => (x || "").toLowerCase().includes(ql)))), sort, {
    display_name: (u) => (u.display_name || u.username).toLowerCase(), username: (u) => u.username, email: (u) => u.email, enrolled: (u) => (u.enrolled ? 1 : 0), enrolled_on: (u) => u.enrolled_on, last_auth_at: (u) => u.last_auth_at,
  })!;
  const th = (l: string, k: string, extra: { desc?: boolean; className?: string } = {}) => <SortTh label={l} k={k} sort={sort} onSort={setSort} {...extra} />;
  async function reset() {
    const n = sel.count;
    if (!(await confirm({ title: `Reset MFA for ${n} user${n === 1 ? "" : "s"}?`, body: "All their sign-in methods are removed. They can't sign in to protected apps until they enroll again. Hardware tokens return to inventory. The accounts stay.", confirm: "Reset MFA", danger: true }))) return;
    try { const r = await api("/api/helpdesk/users/reset-mfa", { realm: "staff", body: { ids: sel.ids } }); toast(`MFA reset for ${r.count} user${r.count === 1 ? "" : "s"}`); sel.clear(); reload(); } catch (e: any) { toast(e.message, true); }
  }
  return (
    <Section title="Enrollment status" sub={`${rows.length} of ${users.length} users`} actions={<button className="btn sm" onClick={() => csv("openmfa-enrollment.csv", ["username", "display_name", "email", "status", "enrolled", "enrolled_on", "last_auth_at"], rows)}><Icon n="download" size={14} />CSV</button>}>
      <div className="filters">
        <input className="search-input" style={{ flex: 1, minWidth: 160, border: "1px solid var(--field-line)" }} placeholder="Filter by name, username or email…" value={q} onChange={(e) => { setQ(e.target.value); setShown(200); }} />
        <select aria-label="Enrollment" value={f} onChange={(e) => { setF(e.target.value); sel.clear(); }}><option value="">All users</option><option value="yes">Enrolled only</option><option value="no">Not enrolled only</option></select>
      </div>
      {writer && <BulkBar s={sel} noun="user"><button className="btn sm danger" onClick={reset}>Reset MFA</button></BulkBar>}
      {rows.length === 0 ? <Empty icon="search" title="No users match" /> : <div className="t-scroll"><table className="t">
        <thead><tr>{writer && <CheckAll s={sel} ids={rows.filter((u) => u.enrolled).slice(0, shown).map((u) => u.id)} />}{th("Name", "display_name")}{th("Username", "username", { className: "hide-sm" })}{th("Email", "email", { className: "hide-sm" })}{th("Status", "enrolled")}{th("Enrolled on", "enrolled_on", { desc: true, className: "hide-sm" })}{th("Last sign-in", "last_auth_at", { desc: true, className: "hide-sm" })}</tr></thead>
        <tbody>{rows.slice(0, shown).map((u) => (
          <tr key={u.id} className={"click" + (sel.sel.has(u.id) ? " sel" : "")} onClick={() => nav(`${base}/users/${u.id}`)}>
            {writer && (u.enrolled ? <CheckOne s={sel} id={u.id} label={u.username} /> : <td className="t-check" />)}
            <td><b>{u.display_name || u.username}</b></td><td className="mono small hide-sm">{u.username}</td><td className="small muted hide-sm">{u.email}</td>
            <td>{u.enrolled ? <Badge kind="ok">Enrolled</Badge> : <Badge kind="warn">Not enrolled</Badge>}</td>
            <td className="small hide-sm">{u.enrolled_on ? fmtDate(u.enrolled_on) : "—"}</td><td className="small muted hide-sm">{ago(u.last_auth_at)}</td>
          </tr>))}</tbody>
      </table></div>}
      <More n={rows.length} shown={shown} setShown={setShown} />
    </Section>
  );
}

function Stale({ rows, base }: { rows: any[]; base: string }) {
  const [shown, setShown] = useState(50);
  const nav = useNavigate();
  return (
    <Section title="Stale enrollments" sub="Enrolled, but no sign-in for 90 days or more. Candidates for an MFA reset or account review." actions={rows.length > 0 && <button className="btn sm" onClick={() => csv("openmfa-stale.csv", ["username", "enrolled_on", "days_enrolled", "last_auth_at"], rows)}><Icon n="download" size={14} />CSV</button>}>
      {rows.length === 0 ? <Empty icon="check" title="No stale enrollments" /> : <div className="t-scroll"><table className="t">
        <thead><tr><th>Username</th><th>Enrolled on</th><th>Days enrolled</th><th>Last sign-in</th></tr></thead>
        <tbody>{rows.slice(0, shown).map((u) => <tr key={u.id} className="click" onClick={() => nav(`${base}/users/${u.id}`)}><td className="mono">{u.username}</td><td className="small">{fmtDate(u.enrolled_on)}</td><td>{u.days_enrolled}</td><td className="small muted">{u.last_auth_at ? fmtDate(u.last_auth_at) : "never"}</td></tr>)}</tbody>
      </table></div>}
      <More n={rows.length} shown={shown} setShown={setShown} />
    </Section>
  );
}

function EventTable({ title, sub, rows, cols, file }: { title: string; sub: string; rows: any[]; cols: string[]; file: string }) {
  return (
    <Section title={title} sub={sub} actions={rows.length > 0 && <button className="btn sm" onClick={() => csv(file, ["ts", "username", "actor", "actor_type", "detail"], rows)}><Icon n="download" size={14} />CSV</button>}>
      {rows.length === 0 ? <Empty title="Nothing yet" /> : <div className="t-scroll"><table className="t">
        <thead><tr>{cols.map((c, i) => <th key={c} className={i === 2 ? "hide-sm" : ""}>{c}</th>)}</tr></thead>
        <tbody>{rows.map((e, i) => <tr key={i}><td className="mono small">{e.username}</td><td className="small">{e.actor_type === "staff" ? e.actor : <span className="faint">self-service</span>}</td><td className="small muted hide-sm">{e.detail}</td><td className="small muted">{fmtDate(e.ts)}</td></tr>)}</tbody>
      </table></div>}
    </Section>
  );
}


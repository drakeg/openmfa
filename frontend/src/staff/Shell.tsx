import { FormEvent, ReactNode, useEffect, useState } from "react";
import { NavLink } from "react-router-dom";
import { api, session } from "../api";
import { CodeInput, Err, Field, Icon, Logo, Modal, useBrand, useToast } from "../ui";

export type Staff = { id: number; username: string; display_name: string; role: string; must_change_password: boolean };
export type NavItem = { to: string; label: string; icon: string; minRole?: string; section?: string };
const RANK: Record<string, number> = { auditor: 0, helpdesk: 1, admin: 2, superadmin: 3 };
export const can = (s: Staff | null, role: string) => !!s && RANK[s.role] >= RANK[role];

export function StaffGate({ title, minRole, children }: { title: string; minRole: string; children: (s: Staff) => ReactNode }) {
  const [staff, setStaff] = useState<Staff | null>(null);
  const [checked, setChecked] = useState(false);
  useEffect(() => {
    if (!session.get("staff")) return setChecked(true);
    api<Staff>("/api/staff/me", { realm: "staff" }).then(setStaff).catch(() => {}).finally(() => setChecked(true));
    const h = (e: Event) => (e as CustomEvent).detail === "staff" && setStaff(null);
    window.addEventListener("omfa:signedout", h);
    return () => window.removeEventListener("omfa:signedout", h);
  }, []);
  if (!checked) return null;
  if (!staff) return <StaffLogin title={title} onDone={setStaff} />;
  if (RANK[staff.role] < RANK[minRole] && !(minRole === "admin" && staff.role === "auditor"))
    return (
      <div className="auth-page"><div className="card auth-card stack">
        <h2>No access</h2><p className="muted">Your role ({staff.role}) can't open the {title}.</p>
        <div className="row"><a className="btn" href="/helpdesk">Go to help desk</a><button className="btn ghost" onClick={() => { session.clear("staff"); setStaff(null); }}>Sign out</button></div>
      </div></div>
    );
  return <>{children(staff)}{staff.must_change_password && <ChangePassword forced onDone={() => setStaff({ ...staff, must_change_password: false })} />}</>;
}

function StaffLogin({ title, onDone }: { title: string; onDone: (s: Staff) => void }) {
  const b = useBrand();
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [step, setStep] = useState<any>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  async function first(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try { setStep(await api("/api/staff/login", { body: { username: u, password: p } })); } catch (e: any) { setErr(e.message); }
  }
  async function second(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try {
      const r = await api("/api/staff/login/verify", { body: { ticket: step.ticket, code } });
      session.set("staff", r.token);
      onDone(r.staff);
    } catch (e: any) { setErr(e.message); setCode(""); }
  }
  return (
    <div className="auth-page" style={{ background: "linear-gradient(180deg,#0f1b3d,#1a2a5c)" }}>
      <div className="auth-card">
        <div className="logo" style={{ color: "#fff" }}><Logo /> <div>{title}<div className="small" style={{ color: "#8ea0d6", fontWeight: 500 }}>{b.org_name} · {b.product_name}</div></div></div>
        <div className="card">
          {!step ? (
            <form className="stack" onSubmit={first}>
              <h1>Staff sign-in</h1>
              <Err e={err} />
              <Field label="Username"><input autoFocus value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" /></Field>
              <Field label="Password"><input type="password" value={p} onChange={(e) => setP(e.target.value)} autoComplete="current-password" /></Field>
              <button className="btn primary block lg">Continue</button>
            </form>
          ) : (
            <form className="stack" onSubmit={second}>
              {step.enroll_required ? (
                <>
                  <h1>Set up staff MFA</h1>
                  <p className="muted">Staff accounts require an authenticator app. Scan this code, then enter the 6-digit code.</p>
                  <div style={{ textAlign: "center" }}><img className="qr" src={step.qr} alt="QR" /></div>
                  <div className="secret mono small">{step.secret}</div>
                </>
              ) : <><h1>Verification code</h1><p className="muted">Enter the code from your authenticator app.</p></>}
              <Err e={err} />
              <CodeInput value={code} onChange={setCode} />
              <button className="btn primary block lg" disabled={code.length < 6}>Sign in</button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

export function ChangePassword({ forced, onDone }: { forced?: boolean; onDone: () => void }) {
  const [cur, setCur] = useState("");
  const [n1, setN1] = useState("");
  const [n2, setN2] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  async function go() {
    if (n1 !== n2) return setErr("Passwords don't match");
    try { await api("/api/staff/password", { realm: "staff", body: { current_password: cur, new_password: n1 } }); toast("Password changed"); onDone(); } catch (e: any) { setErr(e.message); }
  }
  return (
    <Modal title={forced ? "Choose a new password" : "Change password"} onClose={forced ? () => {} : onDone} footer={<button className="btn primary" onClick={go}>Save password</button>}>
      <div className="stack">
        {forced && <div className="alert warn">You're using a temporary password. Set your own before continuing.</div>}
        <Err e={err} />
        <Field label="Current password"><input type="password" value={cur} onChange={(e) => setCur(e.target.value)} /></Field>
        <Field label="New password" hint="At least 12 characters."><input type="password" value={n1} onChange={(e) => setN1(e.target.value)} /></Field>
        <Field label="Confirm new password"><input type="password" value={n2} onChange={(e) => setN2(e.target.value)} /></Field>
      </div>
    </Modal>
  );
}

export function Shell({ staff, title, nav, children }: { staff: Staff; title: string; nav: NavItem[]; children: ReactNode }) {
  const [pw, setPw] = useState(false);
  let lastSection = "";
  return (
    <div className="shell">
      <aside className="side">
        <div className="brandmark"><Logo size={28} /><div>OpenMFA<small>{title}</small></div></div>
        {nav.filter((n) => !n.minRole || can(staff, n.minRole)).map((n) => {
          const head = n.section && n.section !== lastSection ? <div className="sect">{n.section}</div> : null;
          lastSection = n.section || lastSection;
          return (
            <div key={n.to}>
              {head}
              <NavLink to={n.to} end className={({ isActive }) => (isActive ? "active" : "")}><Icon n={n.icon} size={17} />{n.label}</NavLink>
            </div>
          );
        })}
        <div className="foot">
          <div style={{ color: "#fff", fontWeight: 600 }}>{staff.display_name}</div>
          <div style={{ color: "#8ea0d6" }}>{staff.role}</div>
          <div className="row" style={{ marginTop: 8, gap: 6 }}>
            <button className="btn sm ghost" style={{ color: "#c7d2fe" }} onClick={() => setPw(true)}>Password</button>
            <button className="btn sm ghost" style={{ color: "#c7d2fe" }} onClick={() => { session.clear("staff"); location.reload(); }}>Sign out</button>
          </div>
        </div>
      </aside>
      <main className="main">{children}</main>
      {pw && <ChangePassword onDone={() => setPw(false)} />}
    </div>
  );
}

export function PageHead({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return <div className="pagehead"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>{actions && <div className="row wrap">{actions}</div>}</div>;
}

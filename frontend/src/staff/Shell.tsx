import { FormEvent, ReactNode, useEffect, useState } from "react";
import { NavLink } from "react-router-dom";
import { ago, api, session } from "../api";
import { createPasskey, usePasskey, webauthnSupported } from "../webauthn";
import { CodeInput, Err, Field, Icon, Logo, Modal, Skeleton, ThemeToggle, useBrand, useToast } from "../ui";
import { EmergencyBanner, EmergencyProvider } from "./Emergency";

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
  const [setup, setSetup] = useState<boolean | null>(null);
  useEffect(() => { api<{ needed: boolean }>("/api/staff/setup").then((r) => setSetup(r.needed)).catch(() => setSetup(false)); }, []);
  async function first(e: FormEvent) {
    e.preventDefault();
    setErr("");
    try { setStep(await api("/api/staff/login", { body: { username: u, password: p } })); } catch (e: any) { setErr(e.message); }
  }
  async function withPasskey() {
    setErr("");
    try {
      const b = await api("/api/staff/login/webauthn/begin", { body: { ticket: step.ticket } });
      const credential = await usePasskey(b.options);
      const r = await api("/api/staff/login/webauthn/finish", { body: { ticket: step.ticket, wa_ticket: b.wa_ticket, credential } });
      session.set("staff", r.token);
      onDone(r.staff);
    } catch (e: any) { setErr(e.name === "NotAllowedError" ? "Passkey sign-in was cancelled." : e.message); }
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
          {setup === null ? <div className="stack" aria-busy><Skeleton w="50%" h={20} /><Skeleton /><Skeleton /></div> : setup && !step ? (
            <FirstAdmin onCreated={(s) => { setSetup(false); setStep(s); }} onExists={() => setSetup(false)} />
          ) : !step ? (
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
              {step.passkey && webauthnSupported() && <button type="button" className="btn block lg" onClick={withPasskey}><Icon n="key" size={17} /> Use a passkey instead</button>}
            </form>
          )}
        </div>
      </div>
    </div>
  );
}

/** Shown while the server has no staff account at all: creates the first administrator, then goes straight to the authenticator step. */
function FirstAdmin({ onCreated, onExists }: { onCreated: (step: any) => void; onExists: () => void }) {
  const [u, setU] = useState("");
  const [mail, setMail] = useState("");
  const [p1, setP1] = useState("");
  const [p2, setP2] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  async function go(e: FormEvent) {
    e.preventDefault();
    if (p1 !== p2) return setErr("Passwords don't match");
    setErr(""); setBusy(true);
    try { onCreated(await api("/api/staff/setup", { body: { username: u, email: mail, password: p1 } })); } catch (e: any) {
      if (e.status === 409) { toast(e.message, true); onExists(); } else setErr(e.message);
    }
    setBusy(false);
  }
  return (
    <form className="stack" onSubmit={go}>
      <h1>Create the administrator</h1>
      <p className="muted">This server has no administrator yet. The account you create here has full access.</p>
      <Err e={err} />
      <Field label="Username"><input autoFocus required value={u} onChange={(e) => setU(e.target.value)} autoComplete="username" /></Field>
      <Field label="Email (optional)"><input type="email" value={mail} onChange={(e) => setMail(e.target.value)} autoComplete="email" /></Field>
      <Field label="Password" hint="At least 12 characters."><input type="password" required value={p1} onChange={(e) => setP1(e.target.value)} autoComplete="new-password" /></Field>
      <Field label="Confirm password"><input type="password" required value={p2} onChange={(e) => setP2(e.target.value)} autoComplete="new-password" /></Field>
      <button className="btn primary block lg" disabled={busy}>Create administrator</button>
    </form>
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

type Passkey = { id: string; name: string; created_at: string; last_used_at: string | null };

/** Staff passkeys: a faster, phishing-resistant alternative to the authenticator code at console sign-in. */
function StaffPasskeys({ onDone }: { onDone: () => void }) {
  const [list, setList] = useState<Passkey[] | null>(null);
  const [name, setName] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  const load = () => api<Passkey[]>("/api/staff/passkeys", { realm: "staff" }).then(setList).catch((e) => setErr(e.message));
  useEffect(() => { load(); }, []);
  async function add() {
    setErr(""); setBusy(true);
    try {
      const b = await api("/api/staff/passkeys/begin", { realm: "staff", method: "POST" });
      const credential = await createPasskey(b.options);
      await api("/api/staff/passkeys/finish", { realm: "staff", body: { wa_ticket: b.wa_ticket, credential, name } });
      setName(""); toast("Passkey added"); load();
    } catch (e: any) { setErr(e.name === "NotAllowedError" ? "Passkey setup was cancelled." : e.message); }
    setBusy(false);
  }
  async function remove(p: Passkey) {
    try { await api(`/api/staff/passkeys/${p.id}`, { realm: "staff", method: "DELETE" }); toast("Passkey removed"); load(); } catch (e: any) { setErr(e.message); }
  }
  return (
    <Modal title="Your passkeys" onClose={onDone} footer={<button className="btn" onClick={onDone}>Done</button>}>
      <div className="stack">
        <p className="muted small">Sign in to the consoles with Touch ID, Face ID, Windows Hello or a security key instead of typing a code. Your authenticator app keeps working as a backup.</p>
        <Err e={err} />
        {list?.map((p) => (
          <div key={p.id} className="row" style={{ justifyContent: "space-between" }}>
            <div><b>{p.name}</b><div className="small muted">Added {ago(p.created_at)} · last used {ago(p.last_used_at)}</div></div>
            <button className="btn sm danger" onClick={() => remove(p)}>Remove</button>
          </div>
        ))}
        {list?.length === 0 && <div className="small muted">No passkeys yet.</div>}
        <div className="row">
          <input placeholder="Name, e.g. MacBook" value={name} onChange={(e) => setName(e.target.value)} style={{ flex: 1 }} />
          <button className="btn primary" disabled={busy} onClick={add}>Add passkey</button>
        </div>
      </div>
    </Modal>
  );
}

export function Shell({ staff, title, nav, children }: { staff: Staff; title: string; nav: NavItem[]; children: ReactNode }) {
  const [pw, setPw] = useState(false);
  const [pk, setPk] = useState(false);
  const b = useBrand();
  let lastSection = "";
  return (
    <EmergencyProvider>
    <div className="shell">
      <aside className="side">
        <div className="brandmark"><Logo size={28} /><div>{b.logo_url ? b.org_name || "OpenMFA" : "OpenMFA"}<small>{title}</small></div></div>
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
            {webauthnSupported() && <button className="btn sm ghost" style={{ color: "#c7d2fe" }} onClick={() => setPk(true)}>Passkeys</button>}
            <button className="btn sm ghost" style={{ color: "#c7d2fe" }} onClick={() => { session.clear("staff"); location.reload(); }}>Sign out</button>
            <ThemeToggle style={{ color: "#c7d2fe" }} />
          </div>
        </div>
      </aside>
      <main className="main"><EmergencyBanner />{children}</main>
      {pw && <ChangePassword onDone={() => setPw(false)} />}
      {pk && <StaffPasskeys onDone={() => setPk(false)} />}
    </div>
    </EmergencyProvider>
  );
}

export function PageHead({ title, sub, actions }: { title: string; sub?: ReactNode; actions?: ReactNode }) {
  return <div className="pagehead"><div><h1>{title}</h1>{sub && <p>{sub}</p>}</div>{actions && <div className="row wrap">{actions}</div>}</div>;
}

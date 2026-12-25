import { FormEvent, useEffect, useRef, useState } from "react";
import { api, METHOD_LABEL } from "../api";
import { CodeInput, Err, Icon, Logo, METHOD_ICON, useBrand } from "../ui";
import { usePasskey, webauthnSupported } from "../webauthn";

const devKey = (u: string) => `omfa.device.${u.toLowerCase()}`;
function finish(r: any, username: string, onDone: (t: string) => void) {
  try { if (r.device_token) localStorage.setItem(devKey(username), r.device_token); } catch { /* storage unavailable */ }
  onDone(r.token);
}

type Step = { mfa_required: boolean; ticket?: string; methods?: string[]; token?: string; display_name?: string; can_remember?: boolean; remember_days?: number };

export default function Login({ onDone, subtitle }: { onDone: (token: string) => void; subtitle?: string }) {
  const b = useBrand();
  const [u, setU] = useState("");
  const [p, setP] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [step, setStep] = useState<Step | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      let device_token = "";
      try { device_token = localStorage.getItem(devKey(u)) || ""; } catch { /* ignore */ }
      const r = await api<Step>("/api/portal/login", { body: { username: u, password: p, device_token } });
      if (!r.mfa_required && r.token) onDone(r.token);
      else setStep(r);
    } catch (e: any) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="logo"><Logo /> <div>{b.product_name}<div className="small muted" style={{ fontWeight: 500 }}>{b.org_name}</div></div></div>
        <div className="card">
          {!step ? (
            <form className="stack" onSubmit={submit}>
              <div><h1>Sign in</h1><p className="muted">{subtitle || "Manage the sign-in methods that protect your account."}</p></div>
              <Err e={err} />
              <label className="field"><span>Username</span><input autoFocus autoComplete="username" value={u} onChange={(e) => setU(e.target.value)} required /></label>
              <label className="field"><span>Password</span><input type="password" autoComplete="current-password" value={p} onChange={(e) => setP(e.target.value)} required /></label>
              <button className="btn primary block lg" disabled={busy}>{busy ? "Signing in…" : "Continue"}</button>
            </form>
          ) : (
            <MfaStep step={step} username={u} onDone={onDone} onBack={() => { setStep(null); setP(""); }} />
          )}
        </div>
        {(b.support_email || b.support_phone) && (
          <p className="small muted" style={{ textAlign: "center", marginTop: 16 }}>
            Need help? {b.support_phone && <>Call {b.support_phone}</>} {b.support_email && <> · <a href={`mailto:${b.support_email}`}>{b.support_email}</a></>}
          </p>
        )}
      </div>
    </div>
  );
}

function MfaStep({ step, username, onDone, onBack }: { step: Step; username: string; onDone: (t: string) => void; onBack: () => void }) {
  const [remember, setRemember] = useState(false);
  const methods = step.methods || [];
  const codeable = methods.some((m) => ["totp", "hardware", "backup_codes"].includes(m));
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const [note, setNote] = useState("");
  const [pushing, setPushing] = useState(false);
  const [number, setNumber] = useState<number | null>(null);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearInterval(timer.current), []);

  async function verify(e?: FormEvent) {
    e?.preventDefault();
    setErr("");
    try {
      const r = await api("/api/portal/login/verify", { body: { ticket: step.ticket, code, remember } });
      finish(r, username, onDone);
    } catch (e: any) {
      setErr(e.message);
      setCode("");
    }
  }

  async function send(method: string) {
    setErr("");
    setNote("");
    try {
      const r = await api("/api/portal/login/send", { body: { ticket: step.ticket, method } });
      if (method === "push") {
        setPushing(true);
        setNumber(r.number ?? null);
        timer.current = window.setInterval(async () => {
          let s: any;
          try {
            s = await api(`/api/portal/login/push/${r.push_id}?ticket=${encodeURIComponent(step.ticket!)}&remember=${remember}`);
          } catch (e: any) { // for example: the account was locked while the request was waiting
            window.clearInterval(timer.current);
            setPushing(false);
            setErr(e.message);
            return;
          }
          if (s.status === "approved") { window.clearInterval(timer.current); finish(s, username, onDone); }
          else if (s.status !== "pending") { window.clearInterval(timer.current); setPushing(false); setErr(s.status === "denied" ? "The request was denied on your device." : "The request expired. Try again."); }
        }, 1500);
      } else setNote(`We ${method === "voice" ? "are calling" : "sent a code to"} ${r.to}. Enter it below.`);
    } catch (e: any) {
      setErr(e.message);
    }
  }

  async function passkey() {
    setErr("");
    try {
      const b = await api("/api/portal/login/webauthn/begin", { body: { ticket: step.ticket } });
      const credential = await usePasskey(b.options);
      const r = await api("/api/portal/login/webauthn/finish", { body: { ticket: step.ticket, wa_ticket: b.wa_ticket, credential, remember } });
      finish(r, username, onDone);
    } catch (e: any) {
      setErr(e.name === "NotAllowedError" ? "Passkey sign-in was cancelled." : e.message);
    }
  }

  if (pushing)
    return (
      <div className="stack" style={{ textAlign: "center" }}>
        <div className="ico pulse" style={{ margin: "8px auto", width: 60, height: 60, borderRadius: 30 }}><Icon n="bell" size={28} /></div>
        <h2>Check your phone</h2>
        {number !== null ? (
          <>
            <p className="muted">In the Authenticator, tap this number:</p>
            <div style={{ fontSize: 48, fontWeight: 800, letterSpacing: ".05em" }}>{number}</div>
          </>
        ) : <p className="muted">Open the Authenticator and approve the sign-in request.</p>}
        <button className="btn ghost" onClick={() => { window.clearInterval(timer.current); setPushing(false); }}>Use another method</button>
      </div>
    );

  return (
    <div className="stack">
      <div><h1>Verify it's you</h1><p className="muted">Hi {step.display_name}. Use one of your sign-in methods.</p></div>
      <Err e={err} />
      {note && <div className="alert info">{note}</div>}
      {methods.includes("webauthn") && webauthnSupported() && (
        <button className="btn primary block lg" onClick={passkey}><Icon n="key" />Use a passkey or security key</button>
      )}
      <form className="stack" onSubmit={verify}>
        <label className="field"><span>Security code</span><CodeInput value={code} onChange={setCode} /></label>
        <div className="hint">{codeable ? "From your authenticator app, hardware token or a backup code." : "Enter the code you received."}</div>
        <button className="btn primary block lg" disabled={code.length < 6}>Verify</button>
      </form>
      {methods.some((m) => ["push", "sms", "voice"].includes(m)) && <div className="faint small" style={{ textAlign: "center" }}>or</div>}
      {["push", "sms", "voice"].filter((m) => methods.includes(m)).map((m) => (
        <button key={m} className="method-tile" onClick={() => send(m)}>
          <span className="ico"><Icon n={METHOD_ICON[m]} /></span>
          <span><b>{m === "push" ? "Send a push notification" : m === "sms" ? "Text me a code" : "Call me with a code"}</b><div className="small muted">{METHOD_LABEL[m]}</div></span>
        </button>
      ))}
      {step.can_remember && (
        <label className="check small"><input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} />Don't ask again on this device for {step.remember_days} days</label>
      )}
      <button className="btn ghost block" onClick={onBack}>Back</button>
    </div>
  );
}

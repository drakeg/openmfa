import { useEffect, useState } from "react";
import { api } from "../api";
import { Logo, useBrand } from "../ui";
import Login from "./Login";

/** Sign-in page for apps using OpenMFA single sign-on (OpenID Connect). Always asks for a fresh sign-in with MFA. */
export default function Sso() {
  const b = useBrand();
  const req = new URLSearchParams(location.search).get("req") || "";
  const [app, setApp] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!req) { setErr("This sign-in link is incomplete. Go back to the application and try again."); return; }
    api<{ app: string }>(`/api/oidc/request?req=${encodeURIComponent(req)}`).then((r) => setApp(r.app)).catch((e) => setErr(e.message));
  }, [req]);

  async function done(token: string) {
    setBusy(true);
    try {
      const r = await fetch("/api/oidc/authorize/complete", { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ req }) });
      const d = await r.json();
      if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : "Sign-in failed");
      location.replace(d.redirect);
    } catch (e: any) {
      setErr(e.message);
      setBusy(false);
    }
  }

  if (err || busy) {
    return (
      <div className="auth-page">
        <div className="auth-card">
          <div className="logo"><Logo /> <div>{b.product_name}<div className="small muted" style={{ fontWeight: 500 }}>{b.org_name}</div></div></div>
          <div className="card stack">
            {busy ? <><h1>Signing you in…</h1><p className="muted">Returning you to {app}.</p></>
              : <><h1>Can't sign in</h1><div className="alert err">{err}</div><a className="btn" href="/">Go to the self-service portal</a></>}
          </div>
        </div>
      </div>
    );
  }
  if (!app) return null;
  return <Login subtitle={`Sign in to continue to ${app}.`} onDone={done} />;
}

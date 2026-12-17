import { useEffect, useState } from "react";
import { api } from "../api";
import { Logo, useBrand } from "../ui";
import Login from "./Login";

/** Post a SAML Response to the app's Assertion Consumer Service (HTTP-POST binding). */
function postToAcs(acs: string, fields: Record<string, string>) {
  const f = document.createElement("form");
  f.method = "POST";
  f.action = acs;
  for (const [k, v] of Object.entries(fields)) {
    if (!v) continue;
    const i = document.createElement("input");
    i.type = "hidden"; i.name = k; i.value = v;
    f.appendChild(i);
  }
  document.body.appendChild(f);
  f.submit();
}

/** Sign-in page for apps using OpenMFA single sign-on (OpenID Connect or SAML). Always asks for a fresh sign-in with MFA. */
export default function Sso() {
  const b = useBrand();
  const q = new URLSearchParams(location.search);
  const saml = q.get("saml") || "";
  const req = saml || q.get("req") || "";
  const base = saml ? "/api/saml" : "/api/oidc";
  const [app, setApp] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const [consent, setConsent] = useState<{ token: string; scopes: string[] } | null>(null);

  useEffect(() => {
    if (!req) { setErr("This sign-in link is incomplete. Go back to the application and try again."); return; }
    api<{ app: string }>(`${base}/request?req=${encodeURIComponent(req)}`).then((r) => setApp(r.app)).catch((e) => setErr(e.message));
  }, [req, base]);

  async function done(token: string, extra: { consent?: boolean; deny?: boolean } = {}) {
    setBusy(true);
    setConsent(null);
    try {
      const r = await fetch(saml ? "/api/saml/complete" : "/api/oidc/authorize/complete", { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ req, ...extra }) });
      const d = await r.json();
      if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : "Sign-in failed");
      if (d.consent) { setConsent({ token, scopes: d.consent.scopes }); setBusy(false); return; }
      if (saml) postToAcs(d.acs, { SAMLResponse: d.saml_response, RelayState: d.relay_state });
      else location.replace(d.redirect);
    } catch (e: any) {
      setErr(e.message);
      setBusy(false);
    }
  }

  if (consent) {
    return (
      <div className="auth-page">
        <div className="auth-card">
          <div className="logo"><Logo /> <div>{b.product_name}<div className="small muted" style={{ fontWeight: 500 }}>{b.org_name}</div></div></div>
          <div className="card stack">
            <h1>Allow {app}?</h1>
            <p className="muted">{app} is asking to use:</p>
            <ul className="list">{consent.scopes.length ? consent.scopes.map((s) => <li key={s}>{s}</li>) : <li>Your sign-in only</li>}</ul>
            <div className="row">
              <button className="btn primary" onClick={() => done(consent.token, { consent: true })}>Allow</button>
              <button className="btn" onClick={() => done(consent.token, { deny: true })}>Cancel</button>
            </div>
            <p className="small faint">You can disconnect apps any time in the self-service portal.</p>
          </div>
        </div>
      </div>
    );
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

/** Shown after an app signs the user out without a registered return address. */
export function SignedOut() {
  const b = useBrand();
  const q = new URLSearchParams(location.search);
  const app = q.get("app");
  const partial = q.get("partial") === "1";
  return (
    <div className="auth-page">
      <div className="auth-card">
        <div className="logo"><Logo /> <div>{b.product_name}<div className="small muted" style={{ fontWeight: 500 }}>{b.org_name}</div></div></div>
        <div className="card stack">
          <h1>You're signed out</h1>
          {partial && <div className="alert warn">Some apps didn't confirm the sign-out. Close your browser to be sure you're signed out everywhere.</div>}
          <p className="muted">{app ? `You've been signed out of ${app}.` : "You've been signed out."} You can close this window.</p>
          <a className="btn" href="/">Go to the self-service portal</a>
        </div>
      </div>
    </div>
  );
}

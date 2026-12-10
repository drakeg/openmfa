import { useEffect, useRef, useState } from "react";
import { api, METHOD_LABEL } from "../api";
import { CodeInput, Err, Field, Icon, METHOD_ICON, Modal, useToast } from "../ui";
import { createPasskey, webauthnSupported } from "../webauthn";

const DESC: Record<string, string> = {
  webauthn: "Face ID, Touch ID, Windows Hello or a USB/NFC security key. Works in this portal only.",
  push: "Approve sign-ins with one tap on your phone. Recommended.",
  totp: "Microsoft Authenticator, Google Authenticator, Authy, 1Password and others.",
  sms: "Receive a one-time code by text message.",
  voice: "Receive a phone call that reads you a code.",
  hardware: "A key-fob or card token issued by your organization.",
  backup_codes: "Ten single-use codes for when you don't have your phone.",
};
const ORDER = ["push", "totp", "webauthn", "sms", "voice", "hardware", "backup_codes"];

export default function AddMethod({ allowed, onClose, onAdded, initialType = "", title }: { allowed: string[]; onClose: () => void; onAdded: () => void; initialType?: string; title?: string }) {
  const [type, setType] = useState(initialType);
  return (
    <Modal title={title || (type ? METHOD_LABEL[type] : "Add a sign-in method")} onClose={onClose} wide={type === "totp" || type === "push"}>
      {!type ? (
        <div className="stack">
          {ORDER.filter((t) => allowed.includes(t) && (t !== "webauthn" || webauthnSupported())).map((t) => (
            <button key={t} className="method-tile" onClick={() => setType(t)}>
              <span className="ico"><Icon n={METHOD_ICON[t]} /></span>
              <span><b>{METHOD_LABEL[t]}</b><div className="small muted">{DESC[t]}</div></span>
            </button>
          ))}
        </div>
      ) : type === "totp" ? <Totp onAdded={onAdded} />
        : type === "push" ? <Push onAdded={onAdded} />
        : type === "sms" || type === "voice" ? <Phone type={type} onAdded={onAdded} />
        : type === "hardware" ? <Hardware onAdded={onAdded} />
        : type === "webauthn" ? <Passkey onAdded={onAdded} />
        : <Backup onAdded={onAdded} />}
    </Modal>
  );
}

function Totp({ onAdded }: { onAdded: () => void }) {
  const [name, setName] = useState("Authenticator app");
  const [res, setRes] = useState<any>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const [showKey, setShowKey] = useState(false);
  const toast = useToast();
  const start = async () => { try { setRes(await api("/api/portal/credentials", { realm: "user", body: { type: "totp", name } })); } catch (e: any) { setErr(e.message); } };
  const confirm = async () => {
    try { await api(`/api/portal/credentials/${res.credential.id}/confirm`, { realm: "user", body: { code } }); toast("Authenticator app added"); onAdded(); }
    catch (e: any) { setErr(e.message); setCode(""); }
  };
  if (!res)
    return (
      <div className="stack">
        <Err e={err} />
        <Field label="Name this method"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <button className="btn primary" onClick={start}>Continue</button>
      </div>
    );
  return (
    <div className="grid g2" style={{ alignItems: "start" }}>
      <div className="stack" style={{ textAlign: "center" }}>
        <img className="qr" src={res.qr} alt="QR code" style={{ margin: "0 auto" }} />
        <button className="btn ghost sm" onClick={() => setShowKey(!showKey)}>Can't scan? Enter a setup key</button>
        {showKey && <div className="secret mono">{res.secret.match(/.{1,4}/g).join(" ")}</div>}
      </div>
      <div className="stack">
        <ol className="muted" style={{ paddingLeft: 18, margin: 0 }}>
          <li>Open your authenticator app and choose <b>Add account</b>.</li>
          <li>Scan the QR code.</li>
          <li>Enter the 6-digit code the app shows.</li>
        </ol>
        <Err e={err} />
        <CodeInput value={code} onChange={setCode} />
        <button className="btn primary block" disabled={code.length < 6} onClick={confirm}>Verify and add</button>
      </div>
    </div>
  );
}

function Push({ onAdded }: { onAdded: () => void }) {
  const [name, setName] = useState("My phone");
  const [res, setRes] = useState<any>(null);
  const [err, setErr] = useState("");
  const before = useRef<number[]>([]);
  const toast = useToast();
  useEffect(() => {
    if (!res) return;
    const t = window.setInterval(async () => {
      const s = await api("/api/portal/push-pair-status", { realm: "user" });
      if (s.push_ids.some((i: number) => !before.current.includes(i))) { window.clearInterval(t); toast("Phone paired for push"); onAdded(); }
    }, 2000);
    return () => window.clearInterval(t);
  }, [res, onAdded, toast]);
  const start = async () => {
    try {
      before.current = (await api("/api/portal/push-pair-status", { realm: "user" })).push_ids;
      setRes(await api("/api/portal/credentials", { realm: "user", body: { type: "push", name } }));
    } catch (e: any) { setErr(e.message); }
  };
  if (!res)
    return (
      <div className="stack">
        <Err e={err} />
        <Field label="Name this device"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
        <button className="btn primary" onClick={start}>Continue</button>
      </div>
    );
  return (
    <div className="grid g2" style={{ alignItems: "start" }}>
      <div style={{ textAlign: "center" }}><img className="qr" src={res.qr} alt="Pairing QR code" /></div>
      <div className="stack">
        <ol className="muted" style={{ paddingLeft: 18, margin: 0 }}>
          <li>Scan this QR code with your phone's camera.</li>
          <li>The OpenMFA Authenticator opens. Tap <b>Pair this phone</b>.</li>
          <li>Optional: use <b>Add to Home Screen</b> so it opens like an app.</li>
        </ol>
        <div className="alert info row"><span className="pulse"><Icon n="bell" /></span> Waiting for your phone…</div>
        <div className="small faint">On this phone? <a href={res.pair_url} target="_blank" rel="noreferrer">Open the pairing link</a>. Expires in 10 minutes.</div>
      </div>
    </div>
  );
}

function Phone({ type, onAdded }: { type: string; onAdded: () => void }) {
  const [phone, setPhone] = useState("");
  const [cred, setCred] = useState<any>(null);
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  const start = async () => { setErr(""); try { setCred((await api("/api/portal/credentials", { realm: "user", body: { type, phone } })).credential); } catch (e: any) { setErr(e.message); } };
  const confirm = async () => {
    try { await api(`/api/portal/credentials/${cred.id}/confirm`, { realm: "user", body: { code } }); toast(`${METHOD_LABEL[type]} added`); onAdded(); }
    catch (e: any) { setErr(e.message); setCode(""); }
  };
  return (
    <div className="stack">
      <Err e={err} />
      {!cred ? (
        <>
          <Field label="Mobile number" hint="Include your country code, e.g. +1 555 123 4567"><input type="tel" autoFocus value={phone} onChange={(e) => setPhone(e.target.value)} placeholder="+1 555 123 4567" /></Field>
          <button className="btn primary" disabled={phone.length < 8} onClick={start}>{type === "voice" ? "Call me" : "Text me a code"}</button>
        </>
      ) : (
        <>
          <div className="alert info">{type === "voice" ? "We're calling" : "We texted"} {cred.phone}. Enter the code.</div>
          <CodeInput value={code} onChange={setCode} />
          <button className="btn primary" disabled={code.length < 6} onClick={confirm}>Verify and add</button>
          <button className="btn ghost" onClick={() => setCred(null)}>Use a different number</button>
        </>
      )}
    </div>
  );
}

function Hardware({ onAdded }: { onAdded: () => void }) {
  const [serial, setSerial] = useState("");
  const [code, setCode] = useState("");
  const [err, setErr] = useState("");
  const toast = useToast();
  const go = async () => {
    try { await api("/api/portal/credentials", { realm: "user", body: { type: "hardware", serial, code } }); toast("Hardware token added"); onAdded(); }
    catch (e: any) { setErr(e.message); }
  };
  return (
    <div className="stack">
      <Err e={err} />
      <Field label="Serial number" hint="Printed on the back of the token."><input autoFocus value={serial} onChange={(e) => setSerial(e.target.value.toUpperCase())} /></Field>
      <Field label="Code shown on the token"><CodeInput value={code} onChange={setCode} autoFocus={false} /></Field>
      <button className="btn primary" disabled={!serial || code.length < 6} onClick={go}>Add token</button>
    </div>
  );
}

function Passkey({ onAdded }: { onAdded: () => void }) {
  const [name, setName] = useState("Passkey");
  const [err, setErr] = useState("");
  const toast = useToast();
  async function go() {
    setErr("");
    try {
      const b = await api("/api/portal/credentials", { realm: "user", body: { type: "webauthn" } });
      const credential = await createPasskey(b.options);
      await api("/api/portal/credentials/webauthn/finish", { realm: "user", body: { wa_ticket: b.wa_ticket, credential, name } });
      toast("Passkey added");
      onAdded();
    } catch (e: any) {
      setErr(e.name === "NotAllowedError" ? "Cancelled. Try again when you're ready." : e.name === "InvalidStateError" ? "This device or key is already registered." : e.message);
    }
  }
  return (
    <div className="stack">
      <Err e={err} />
      <p className="muted">Your browser will ask you to use Face ID, Touch ID, Windows Hello, your phone, or to touch your security key.</p>
      <Field label="Name"><input value={name} onChange={(e) => setName(e.target.value)} /></Field>
      <button className="btn primary" onClick={go}>Create passkey</button>
    </div>
  );
}

function Backup({ onAdded }: { onAdded: () => void }) {
  const [codes, setCodes] = useState<string[] | null>(null);
  const [err, setErr] = useState("");
  const gen = async () => { try { setCodes((await api("/api/portal/credentials", { realm: "user", body: { type: "backup_codes" } })).codes); } catch (e: any) { setErr(e.message); } };
  if (!codes)
    return (
      <div className="stack">
        <Err e={err} />
        <p className="muted">Each code works once. Generating new codes replaces any you created before.</p>
        <button className="btn primary" onClick={gen}>Generate backup codes</button>
      </div>
    );
  const text = codes.join("\n");
  return (
    <div className="stack">
      <div className="alert warn">Save these now. You won't be able to see them again.</div>
      <div className="codes">{codes.map((c) => <div key={c}>{c}</div>)}</div>
      <div className="row">
        <button className="btn" onClick={() => navigator.clipboard.writeText(text)}>Copy</button>
        <button className="btn" onClick={() => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" })); a.download = "backup-codes.txt"; a.click(); }}>Download</button>
        <button className="btn" onClick={() => window.print()}>Print</button>
        <span style={{ flex: 1 }} />
        <button className="btn primary" onClick={onAdded}>I saved them</button>
      </div>
    </div>
  );
}

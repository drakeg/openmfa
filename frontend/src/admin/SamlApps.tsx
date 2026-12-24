import { useState } from "react";
import { ago, api } from "../api";
import { Can } from "../staff/ctx";
import { Badge, Empty, Err, Field, Modal, SkeletonRows, useConfirm, useLoad, useToast } from "../ui";

type App = { id: number; name: string; entity_id: string; acs_url: string; nameid_format: string; sign_response: boolean; group_ids: number[]; enabled: boolean; last_used_at: string | null;
  sp_cert: string; sp_cert_fingerprint: string; sp_cert_expires: string | null; require_signed_requests: boolean; slo_url: string; slo_binding: "redirect" | "post";
  encrypt_assertions: boolean; sp_encryption_cert: string; sp_encryption_cert_fingerprint: string; sp_encryption_cert_expires: string | null };
type Idp = { entity_id: string; sso_url: string; metadata_url: string; certificate: string; fingerprint: string; slo_url: string };

const NAMEID: Record<string, string> = { email: "Email address", username: "Username", persistent: "Persistent ID (omfa-<id>)" };

/** SAML 2.0 apps: shown on the "Apps (single sign-on)" page under the OpenID Connect apps. */
export default function SamlApps() {
  const list = useLoad(() => api<{ idp: Idp; apps: App[] }>("/api/admin/saml/apps", { realm: "staff" }));
  const groups = useLoad(() => api<any[]>("/api/admin/groups", { realm: "staff" }));
  const [edit, setEdit] = useState<Partial<App> | null>(null);
  const [showCert, setShowCert] = useState(false);
  const toast = useToast();
  const confirm = useConfirm();
  const idp = list.data?.idp;
  const gname = (id: number) => groups.data?.find((g) => g.id === id)?.name || `#${id}`;

  async function remove(a: App) {
    if (!(await confirm({ title: `Delete ${a.name}?`, body: "Users can no longer sign in to it with single sign-on.", confirm: "Delete app", danger: true }))) return;
    await api(`/api/admin/saml/apps/${a.id}`, { realm: "staff", method: "DELETE" });
    toast("App deleted");
    list.reload();
  }
  function copy(text: string) { navigator.clipboard?.writeText(text).then(() => toast("Copied")); }

  return (
    <>
      <div className="row wrap" style={{ justifyContent: "space-between", margin: "28px 0 12px" }}>
        <div><h2 style={{ margin: 0 }}>SAML apps</h2><div className="small muted">For apps that support SAML 2.0 instead of OpenID Connect.</div></div>
        <Can role="admin"><button className="btn primary" onClick={() => setEdit({ name: "", entity_id: "", acs_url: "", nameid_format: "email", sign_response: true, group_ids: [], enabled: true, sp_cert: "", require_signed_requests: false, slo_url: "", slo_binding: "redirect", encrypt_assertions: false, sp_encryption_cert: "" })}>Add SAML app</button></Can>
      </div>
      {idp && (
        <div className="card stack" style={{ marginBottom: 16 }}>
          <b>Settings to enter in the app</b>
          <div className="grid small" style={{ gridTemplateColumns: "1fr 1fr" }}>
            <div>Metadata URL<div className="mono">{idp.metadata_url}</div></div>
            <div>IdP entity ID / issuer<div className="mono">{idp.entity_id}</div></div>
            <div>Single sign-on URL (Redirect or POST)<div className="mono">{idp.sso_url}</div></div>
            <div>Single logout URL (Redirect or POST)<div className="mono">{idp.slo_url}</div></div>
            <div>Certificate SHA-256 fingerprint<div className="mono" style={{ wordBreak: "break-all" }}>{idp.fingerprint}</div></div>
          </div>
          <div className="row wrap">
            <a className="btn sm" href={idp.metadata_url} download="openmfa-idp-metadata.xml">Download metadata</a>
            <button className="btn sm" onClick={() => setShowCert(!showCert)}>{showCert ? "Hide" : "Show"} signing certificate</button>
            {showCert && <button className="btn sm" onClick={() => copy(`-----BEGIN CERTIFICATE-----\n${idp.certificate.match(/.{1,64}/g)?.join("\n")}\n-----END CERTIFICATE-----\n`)}>Copy as PEM</button>}
          </div>
          {showCert && <div className="secret mono small" style={{ wordBreak: "break-all" }}>{idp.certificate}</div>}
        </div>
      )}
      <div className="card flush">
        <div className="t-scroll"><table className="t">
          <thead><tr><th>App</th><th>NameID</th><th>Who can sign in</th><th>Last sign-in</th><th /></tr></thead>
          <tbody>{!list.data && <SkeletonRows cols={5} />}{list.data?.apps.map((a) => (
            <tr key={a.id}>
              <td><b>{a.name}</b> {!a.enabled && <Badge kind="bad">disabled</Badge>}<div className="small faint mono">{a.entity_id}</div><div className="small faint">{a.acs_url}</div>
                {(a.require_signed_requests || a.slo_url || a.encrypt_assertions) && <div style={{ marginTop: 4 }}>{a.require_signed_requests && <Badge kind="info">signed requests</Badge>} {a.slo_url && <Badge kind="info">single logout</Badge>} {a.encrypt_assertions && <Badge kind="info">encrypted assertions</Badge>}</div>}</td>
              <td className="small">{NAMEID[a.nameid_format] || a.nameid_format}</td>
              <td className="small">{a.group_ids.length ? a.group_ids.map(gname).join(", ") : "Everyone"}</td>
              <td className="small muted">{ago(a.last_used_at)}</td>
              <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                <button className="btn sm" title="Sign-in link for bookmarks or an app launcher" onClick={() => copy(`${location.origin}/api/saml/idp/${a.id}`)}>Copy sign-in link</button>{" "}
                <Can role="admin">
                  <button className="btn sm" onClick={() => setEdit(a)}>Edit</button>{" "}
                  <button className="btn sm danger" onClick={() => remove(a)}>Delete</button>
                </Can>
              </td>
            </tr>
          ))}</tbody>
        </table></div>
        {list.data?.apps.length === 0 && <Empty icon="layers" title="No SAML apps">Add one, or import its metadata, to enable SAML sign-in.</Empty>}
      </div>
      {edit && <SamlModal app={edit} groups={groups.data || []} onClose={(r) => { setEdit(null); if (r) list.reload(); }} />}
    </>
  );
}

function SamlModal({ app, groups, onClose }: { app: Partial<App>; groups: any[]; onClose: (r: any) => void }) {
  const [v, setV] = useState(app);
  const [xml, setXml] = useState("");
  const [err, setErr] = useState("");
  const isNew = !app.id;
  async function importMd() {
    setErr("");
    try { const r = await api("/api/admin/saml/parse-metadata", { realm: "staff", method: "POST", body: { xml } }); setV({ ...v, ...r }); setXml(""); } catch (e: any) { setErr(e.message); }
  }
  async function save() {
    setErr("");
    const body = { name: v.name, entity_id: v.entity_id, acs_url: v.acs_url, nameid_format: v.nameid_format, sign_response: v.sign_response, group_ids: v.group_ids, enabled: v.enabled,
      sp_cert: v.sp_cert || "", require_signed_requests: !!v.sp_cert?.trim() && !!v.require_signed_requests, slo_url: v.slo_url || "", slo_binding: v.slo_binding || "redirect",
      encrypt_assertions: !!(v.sp_cert?.trim() || v.sp_encryption_cert?.trim()) && !!v.encrypt_assertions, sp_encryption_cert: v.sp_encryption_cert || "" };
    try { onClose(await api(isNew ? "/api/admin/saml/apps" : `/api/admin/saml/apps/${app.id}`, { realm: "staff", method: isNew ? "POST" : "PUT", body })); } catch (e: any) { setErr(e.message); }
  }
  const toggleGroup = (id: number) => setV({ ...v, group_ids: v.group_ids?.includes(id) ? v.group_ids.filter((g) => g !== id) : [...(v.group_ids || []), id] });
  return (
    <Modal title={isNew ? "Add SAML app" : `Edit ${app.name}`} onClose={() => onClose(null)}
      footer={<><button className="btn" onClick={() => onClose(null)}>Cancel</button><button className="btn primary" disabled={!v.name || !v.entity_id || !v.acs_url} onClick={save}>Save</button></>}>
      <div className="stack">
        <Err e={err} />
        <Field label="Name" hint="Shown to users on the sign-in page."><input autoFocus value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Import from the app's metadata (optional)" hint="Paste the service provider metadata XML to fill in the entity ID and ACS URL.">
          <textarea rows={2} value={xml} placeholder="<md:EntityDescriptor …" onChange={(e) => setXml(e.target.value)} />
          {xml.trim() && <button className="btn sm" style={{ marginTop: 6 }} onClick={importMd}>Read metadata</button>}
        </Field>
        <Field label="Entity ID" hint="Also called Audience, SP identifier or Audience URI."><input value={v.entity_id} onChange={(e) => setV({ ...v, entity_id: e.target.value })} /></Field>
        <Field label="ACS URL" hint="Assertion Consumer Service (reply) URL. Must use https."><input value={v.acs_url} onChange={(e) => setV({ ...v, acs_url: e.target.value })} /></Field>
        <Field label="App signing certificate (optional)" hint="Needed to check signed sign-in requests and for single logout. Paste PEM or base64.">
          <textarea rows={4} className="mono" value={v.sp_cert || ""} onChange={(e) => setV({ ...v, sp_cert: e.target.value, ...(e.target.value.trim() ? {} : { require_signed_requests: false }), ...(e.target.value.trim() || v.sp_encryption_cert?.trim() ? {} : { encrypt_assertions: false }) })} />
          {v.sp_cert_fingerprint && <div className="small muted">SHA-256 {v.sp_cert_fingerprint}{v.sp_cert_expires ? ` · expires ${new Date(v.sp_cert_expires).toLocaleDateString()}` : ""}</div>}
        </Field>
        <label className="row"><input type="checkbox" disabled={!v.sp_cert?.trim()} checked={!!v.sp_cert?.trim() && !!v.require_signed_requests} onChange={(e) => setV({ ...v, require_signed_requests: e.target.checked })} /> Require signed sign-in requests</label>
        <Field label="Single logout URL (optional)" hint="The app's SingleLogoutService address. Requires the app's certificate.">
          <input value={v.slo_url || ""} onChange={(e) => setV({ ...v, slo_url: e.target.value })} />
        </Field>
        {!!v.slo_url?.trim() && (
          <Field label="Single logout binding">
            <select value={v.slo_binding || "redirect"} onChange={(e) => setV({ ...v, slo_binding: e.target.value as "redirect" | "post" })}>
              <option value="redirect">Redirect</option><option value="post">POST</option>
            </select>
          </Field>
        )}
        <label className="row"><input type="checkbox" disabled={!v.sp_cert?.trim() && !v.sp_encryption_cert?.trim()} checked={!!(v.sp_cert?.trim() || v.sp_encryption_cert?.trim()) && !!v.encrypt_assertions} onChange={(e) => setV({ ...v, encrypt_assertions: e.target.checked })} /> Encrypt assertions (only the app can read them)</label>
        <Field label="App encryption certificate (optional)" hint="RSA 2048 bits or more. Leave empty to use the signing certificate. Assertions are signed, then encrypted with AES-256-GCM and RSA-OAEP (SHA-256).">
          <textarea rows={4} className="mono" value={v.sp_encryption_cert || ""} onChange={(e) => setV({ ...v, sp_encryption_cert: e.target.value, ...(e.target.value.trim() || v.sp_cert?.trim() ? {} : { encrypt_assertions: false }) })} />
          {v.sp_encryption_cert_fingerprint && <div className="small muted">SHA-256 {v.sp_encryption_cert_fingerprint}{v.sp_encryption_cert_expires ? ` · expires ${new Date(v.sp_encryption_cert_expires).toLocaleDateString()}` : ""}</div>}
        </Field>
        <Field label="NameID (who the user is to the app)">
          <select value={v.nameid_format} onChange={(e) => setV({ ...v, nameid_format: e.target.value })}>
            {Object.entries(NAMEID).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
          </select>
        </Field>
        <label className="row"><input type="checkbox" checked={!!v.sign_response} onChange={(e) => setV({ ...v, sign_response: e.target.checked })} /> Sign the whole response as well as the assertion (recommended)</label>
        <Field label="Who can sign in" hint="Leave all unchecked to allow every user.">
          <div className="stack">{groups.map((g) => <label key={g.id} className="row"><input type="checkbox" checked={!!v.group_ids?.includes(g.id)} onChange={() => toggleGroup(g.id)} /> {g.name}</label>)}
            {groups.length === 0 && <span className="small muted">No groups yet. Every user can sign in.</span>}</div>
        </Field>
        <label className="row"><input type="checkbox" checked={!!v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} /> Enabled</label>
        <div className="small muted">Attributes sent: <span className="mono">username, email, name, groups</span>.</div>
      </div>
    </Modal>
  );
}

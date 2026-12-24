import { useState } from "react";
import { ago, api } from "../api";
import { Can } from "../staff/ctx";
import { PageHead } from "../staff/Shell";
import { Badge, Empty, Err, Field, Modal, SkeletonRows, useConfirm, useLoad, useToast } from "../ui";
import SamlApps from "./SamlApps";

type App = { id: number; name: string; client_id: string; public: boolean; redirect_uris: string[]; group_ids: number[]; enabled: boolean; last_used_at: string | null; post_logout_uris: string[]; allow_refresh: boolean; refresh_days: number; require_consent: boolean; backchannel_logout_uri: string; backchannel_logout_session_required: boolean };

export default function SsoApps() {
  const list = useLoad(() => api<{ issuer: string; apps: App[] }>("/api/admin/sso/apps", { realm: "staff" }));
  const groups = useLoad(() => api<any[]>("/api/admin/groups", { realm: "staff" }));
  const [edit, setEdit] = useState<Partial<App> | null>(null);
  const [secret, setSecret] = useState<{ name: string; client_id: string; secret: string } | null>(null);
  const toast = useToast();
  const confirm = useConfirm();
  const iss = list.data?.issuer || "";
  const gname = (id: number) => groups.data?.find((g) => g.id === id)?.name || `#${id}`;

  async function rotate(a: App) {
    if (!(await confirm({ title: `New client secret for ${a.name}?`, body: "The old secret stops working immediately.", confirm: "Create new secret", danger: true }))) return;
    try { const r = await api(`/api/admin/sso/apps/${a.id}/secret`, { realm: "staff", method: "POST" }); setSecret({ name: a.name, client_id: a.client_id, secret: r.client_secret }); } catch (e: any) { toast(e.message, true); }
  }
  async function remove(a: App) {
    if (!(await confirm({ title: `Delete ${a.name}?`, body: "Users can no longer sign in to it with single sign-on.", confirm: "Delete app", danger: true }))) return;
    await api(`/api/admin/sso/apps/${a.id}`, { realm: "staff", method: "DELETE" });
    toast("App deleted");
    list.reload();
  }

  return (
    <>
      <PageHead title="Apps (single sign-on)" sub="Let users sign in to web apps with their OpenMFA account and MFA, using OpenID Connect or SAML 2.0."
        actions={<Can role="admin"><button className="btn primary" onClick={() => setEdit({ name: "", redirect_uris: [], group_ids: [], public: false, enabled: true, post_logout_uris: [], allow_refresh: false, refresh_days: 30, require_consent: false, backchannel_logout_uri: "", backchannel_logout_session_required: false })}>Add app</button></Can>} />
      <div className="card stack" style={{ marginBottom: 16 }}>
        <b>Settings to enter in the app</b>
        <div className="grid small" style={{ gridTemplateColumns: "1fr 1fr" }}>
          <div>Issuer / discovery URL<div className="mono">{iss}/.well-known/openid-configuration</div></div>
          <div>Scopes<div className="mono">openid profile email groups</div></div>
          <div>Back-channel logout<div className="mono">supported (sid in ID tokens)</div></div>
        </div>
      </div>
      {secret && (
        <div className="alert warn stack" style={{ marginBottom: 16 }}>
          <b>Copy the client secret for {secret.name} now. It won't be shown again.</b>
          <div className="small">Client ID <span className="mono">{secret.client_id}</span></div>
          <div className="secret mono">{secret.secret}</div>
        </div>
      )}
      <div className="card flush">
        <div className="t-scroll"><table className="t">
          <thead><tr><th>App</th><th>Client ID</th><th>Who can sign in</th><th>Last sign-in</th><th /></tr></thead>
          <tbody>{!list.data && <SkeletonRows cols={5} />}{list.data?.apps.map((a) => (
            <tr key={a.id}>
              <td><b>{a.name}</b> {!a.enabled && <Badge kind="bad">disabled</Badge>} {a.public && <Badge>public (PKCE)</Badge>} {a.backchannel_logout_uri && <Badge kind="info">back-channel logout</Badge>}<div className="small faint">{a.redirect_uris.join(", ")}</div></td>
              <td className="mono small">{a.client_id}</td>
              <td className="small">{a.group_ids.length ? a.group_ids.map(gname).join(", ") : "Everyone"}</td>
              <td className="small muted">{ago(a.last_used_at)}</td>
              <td style={{ textAlign: "right", whiteSpace: "nowrap" }}>
                <Can role="admin">
                  <button className="btn sm" onClick={() => setEdit(a)}>Edit</button>{" "}
                  {!a.public && <><button className="btn sm" onClick={() => rotate(a)}>New secret</button>{" "}</>}
                  <button className="btn sm danger" onClick={() => remove(a)}>Delete</button>
                </Can>
              </td>
            </tr>
          ))}</tbody>
        </table></div>
        {list.data?.apps.length === 0 && <Empty icon="layers" title="No OpenID Connect apps">Add one to let users sign in to it with OpenMFA.</Empty>}
      </div>
      <SamlApps />
      {edit && <AppModal app={edit} groups={groups.data || []} onClose={(r) => { setEdit(null); if (r?.client_secret) setSecret({ name: r.name, client_id: r.client_id, secret: r.client_secret }); if (r) list.reload(); }} />}
    </>
  );
}

function AppModal({ app, groups, onClose }: { app: Partial<App>; groups: any[]; onClose: (r: any) => void }) {
  const [v, setV] = useState({ ...app, uris: (app.redirect_uris || []).join("\n"), logout: (app.post_logout_uris || []).join("\n") });
  const [err, setErr] = useState("");
  const isNew = !app.id;
  async function save() {
    setErr("");
    const body = { name: v.name, redirect_uris: v.uris.split(/\s+/).filter(Boolean), public: v.public, group_ids: v.group_ids, enabled: v.enabled,
      post_logout_uris: v.logout.split(/\s+/).filter(Boolean), allow_refresh: !!v.allow_refresh, refresh_days: Number(v.refresh_days) || 30, require_consent: !!v.require_consent,
      backchannel_logout_uri: (v.backchannel_logout_uri || "").trim(), backchannel_logout_session_required: !!v.backchannel_logout_uri?.trim() && !!v.backchannel_logout_session_required };
    try { onClose(await api(isNew ? "/api/admin/sso/apps" : `/api/admin/sso/apps/${app.id}`, { realm: "staff", method: isNew ? "POST" : "PUT", body })); } catch (e: any) { setErr(e.message); }
  }
  const toggleGroup = (id: number) => setV({ ...v, group_ids: v.group_ids?.includes(id) ? v.group_ids.filter((g) => g !== id) : [...(v.group_ids || []), id] });
  return (
    <Modal title={isNew ? "Add app" : `Edit ${app.name}`} onClose={() => onClose(null)}
      footer={<><button className="btn" onClick={() => onClose(null)}>Cancel</button><button className="btn primary" disabled={!v.name || !v.uris.trim()} onClick={save}>Save</button></>}>
      <div className="stack">
        <Err e={err} />
        <Field label="Name" hint="Shown to users on the sign-in page."><input autoFocus value={v.name} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Redirect URIs" hint="One per line. Must use https (http://localhost is allowed for testing)."><textarea rows={3} value={v.uris} onChange={(e) => setV({ ...v, uris: e.target.value })} /></Field>
        {isNew && <label className="row"><input type="checkbox" checked={!!v.public} onChange={(e) => setV({ ...v, public: e.target.checked })} /> Public app (single-page or mobile app with no client secret; PKCE required)</label>}
        <Field label="Who can sign in" hint="Leave all unchecked to allow every user.">
          <div className="stack">{groups.map((g) => <label key={g.id} className="row"><input type="checkbox" checked={!!v.group_ids?.includes(g.id)} onChange={() => toggleGroup(g.id)} /> {g.name}</label>)}
            {groups.length === 0 && <span className="small muted">No groups yet. Every user can sign in.</span>}</div>
        </Field>
        <Field label="Sign-out return addresses" hint="Optional, one per line. Where the app may send users after signing out."><textarea rows={2} value={v.logout} onChange={(e) => setV({ ...v, logout: e.target.value })} /></Field>
        <Field label="Back-channel logout URI (optional)" hint="OpenMFA calls this address directly (server to server) when the user signs out, so the app can end its session. https and a public address only.">
          <input value={v.backchannel_logout_uri || ""} onChange={(e) => setV({ ...v, backchannel_logout_uri: e.target.value })} />
        </Field>
        {!!v.backchannel_logout_uri?.trim() && <label className="row"><input type="checkbox" checked={!!v.backchannel_logout_session_required} onChange={(e) => setV({ ...v, backchannel_logout_session_required: e.target.checked })} /> The app needs the session ID (sid) in logout notices</label>}
        <label className="row"><input type="checkbox" checked={!!v.allow_refresh} onChange={(e) => setV({ ...v, allow_refresh: e.target.checked })} /> Keep users signed in (refresh tokens for the offline_access scope)</label>
        {v.allow_refresh && <Field label="Stay signed in for (days)" hint="1–365. Users must sign in with MFA again after this."><input type="number" min={1} max={365} value={v.refresh_days ?? 30} onChange={(e) => setV({ ...v, refresh_days: Number(e.target.value) })} /></Field>}
        <label className="row"><input type="checkbox" checked={!!v.require_consent} onChange={(e) => setV({ ...v, require_consent: e.target.checked })} /> Ask users to approve the information shared with this app</label>
        <label className="row"><input type="checkbox" checked={!!v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} /> Enabled</label>
      </div>
    </Modal>
  );
}

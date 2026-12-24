import { useState } from "react";
import { ago, api, fmtDate } from "../api";
import { Can } from "../staff/ctx";
import { PageHead } from "../staff/Shell";
import { Badge, Empty, Err, Field, Modal, SkeletonRows, useConfirm, useLoad, useToast } from "../ui";

type LdapApp = {
  id: number; name: string; description: string; enabled: boolean; allowed_networks: string[]; directory_id: number | null; policy_id: number | null;
  group_ids: number[]; mfa_mode: "append_or_push" | "append" | "push"; service_account_dns: string[]; require_tls: boolean; allow_search: boolean;
  allow_user_search: boolean; search_base_dn: string; max_search_results: number; created_at: string; last_used_at: string | null;
};
type ProxyStatus = {
  online: boolean; updated_at?: string; host?: string; ldap_port?: number | null; ldaps_port?: number | null; starttls?: boolean;
  cert_expires?: string | null; cert_fingerprint?: string | null; connections?: number; version?: string;
};

const MODES: { value: LdapApp["mfa_mode"]; label: string }[] = [
  { value: "append_or_push", label: "Code appended to password, or push (recommended)" },
  { value: "append", label: "Code appended to password only" },
  { value: "push", label: "Push only" },
];
const modeLabel = (v: string) => MODES.find((o) => o.value === v)?.label ?? v;
const lines = (s: string) => s.split("\n").map((x) => x.trim()).filter(Boolean);

export default function LdapApps() {
  const list = useLoad(() => api<LdapApp[]>("/api/admin/ldap-apps", { realm: "staff" }));
  const dirs = useLoad(() => api<any[]>("/api/admin/directories", { realm: "staff" }));
  const groups = useLoad(() => api<any[]>("/api/admin/groups", { realm: "staff" }));
  const policies = useLoad(() => api<any[]>("/api/admin/policies", { realm: "staff" }));
  const status = useLoad(() => api<ProxyStatus>("/api/admin/ldap-proxy/status", { realm: "staff" }));
  const [edit, setEdit] = useState<Partial<LdapApp> | null>(null);
  const toast = useToast();
  const confirm = useConfirm();
  const usable = (dirs.data || []).filter((d) => d.kind === "ad" || d.kind === "ldap");
  const dir = (id: number | null) => dirs.data?.find((d) => d.id === id);

  async function remove(a: LdapApp) {
    if (!(await confirm({ title: `Delete ${a.name}?`, body: "The app can no longer sign users in through the LDAP proxy.", confirm: "Delete", danger: true }))) return;
    try { await api(`/api/admin/ldap-apps/${a.id}`, { realm: "staff", method: "DELETE" }); toast("Deleted"); list.reload(); } catch (e: any) { toast(e.message, true); }
  }
  const blank: Partial<LdapApp> = {
    name: "", description: "", enabled: true, allowed_networks: [], directory_id: usable[0]?.id ?? null, policy_id: null, group_ids: [], mfa_mode: "append_or_push",
    service_account_dns: [], require_tls: true, allow_search: true, allow_user_search: false, search_base_dn: "", max_search_results: 1000,
  };
  const st = status.data;

  return (
    <>
      <PageHead title="LDAP apps" sub="Apps that sign users in with an LDAP bind. OpenMFA checks the password with your directory, then the second factor."
        actions={<Can role="admin"><button className="btn primary" onClick={() => setEdit(blank)}>Add app</button></Can>} />
      {st && (st.online ? (
        <div className="card row wrap" style={{ marginBottom: 16, gap: 16 }} aria-label="LDAP proxy status">
          <b>LDAP proxy: Online</b>
          <span className="small muted">last seen {ago(st.updated_at)}</span>
          {st.ldap_port ? <span className="small">LDAP port {st.ldap_port}</span> : null}
          {st.ldaps_port ? <span className="small">LDAPS port {st.ldaps_port}</span> : null}
          <span className="small">StartTLS {st.starttls ? "on" : "off"}</span>
          {st.cert_expires && <span className="small">Certificate expires {fmtDate(st.cert_expires)}</span>}
        </div>
      ) : (
        <div className="alert warn" style={{ marginBottom: 16 }}>LDAP proxy: Not running. Start it with <code>docker compose --profile ldap up -d</code>.</div>
      ))}
      <div className="card stack" style={{ marginBottom: 16 }}>
        <b>Connect your app</b>
        <div className="small">
          Server <span className="mono">{st?.host || window.location.hostname}</span>
          {st?.ldap_port ? <>, LDAP port <span className="mono">{st.ldap_port}</span></> : null}
          {st?.ldaps_port ? <>, LDAPS port <span className="mono">{st.ldaps_port}</span></> : null}
        </div>
        <ul className="small muted" style={{ margin: 0, paddingLeft: 18 }}>
          <li>Users sign in with their password followed by their 6-digit code (password123456), or their password alone to get a push.</li>
          <li>Set the app's LDAP timeout to at least the policy push timeout plus 5 seconds.</li>
          <li>Service accounts listed here skip the second factor; use them only for directory lookups.</li>
        </ul>
      </div>
      <div className="card flush">
        <Err e={list.error} />
        {list.data?.length === 0 ? <Empty icon="server" title="No LDAP apps yet">Add one to let an app sign users in with OpenMFA over LDAP.</Empty> : (
          <div className="t-scroll"><table className="t">
            <thead><tr><th>App</th><th>Client networks</th><th>Directory</th><th>Second factor</th><th>Last used</th><th /></tr></thead>
            <tbody>{!list.data && !list.error && <SkeletonRows cols={6} />}{list.data?.map((a) => {
              const d = dir(a.directory_id);
              const plain = !!d && String(d.url).toLowerCase().startsWith("ldap://") && !d.start_tls;
              return (
                <tr key={a.id}>
                  <td><b>{a.name}</b> {!a.enabled && <Badge kind="bad">disabled</Badge>} {!a.require_tls && <Badge kind="warn">TLS not required</Badge>} {plain && <Badge kind="warn">upstream not encrypted</Badge>}<div className="small faint">{a.description}</div></td>
                  <td className="small mono">{a.allowed_networks.join(", ")}</td>
                  <td className="small">{d ? d.name : <span className="faint">none</span>}</td>
                  <td className="small">{modeLabel(a.mfa_mode)}{a.service_account_dns.length > 0 && <div className="faint">{a.service_account_dns.length} service account{a.service_account_dns.length === 1 ? "" : "s"}</div>}</td>
                  <td className="small muted">{ago(a.last_used_at)}</td>
                  <td style={{ textAlign: "right", whiteSpace: "nowrap" }}><Can role="admin">
                    <button className="btn sm" onClick={() => setEdit(a)}>Edit</button>{" "}
                    <button className="btn sm danger" onClick={() => remove(a)}>Delete</button>
                  </Can></td>
                </tr>
              );
            })}</tbody>
          </table></div>
        )}
      </div>
      {edit && <AppModal app={edit} dirs={usable} groups={groups.data || []} policies={policies.data || []} onClose={(saved) => { setEdit(null); if (saved) list.reload(); }} />}
    </>
  );
}

function AppModal({ app, dirs, groups, policies, onClose }: { app: Partial<LdapApp>; dirs: any[]; groups: any[]; policies: any[]; onClose: (saved: boolean) => void }) {
  const [v, setV] = useState({ ...app, nets: (app.allowed_networks || []).join("\n"), svc: (app.service_account_dns || []).join("\n") });
  const [err, setErr] = useState("");
  const toast = useToast();
  const isNew = !app.id;
  async function save() {
    setErr("");
    const body = {
      name: v.name, description: v.description ?? "", enabled: !!v.enabled, allowed_networks: lines(v.nets), directory_id: v.directory_id ?? null, policy_id: v.policy_id ?? null,
      group_ids: v.group_ids || [], mfa_mode: v.mfa_mode, service_account_dns: lines(v.svc), require_tls: !!v.require_tls,
      allow_search: !!v.allow_search, allow_user_search: !!v.allow_user_search, search_base_dn: (v.search_base_dn || "").trim(), max_search_results: Number(v.max_search_results),
    };
    try {
      await api(isNew ? "/api/admin/ldap-apps" : `/api/admin/ldap-apps/${app.id}`, { realm: "staff", method: isNew ? "POST" : "PATCH", body });
      toast("Saved");
      onClose(true);
    } catch (e: any) { setErr(e.message); }
  }
  const toggleGroup = (id: number) => setV({ ...v, group_ids: v.group_ids?.includes(id) ? v.group_ids.filter((g) => g !== id) : [...(v.group_ids || []), id] });
  const noDirs = dirs.length === 0;
  return (
    <Modal wide title={isNew ? "Add LDAP app" : `Edit ${app.name}`} onClose={() => onClose(false)}
      footer={<><button className="btn" onClick={() => onClose(false)}>Cancel</button><button className="btn primary" disabled={noDirs} onClick={save}>Save</button></>}>
      <div className="stack">
        <Err e={err} />
        <Field label="Name"><input autoFocus value={v.name || ""} onChange={(e) => setV({ ...v, name: e.target.value })} /></Field>
        <Field label="Description"><input value={v.description || ""} onChange={(e) => setV({ ...v, description: e.target.value })} /></Field>
        <Field label="Allowed client networks" hint="One IP address or CIDR range per line. The proxy identifies the app by the address it connects from."><textarea rows={3} className="mono" value={v.nets} onChange={(e) => setV({ ...v, nets: e.target.value })} /></Field>
        <Field label="Directory" hint={noDirs ? "Add an Active Directory or LDAP directory first" : "Passwords are checked against this directory."}>
          <select value={v.directory_id ?? ""} onChange={(e) => setV({ ...v, directory_id: e.target.value ? Number(e.target.value) : null })}>
            <option value="">Choose a directory</option>{dirs.map((d) => <option key={d.id} value={d.id}>{d.name}</option>)}
          </select>
        </Field>
        <Field label="Policy" hint="Leave on inherit to use the user's or group's policy.">
          <select value={v.policy_id ?? ""} onChange={(e) => setV({ ...v, policy_id: e.target.value ? Number(e.target.value) : null })}>
            <option value="">— inherit —</option>{policies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select>
        </Field>
        <Field label="Second factor">
          <select value={v.mfa_mode} onChange={(e) => setV({ ...v, mfa_mode: e.target.value as LdapApp["mfa_mode"] })}>{MODES.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}</select>
        </Field>
        <Field label="Service accounts" hint="Optional, one DN or user principal name per line. These skip the second factor; use them for directory lookups only."><textarea rows={2} className="mono" value={v.svc} onChange={(e) => setV({ ...v, svc: e.target.value })} /></Field>
        <Field label="Who can sign in" hint="Leave all unchecked to allow every user.">
          <div className="stack">{groups.map((g) => <label key={g.id} className="row"><input type="checkbox" checked={!!v.group_ids?.includes(g.id)} onChange={() => toggleGroup(g.id)} /> {g.name}</label>)}
            {groups.length === 0 && <span className="small muted">No groups yet. Every user can sign in.</span>}</div>
        </Field>
        <label className="row"><input type="checkbox" checked={!!v.require_tls} onChange={(e) => setV({ ...v, require_tls: e.target.checked })} /> Require TLS (LDAPS or StartTLS) before sign-in</label>
        {!v.require_tls && <div className="alert warn">Passwords and codes will cross the network in clear text.</div>}
        <label className="row"><input type="checkbox" checked={!!v.allow_search} onChange={(e) => setV({ ...v, allow_search: e.target.checked })} /> Allow service accounts to search</label>
        <label className="row"><input type="checkbox" checked={!!v.allow_user_search} onChange={(e) => setV({ ...v, allow_user_search: e.target.checked })} /> Allow signed-in users to search</label>
        <Field label="Search base DN" hint="Optional. Searches are limited to this subtree. Blank uses the directory's base DN."><input className="mono" value={v.search_base_dn || ""} onChange={(e) => setV({ ...v, search_base_dn: e.target.value })} /></Field>
        <Field label="Max search results"><input type="number" value={Number.isNaN(v.max_search_results) ? "" : v.max_search_results ?? ""} onChange={(e) => setV({ ...v, max_search_results: e.target.value === "" ? NaN : Number(e.target.value) })} /></Field>
        <label className="row"><input type="checkbox" checked={!!v.enabled} onChange={(e) => setV({ ...v, enabled: e.target.checked })} /> Enabled</label>
      </div>
    </Modal>
  );
}

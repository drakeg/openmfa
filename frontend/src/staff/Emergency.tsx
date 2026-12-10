import { createContext, ReactNode, useCallback, useContext, useEffect, useState } from "react";
import { api, fmtDate } from "../api";
import { Err, Field, Icon, Modal, useConfirm, useToast } from "../ui";
import { can } from "./Shell";
import { staffCtx } from "./ctx";

type Em = { active: boolean; reason?: string; started_by?: string; started_at?: string; until?: string; clients?: string[]; groups?: string[] };
const EmCtx = createContext<{ em: Em; reload: () => void }>({ em: { active: false }, reload: () => {} });
export const useEmergency = () => useContext(EmCtx);

/** Polls emergency mode so every console shows the banner within a minute of it changing. */
export function EmergencyProvider({ children }: { children: ReactNode }) {
  const [em, setEm] = useState<Em>({ active: false });
  const reload = useCallback(() => { api<Em>("/api/admin/emergency", { realm: "staff" }).then(setEm).catch(() => {}); }, []);
  useEffect(() => { reload(); const t = setInterval(reload, 60_000); return () => clearInterval(t); }, [reload]);
  return <EmCtx.Provider value={{ em, reload }}>{children}</EmCtx.Provider>;
}

const scopeText = (em: Em) => [...(em.clients || []), ...(em.groups || [])].join(", ") || "all RADIUS clients and users";

export function EmergencyBanner() {
  const { em, reload } = useEmergency();
  const staff = useContext(staffCtx);
  const confirm = useConfirm();
  const toast = useToast();
  if (!em.active) return null;
  async function off() {
    if (!(await confirm({ title: "Turn off emergency mode?", body: "Sign-ins need the second factor again straight away.", confirm: "Turn off" }))) return;
    try { await api("/api/admin/emergency", { realm: "staff", method: "DELETE" }); toast("Emergency mode off"); reload(); } catch (e: any) { toast(e.message, true); }
  }
  return (
    <div className="em-banner" role="alert">
      <Icon n="alert" size={18} />
      <div style={{ flex: 1 }}>
        <b>Emergency mode is on.</b> RADIUS sign-ins for {scopeText(em)} skip the second factor (password still required) until {fmtDate(em.until)}.
        <div className="small">Turned on by {em.started_by}: {em.reason}</div>
      </div>
      {staff && can(staff, "admin") && <button className="btn sm" onClick={off}>Turn off</button>}
    </div>
  );
}

const DURATIONS: [number, string][] = [[15, "15 minutes"], [60, "1 hour"], [120, "2 hours"], [240, "4 hours"], [480, "8 hours"], [720, "12 hours"]];

/** Admin-only button + dialog to turn emergency mode on. */
export function EmergencyButton() {
  const { em, reload } = useEmergency();
  const staff = useContext(staffCtx);
  const [open, setOpen] = useState(false);
  if (em.active || !staff || !can(staff, "admin")) return null;
  return <>
    <button className="btn danger" onClick={() => setOpen(true)}><Icon n="alert" size={16} />Emergency mode</button>
    {open && <EmergencyModal onClose={(on) => { setOpen(false); on && reload(); }} />}
  </>;
}

function EmergencyModal({ onClose }: { onClose: (on: boolean) => void }) {
  const [reason, setReason] = useState("");
  const [minutes, setMinutes] = useState(60);
  const [clients, setClients] = useState<number[]>([]);
  const [groups, setGroups] = useState<number[]>([]);
  const [opts, setOpts] = useState<{ clients: any[]; groups: any[] }>({ clients: [], groups: [] });
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const toast = useToast();
  useEffect(() => {
    Promise.all([api<any[]>("/api/admin/radius-clients", { realm: "staff" }).catch(() => []), api<any[]>("/api/admin/groups", { realm: "staff" }).catch(() => [])])
      .then(([c, g]) => setOpts({ clients: c, groups: g }));
  }, []);
  const toggle = (list: number[], set: (v: number[]) => void, id: number) => set(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  async function go() {
    setBusy(true);
    try { await api("/api/admin/emergency", { realm: "staff", body: { reason, minutes, client_ids: clients, group_ids: groups } }); toast("Emergency mode on"); onClose(true); }
    catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  return (
    <Modal title="Turn on emergency mode" onClose={() => onClose(false)} footer={<>
      <button className="btn" onClick={() => onClose(false)}>Cancel</button>
      <button className="btn danger" disabled={busy || reason.trim().length < 5} onClick={go}>Turn on</button>
    </>}>
      <div className="stack">
        <div className="alert warn">While it's on, RADIUS sign-ins in scope are accepted with the password alone. Use it only when the second factor is broken for everyone (phone network or SMS outage, time server failure). Disabled and locked users are still refused. Every sign-in it lets through is in the audit log.</div>
        <Err e={err} />
        <Field label="Reason (required, recorded in the audit log)"><input value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. SMS provider outage, incident #4821" /></Field>
        <Field label="Turn off automatically after"><select value={minutes} onChange={(e) => setMinutes(+e.target.value)}>{DURATIONS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</select></Field>
        <div className="field"><span>Limit to RADIUS clients <span className="faint">(none selected = all)</span></span>
          <div className="row wrap" style={{ gap: 6 }}>{opts.clients.map((c) => <label key={c.id} className="chk"><input type="checkbox" checked={clients.includes(c.id)} onChange={() => toggle(clients, setClients, c.id)} />{c.name}</label>)}{!opts.clients.length && <span className="faint small">No clients</span>}</div>
        </div>
        <div className="field"><span>Limit to groups <span className="faint">(none selected = all users)</span></span>
          <div className="row wrap" style={{ gap: 6 }}>{opts.groups.map((g) => <label key={g.id} className="chk"><input type="checkbox" checked={groups.includes(g.id)} onChange={() => toggle(groups, setGroups, g.id)} />{g.name}</label>)}{!opts.groups.length && <span className="faint small">No groups</span>}</div>
        </div>
      </div>
    </Modal>
  );
}

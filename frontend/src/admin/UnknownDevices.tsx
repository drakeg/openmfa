import { ago, api } from "../api";
import { Can } from "../staff/ctx";
import { useLoad, useToast } from "../ui";

/** Devices FreeRADIUS ignored because no client has their address. Shows nothing when there are none. */
export default function UnknownDevices({ onAdd }: { onAdd: (address: string) => void }) {
  const list = useLoad(() => api<{ address: string; first_seen_at: string; last_seen_at: string }[]>("/api/admin/radius-clients/unknown", { realm: "staff" }));
  const toast = useToast();
  if (!list.data?.length) return null;
  async function dismiss(address: string) {
    try { await api(`/api/admin/radius-clients/unknown/${encodeURIComponent(address)}`, { realm: "staff", method: "DELETE" }); list.reload(); }
    catch (e: any) { toast(e.message, true); }
  }
  return (
    <section className="card" style={{ marginBottom: 16 }} aria-label="Unknown devices">
      <h2>Unknown devices</h2>
      <p className="muted small">These addresses sent RADIUS requests, but no client is registered for them, so they got no answer. Add the ones that are yours. The sender's address can be forged, so check it on the device.</p>
      <ul className="checks">
        {list.data.map((x) => (
          <li key={x.address}>
            <div style={{ flex: 1 }}><b className="mono">{x.address}</b><div className="small muted">last seen {ago(x.last_seen_at)}</div></div>
            <Can role="admin">
              <button className="btn sm" onClick={() => onAdd(x.address)}>Add as client</button>
              <button className="btn sm ghost" onClick={() => dismiss(x.address)}>Dismiss</button>
            </Can>
          </li>
        ))}
      </ul>
    </section>
  );
}

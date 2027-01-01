import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { ago, api, download, METHOD_LABEL } from "../api";
import { PageHead } from "../staff/Shell";
import { Badge, Empty, Err, Icon, SkeletonCard, SkeletonRows, useLoad, useToast } from "../ui";

type Step = { step: string; done: boolean; required: boolean; detail: string };
type Finding = { key: string; status: "fail" | "warn"; title: string; detail: string; count: number; last_at: string };
type Device = { id: number; device: string; address: string; description: string; steps: Step[]; findings: Finding[]; complete: boolean };
type Round = { at: string; ms: number; answer: string; password_kind: string; reason: string; message: string };
type SignIn = { started_at: string; username: string; caller: string; outcome: string; method: string; reason: string; rounds: Round[] };

const OUTCOME: Record<string, [string, string]> = {
  accept: ["ok", "Signed in"], reject: ["bad", "Refused"], error: ["bad", "Error"], unfinished: ["warn", "No answer"], open: ["info", "Waiting"],
};
const ANSWER: Record<string, string> = { accept: "Accepted", reject: "Refused", challenge: "Asked", error: "Error" };
const clock = (v: string) => new Date(v.endsWith("Z") ? v : v + "Z").toLocaleString(undefined, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" });

export default function Pilot() {
  const r = useLoad(() => api<Device[]>("/api/admin/pilot", { realm: "staff" }));
  const [picked, setPicked] = useState(0);
  const [n, setN] = useState(0);
  const toast = useToast();
  const d = r.data?.find((x) => x.id === picked) || r.data?.[0];
  return (
    <>
      <PageHead title="VPN pilot" sub="Try each VPN with a few people first. This page shows what the device did and what to change on it." actions={<>
        <button className="btn" onClick={() => { r.reload(); setN(n + 1); }}>Refresh</button>
        <button className="btn" onClick={() => download("/api/admin/pilot/report.txt", "openmfa-pilot.txt").catch((e) => toast(e.message, true))}><Icon n="download" size={16} />Download report</button>
      </>} />
      <Err e={r.error} />
      {!r.data && !r.error && <SkeletonCard lines={8} />}
      {r.data && !d && <div className="card"><Empty icon="server" title="No VPN is registered yet" action={<Link className="btn primary" to="/admin/radius">Add a RADIUS client</Link>}>Add your VPN as a RADIUS client, then sign in through it.</Empty></div>}
      {d && (
        <div className="stack">
          {r.data!.length > 1 && (
            <label className="field" style={{ maxWidth: 360 }}><span>Device</span>
              <select value={d.id} onChange={(e) => setPicked(+e.target.value)}>{r.data!.map((x) => <option key={x.id} value={x.id}>{x.device}</option>)}</select>
            </label>
          )}
          <div className={"alert " + (d.findings.some((f) => f.status === "fail") ? "err" : d.complete ? "ok" : "warn")}>
            {d.findings.some((f) => f.status === "fail") ? `${d.device}: a setting on the device needs to change.`
              : d.complete ? `${d.device}: every step has been tried and worked.` : `${d.device}: ${d.steps.filter((s) => s.required && !s.done).length} steps still to try.`}
          </div>
          {d.findings.length > 0 && (
            <section className="card" aria-label="What to change">
              <h2>What to change</h2>
              <ul className="checks">
                {d.findings.map((f) => (
                  <li key={f.key}>
                    <Badge kind={f.status === "fail" ? "bad" : "warn"}>{f.status === "fail" ? "Fix first" : "Look at this"}</Badge>
                    <div><b>{f.title}</b><div className="small muted">{f.detail} Seen {f.count === 1 ? "once" : `${f.count} times`}, last {ago(f.last_at)}.</div></div>
                  </li>
                ))}
              </ul>
            </section>
          )}
          <section className="card" aria-label="Steps">
            <h2>Steps</h2>
            <ul className="checks">
              {d.steps.map((s) => (
                <li key={s.step}>
                  <Badge kind={s.done ? "ok" : s.required ? "warn" : ""}>{s.done ? "Done" : s.required ? "To do" : "Optional"}</Badge>
                  <div><b>{s.step}</b>{s.detail && <div className="small muted">{s.detail}</div>}</div>
                </li>
              ))}
            </ul>
            <p className="small muted">This page cannot see what happens while OpenMFA is stopped. Stop it once and check that the VPN refuses everybody.</p>
          </section>
          <SignIns id={d.id} refresh={n} />
        </div>
      )}
    </>
  );
}

function SignIns({ id, refresh }: { id: number; refresh: number }) {
  const [problems, setProblems] = useState(false);
  const [open, setOpen] = useState<string>("");
  const r = useLoad(() => api<SignIn[]>(`/api/admin/pilot/${id}/sign-ins?problems=${problems}`, { realm: "staff" }), [id, problems, refresh]);
  return (
    <section className="card flush" aria-label="Sign-ins">
      <div className="card-h"><h2>Sign-ins</h2><label className="check small"><input type="checkbox" checked={problems} onChange={(e) => setProblems(e.target.checked)} /> Only problems</label></div>
      <Err e={r.error} />
      {r.data?.length === 0 ? <Empty icon="log" title={problems ? "No problems" : "No sign-ins yet"}>{problems ? "Every recorded sign-in through this device worked. Clear the filter to see them." : "Sign in through the VPN, then choose Refresh."}</Empty> : (
        <div className="t-scroll"><table className="t">
          <thead><tr><th>Time</th><th>User</th><th>Result</th><th className="hide-sm">Why</th><th className="hide-sm">Caller</th><th aria-label="Details" /></tr></thead>
          <tbody>
            {!r.data && <SkeletonRows cols={6} />}
            {r.data?.map((x, i) => {
              const key = x.started_at + i, on = open === key, [kind, label] = OUTCOME[x.outcome] || ["", x.outcome];
              return (
                <Fragment key={key}>
                  <tr>
                    <td className="small">{clock(x.started_at)}</td><td>{x.username || "—"}</td><td><Badge kind={kind}>{label}</Badge></td>
                    <td className="hide-sm small">{x.reason || METHOD_LABEL[x.method] || x.method || "—"}</td><td className="hide-sm mono small">{x.caller || "not sent"}</td>
                    <td><button className="btn sm ghost" aria-expanded={on} onClick={() => setOpen(on ? "" : key)}>{on ? "Hide" : "Details"}</button></td>
                  </tr>
                  {on && <tr><td colSpan={6}><ol className="checks" aria-label="Requests">
                    {x.rounds.map((q, j) => (
                      <li key={j}><div><b>{clock(q.at)}: {ANSWER[q.answer] || q.answer} after {(q.ms / 1000).toFixed(1)} s</b>
                        <div className="small muted">{[q.message && `The user saw: "${q.message}"`, q.reason && `Reason: ${q.reason}`].filter(Boolean).join(" ")}</div></div></li>
                    ))}
                  </ol></td></tr>}
                </Fragment>
              );
            })}
          </tbody>
        </table></div>
      )}
    </section>
  );
}

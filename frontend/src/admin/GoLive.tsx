import { Link } from "react-router-dom";
import { api } from "../api";
import { PageHead } from "../staff/Shell";
import { Badge, Err, SkeletonCard, useLoad } from "../ui";

type Check = { section: string; key: string; title: string; status: "ok" | "warn" | "fail"; detail: string; link: string };
type Report = { ready: boolean; counts: { ok: number; warn: number; fail: number }; checks: Check[] };

const LABEL = { ok: ["ok", "OK"], warn: ["warn", "Look at this"], fail: ["bad", "Fix first"] } as const;

export default function GoLive() {
  const r = useLoad(() => api<Report>("/api/admin/readiness", { realm: "staff" }));
  const sections = [...new Set(r.data?.checks.map((c) => c.section))];
  const { fail = 0, warn = 0 } = r.data?.counts || {};
  return (
    <>
      <PageHead title="Go-live check" sub="What to finish before real users depend on this server." actions={<button className="btn" onClick={r.reload}>Check again</button>} />
      <Err e={r.error} />
      {!r.data && !r.error && <SkeletonCard lines={8} />}
      {r.data && (
        <div className="stack">
          <div className={"alert " + (fail ? "err" : warn ? "warn" : "ok")}>
            {fail ? `${fail} ${fail === 1 ? "thing" : "things"} to fix before you go live${warn ? `, and ${warn} to look at` : ""}.`
              : warn ? `Nothing blocks you. ${warn} ${warn === 1 ? "thing" : "things"} to look at.` : "Everything checked here is in order."}
          </div>
          {sections.map((s) => (
            <section className="card" key={s} aria-label={s}>
              <h2>{s}</h2>
              <ul className="checks">
                {r.data!.checks.filter((c) => c.section === s).map((c) => (
                  <li key={c.key}>
                    <Badge kind={LABEL[c.status][0]}>{LABEL[c.status][1]}</Badge>
                    <div><b>{c.title}</b><div className="small muted">{c.detail}{c.status !== "ok" && c.link && <> <Link to={c.link}>Open</Link></>}</div></div>
                  </li>
                ))}
              </ul>
            </section>
          ))}
          <p className="small muted">This page cannot see everything. Also try a sign-in through each real device, and stop OpenMFA once to see that the VPN refuses everybody.</p>
        </div>
      )}
    </>
  );
}

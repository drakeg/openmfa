import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { totp } from "./helpers";

const RUN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".run");
const API = "http://127.0.0.1:8765";

async function sleep(ms: number) {
  await new Promise((r) => setTimeout(r, ms));
}

/** Waits for the harness to finish seeding, then signs in as the staff admin once and keeps the token for every test. */
export default async function globalSetup() {
  const file = path.join(RUN, "fixtures.json");
  const deadline = Date.now() + 120_000;
  for (;;) {
    if (fs.existsSync(file)) {
      try {
        if ((await fetch(`${API}/api/health`)).ok) break;
      } catch { /* the API is still starting */ }
    }
    if (Date.now() > deadline) throw new Error("The e2e API did not become ready within 120 s");
    await sleep(500);
  }
  const fx = JSON.parse(fs.readFileSync(file, "utf8"));
  const post = async (url: string, body: object) => {
    const r = await fetch(`${API}${url}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    if (!r.ok) throw new Error(`${url} -> ${r.status} ${await r.text()}`);
    return r.json();
  };
  const first = await post("/api/staff/login", { username: fx.staff.username, password: fx.staff.password });
  const done = await post("/api/staff/login/verify", { ticket: first.ticket, code: totp(fx.staff.totp_secret) });
  fs.writeFileSync(path.join(RUN, "staff.json"), JSON.stringify({ token: done.token }), { mode: 0o600 });
}

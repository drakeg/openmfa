import { checkLook, expect, test } from "./helpers";

const now = Date.now();
const at = (secondsAgo: number) => new Date(now - secondsAgo * 1000).toISOString();
const step = (name: string, done: boolean, required = true) => ({ step: name, done, required, detail: done ? "2 minutes ago" : "" });

test("VPN pilot: steps, what to change on the device, and the sign-ins behind it", async ({ adminPage: page }, info) => {
  await page.route("**/api/admin/pilot", (r) => r.fulfill({ json: [
    { id: 1, device: "main-vpn", address: "192.0.2.10", description: "", complete: false,
      steps: [step("Signed in with a code", true), step("Signed in with a push approval", false), step("Accounting received", false, false)],
      findings: [{ key: "timeout", status: "fail", title: "The device gives up too early", detail: "Set its RADIUS timeout to 60 seconds.", count: 2, last_at: at(60) }] },
    { id: 2, device: "branch-vpn", address: "192.0.2.20", description: "", complete: true, steps: [step("Signed in with a code", true)], findings: [] },
  ] }));
  const good = { started_at: at(300), username: "alice", caller: "203.0.113.5", outcome: "accept", method: "totp", reason: "",
    rounds: [{ at: at(300), ms: 120, answer: "challenge", password_kind: "PAP", reason: "", message: "Enter your security code:" }, { at: at(290), ms: 90, answer: "accept", password_kind: "PAP", reason: "", message: "" }] };
  const bad = { started_at: at(100), username: "bob", caller: "", outcome: "reject", method: "push", reason: "push expired",
    rounds: [{ at: at(100), ms: 30000, answer: "reject", password_kind: "PAP", reason: "push expired", message: "Push was denied or timed out" }] };
  await page.route("**/api/admin/pilot/*/sign-ins?*", (r) => r.fulfill({ json: r.request().url().includes("problems=true") ? [bad] : [bad, good] }));
  await page.goto("/admin/pilot");
  await expect(page.getByText("main-vpn: a setting on the device needs to change.")).toBeVisible();
  await expect(page.getByRole("region", { name: "What to change" }).getByText(/60 seconds\. Seen 2 times/)).toBeVisible();
  await expect(page.getByRole("region", { name: "Steps" }).getByRole("listitem").filter({ hasText: "push approval" }).getByText("To do")).toBeVisible();
  const list = page.getByRole("region", { name: "Sign-ins" });
  await expect(list.getByRole("cell", { name: "alice" })).toBeVisible();
  await list.getByRole("button", { name: "Details" }).first().click();
  await expect(list.getByText(/Refused after 30\.0 s/)).toBeVisible();
  await checkLook(page, info, "pilot");
  await list.getByLabel("Only problems").check();
  await expect(list.getByRole("cell", { name: "alice" })).toHaveCount(0);
  await page.getByLabel("Device").selectOption({ label: "branch-vpn" });
  await expect(page.getByText("branch-vpn: every step has been tried and worked.")).toBeVisible();
  await expect(page.getByRole("region", { name: "What to change" })).toHaveCount(0);
});

test("VPN pilot: the real server answers, and the report downloads", async ({ adminPage: page, api }, info) => {
  const name = `pilot-${info.project.name}-${Date.now()}`;
  const n = 100 + ["light", "dark", "mobile-light", "mobile-dark"].indexOf(info.project.name) + info.retry * 10;
  const made = await (await api.post("/api/admin/radius-clients", { data: { name, address: `198.51.100.${n}`, secret: "s".repeat(24), description: "Model X, firmware 7" } })).json();
  await page.goto("/admin/pilot");
  const device = page.getByLabel("Device");
  if (await device.count()) await device.selectOption({ label: name });
  await expect(page.getByText(new RegExp(`${name}: \\d steps still to try`))).toBeVisible();
  await expect(page.getByText("No sign-ins yet")).toBeVisible();
  const [file] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Download report" }).click()]);
  expect(file.suggestedFilename()).toBe("openmfa-pilot.txt");
  await api.delete(`/api/admin/radius-clients/${made.id}`);
});

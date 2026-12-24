import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { APIRequestContext, expect, Locator, Page, request as pwRequest, test as base, TestInfo } from "@playwright/test";

const RUN = path.resolve(path.dirname(fileURLToPath(import.meta.url)), ".run");
export const API_URL = "http://127.0.0.1:8765";
export const REDIRECT_URI = "http://localhost:4173/e2e-callback";

export type PortalUser = { username: string; password: string; code: string };
export type Fixtures = {
  staff: { username: string; password: string; totp_secret: string };
  users: Record<string, PortalUser>;
  certs: { sign: string; enc: string; ec: string; expired: string; metadata: string };
  saml: { encrypted_id: number; expired_id: number };
  backchannel: { ok_uri: string; down_uri: string };
  ldap: { port: number };
};

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 6238 TOTP: SHA-1, 6 digits, 30 second steps. */
export function totp(base32: string, now: number = Date.now()): string {
  let bits = "";
  for (const c of base32.replace(/=+$/, "").toUpperCase()) bits += B32.indexOf(c).toString(2).padStart(5, "0");
  const bytes = Buffer.alloc(Math.floor(bits.length / 8));
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(now / 1000 / 30)));
  const h = crypto.createHmac("sha1", bytes).update(counter).digest();
  const o = h[h.length - 1] & 0x0f;
  const n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1_000_000).padStart(6, "0");
}

export function fixtures(): Fixtures {
  return JSON.parse(fs.readFileSync(path.join(RUN, "fixtures.json"), "utf8"));
}

export function staffToken(): string {
  return JSON.parse(fs.readFileSync(path.join(RUN, "staff.json"), "utf8")).token;
}

export const test = base.extend<{ adminPage: Page; portalUser: PortalUser; api: APIRequestContext }>({
  adminPage: async ({ page }, use) => {
    await page.addInitScript((t) => sessionStorage.setItem("omfa.staff", t), staffToken());
    await use(page);
  },
  portalUser: async ({}, use, testInfo) => {
    await use(fixtures().users[testInfo.project.name]);
  },
  api: async ({}, use) => {
    const ctx = await pwRequest.newContext({ baseURL: API_URL, extraHTTPHeaders: { Authorization: `Bearer ${staffToken()}` } });
    await use(ctx);
    await ctx.dispose();
  },
});
export { expect };

export async function expectTheme(page: Page, project: string): Promise<void> {
  await expect(page.locator("html")).toHaveAttribute("data-theme", project.includes("dark") ? "dark" : "light");
}

export async function expectNoHorizontalOverflow(page: Page): Promise<void> {
  if (!(page.viewportSize()?.width && page.viewportSize()!.width < 500)) return;
  const [scroll, inner] = await page.evaluate(() => [document.documentElement.scrollWidth, window.innerWidth]);
  expect(scroll, "page is wider than the screen").toBeLessThanOrEqual(inner + 1);
}

export async function shot(page: Page, testInfo: TestInfo, name: string): Promise<void> {
  await testInfo.attach(name, { body: await page.screenshot({ fullPage: true }), contentType: "image/png" });
}

/** Signs a portal user in over the API with their temporary code and returns the session token. */
export async function portalApiLogin(api: APIRequestContext, u: PortalUser): Promise<string> {
  const first = await api.post("/api/portal/login", { data: { username: u.username, password: u.password } });
  expect(first.ok(), await first.text()).toBeTruthy();
  const step = await first.json();
  const done = await api.post("/api/portal/login/verify", { data: { ticket: step.ticket, code: u.code } });
  expect(done.ok(), await done.text()).toBeTruthy();
  return (await done.json()).token;
}

/** Runs the authorization-code flow for one user at one OIDC app, without a browser. The sign-in is recorded as a session of that app. */
export async function oidcSignIn(api: APIRequestContext, app: { client_id: string; client_secret: string }, u: PortalUser, scope = "openid"): Promise<void> {
  const q = new URLSearchParams({ client_id: app.client_id, redirect_uri: REDIRECT_URI, response_type: "code", scope, state: "e2e" });
  const auth = await api.get(`/api/oidc/authorize?${q}`, { maxRedirects: 0 });
  expect(auth.status(), await auth.text()).toBe(302);
  const req = new URL(auth.headers()["location"], API_URL).searchParams.get("req");
  expect(req).toBeTruthy();
  const token = await portalApiLogin(api, u);
  const done = await api.post("/api/oidc/authorize/complete", { data: { req }, headers: { Authorization: `Bearer ${token}` } });
  expect(done.ok(), await done.text()).toBeTruthy();
  const code = new URL((await done.json()).redirect).searchParams.get("code");
  expect(code).toBeTruthy();
  const tok = await api.post("/api/oidc/token", {
    form: { grant_type: "authorization_code", code: code!, redirect_uri: REDIRECT_URI, client_id: app.client_id, client_secret: app.client_secret },
    headers: { Authorization: "" },
  });
  expect(tok.ok(), await tok.text()).toBeTruthy();
}

/** Creates an OIDC app through the admin API. Returns the response, including client_id and client_secret. */
export async function createOidcApp(api: APIRequestContext, body: object): Promise<any> {
  const r = await api.post("/api/admin/sso/apps", { data: { redirect_uris: [REDIRECT_URI], group_ids: [], public: false, enabled: true, ...body } });
  expect(r.ok(), await r.text()).toBeTruthy();
  return r.json();
}

/** Creates a SAML app through the admin API (for tests that start from an existing app). */
export async function createSamlApp(api: APIRequestContext, body: object): Promise<any> {
  const r = await api.post("/api/admin/saml/apps", {
    data: { nameid_format: "email", sign_response: true, group_ids: [], enabled: true, sp_cert: "", require_signed_requests: false, slo_url: "", slo_binding: "redirect",
      encrypt_assertions: false, sp_encryption_cert: "", ...body },
  });
  expect(r.ok(), await r.text()).toBeTruthy();
  return r.json();
}

export async function auditRows(api: APIRequestContext, q: string): Promise<any[]> {
  const r = await api.get(`/api/admin/audit?q=${encodeURIComponent(q)}&days=1&limit=100`);
  expect(r.ok(), await r.text()).toBeTruthy();
  return (await r.json()).items;
}

/** The input, textarea or select of a form field, found by its exact label text (the hint text under it is not part of the match). */
export function fieldBox(page: Page, label: string): Locator {
  return page.getByRole("dialog").locator("label.field").filter({ has: page.getByText(label, { exact: true }) });
}
export function field(page: Page, label: string): Locator {
  return fieldBox(page, label).locator("input, textarea, select").first();
}

/** The open modal dialog. */
export function modal(page: Page): Locator {
  return page.getByRole("dialog");
}

/** Standard checks every browser scenario makes: the theme matches the project, and phones never scroll sideways. */
export async function checkLook(page: Page, testInfo: TestInfo, name: string): Promise<void> {
  await expectTheme(page, testInfo.project.name);
  await expectNoHorizontalOverflow(page);
  await shot(page, testInfo, name);
}

/** A name that is unique per project and run, so the four projects never collide. */
export function unique(prefix: string, testInfo: TestInfo): string {
  return `${prefix}-${testInfo.project.name}-${Date.now()}`;
}

/** Signs in through the portal sign-in form (also used on /sso pages): username, password, then the temporary code. */
export async function signInThroughForm(page: Page, u: PortalUser): Promise<void> {
  await page.getByLabel("Username").fill(u.username);
  await page.getByLabel("Password").fill(u.password);
  await page.getByRole("button", { name: "Continue" }).click();
  await expect(page.getByRole("heading", { name: "Verify it's you" })).toBeVisible();
  await page.getByLabel("Security code").fill(u.code);
  await page.getByRole("button", { name: "Verify" }).click();
}

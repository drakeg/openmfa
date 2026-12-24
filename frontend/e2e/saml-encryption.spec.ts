import crypto from "node:crypto";
import { checkLook, createSamlApp, expect, field, fieldBox, fixtures, signInThroughForm, test, unique } from "./helpers";

const ENCRYPT = "Encrypt assertions (only the app can read them)";
const SIGN = "App signing certificate (optional)";
const ENC = "App encryption certificate (optional)";

function ids(name: string) {
  const host = `sp-${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}.e2e.test`;
  return { entity_id: `https://${host}`, acs_url: `https://${host}/acs` };
}

test.describe("SAML encrypted assertions", () => {
  test("A1: encrypt with an RSA 2048 certificate persists", async ({ adminPage: page }, testInfo) => {
    const name = unique("A1", testInfo);
    const { sign } = fixtures().certs;
    await page.goto("/admin/apps");
    await page.getByRole("button", { name: "Add SAML app" }).click();
    await field(page, "Name").fill(name);
    await field(page, "Entity ID").fill(ids(name).entity_id);
    await field(page, "ACS URL").fill(ids(name).acs_url);
    await field(page, SIGN).fill(sign);
    await checkLook(page, testInfo, "a1-add-modal");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();

    const row = page.locator("tr", { hasText: name });
    await expect(row).toBeVisible();
    await expect(row.getByText("encrypted assertions")).toHaveCount(0);

    await row.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("checkbox", { name: ENCRYPT }).check();
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    await expect(row.getByText("encrypted assertions")).toBeVisible();
    await checkLook(page, testInfo, "a1-badge");

    await row.getByRole("button", { name: "Edit" }).click();
    await expect(page.getByRole("checkbox", { name: ENCRYPT })).toBeChecked();
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    await expect(row.getByText("encrypted assertions")).toBeVisible();
  });

  test("A2: a separate encryption certificate shows its fingerprint and expiry", async ({ adminPage: page, api }, testInfo) => {
    const name = unique("A2", testInfo);
    const { sign, enc } = fixtures().certs;
    await createSamlApp(api, { name, ...ids(name), sp_cert: sign });
    await page.goto("/admin/apps");
    const row = page.locator("tr", { hasText: name });
    await row.getByRole("button", { name: "Edit" }).click();
    await field(page, ENC).fill(enc);
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();

    await row.getByRole("button", { name: "Edit" }).click();
    const line = fieldBox(page, ENC).locator(".small.muted");
    await expect(line).toHaveText(/SHA-256 [0-9A-F:]{95} · expires /);
    const notAfter = new Date(new crypto.X509Certificate(enc).validTo).toISOString();
    const expected = await page.evaluate((iso) => new Date(iso).toLocaleDateString(), notAfter);
    await expect(line).toContainText(`expires ${expected}`);
    await checkLook(page, testInfo, "a2-fingerprint");
  });

  test("A3: no certificate disables Encrypt, and clearing both certificates unticks it", async ({ adminPage: page, api }, testInfo) => {
    const name = unique("A3", testInfo);
    const { sign, enc } = fixtures().certs;
    await page.goto("/admin/apps");
    await page.getByRole("button", { name: "Add SAML app" }).click();
    await expect(page.getByRole("checkbox", { name: ENCRYPT })).toBeDisabled();
    await checkLook(page, testInfo, "a3-add-no-certs");
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();

    await createSamlApp(api, { name, ...ids(name), sp_cert: sign, sp_encryption_cert: enc, encrypt_assertions: true });
    await page.reload();
    const row = page.locator("tr", { hasText: name });
    await expect(row.getByText("encrypted assertions")).toBeVisible();
    await row.getByRole("button", { name: "Edit" }).click();
    const box = page.getByRole("checkbox", { name: ENCRYPT });
    await expect(box).toBeChecked();
    await field(page, SIGN).fill("");
    await field(page, ENC).fill("");
    await expect(box).toBeDisabled();
    await expect(box).not.toBeChecked();
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    await expect(row.getByText("encrypted assertions")).toHaveCount(0);

    await row.getByRole("button", { name: "Edit" }).click();
    await expect(page.getByRole("checkbox", { name: ENCRYPT })).not.toBeChecked();
  });

  for (const [label, key, message] of [["an EC certificate", "ec", /RSA/], ["an expired certificate", "expired", /expired/]] as const) {
    test(`A4: ${label} is refused and nothing is saved`, async ({ adminPage: page, api }, testInfo) => {
      const name = unique(`A4-${key}`, testInfo);
      const { sign, ...certs } = fixtures().certs;
      await createSamlApp(api, { name, ...ids(name), sp_cert: sign });
      await page.goto("/admin/apps");
      const row = page.locator("tr", { hasText: name });
      await row.getByRole("button", { name: "Edit" }).click();
      await field(page, ENC).fill(certs[key]);
      await page.getByRole("checkbox", { name: ENCRYPT }).check();
      await page.getByRole("button", { name: "Save" }).click();
      const err = page.getByRole("dialog").locator(".alert.err");
      await expect(err).toBeVisible();
      await expect(err).toContainText(message);
      await expect(page.getByRole("dialog")).toBeVisible();
      await checkLook(page, testInfo, `a4-${key}-error`);
      await page.getByRole("button", { name: "Cancel" }).click();
      await expect(page.getByRole("dialog")).toBeHidden();

      await row.getByRole("button", { name: "Edit" }).click();
      await expect(field(page, ENC)).toHaveValue("");
      await expect(page.getByRole("checkbox", { name: ENCRYPT })).not.toBeChecked();
      await expect(row.getByText("encrypted assertions")).toHaveCount(0);
    });
  }

  test("A5: metadata import fills the encryption certificate and leaves Encrypt unticked", async ({ adminPage: page }, testInfo) => {
    const name = unique("A5", testInfo);
    const { metadata, enc } = fixtures().certs;
    await page.goto("/admin/apps");
    await page.getByRole("button", { name: "Add SAML app" }).click();
    await field(page, "Import from the app's metadata (optional)").fill(metadata);
    await page.getByRole("button", { name: "Read metadata" }).click();

    await expect(field(page, "Entity ID")).toHaveValue(/^https:\/\/sp-meta\.e2e\.test\//);
    await expect(field(page, "ACS URL")).toHaveValue("https://sp-meta.e2e.test/acs");
    const body = enc.replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "");
    expect((await field(page, ENC).inputValue()).replace(/-----[A-Z ]+-----/g, "").replace(/\s+/g, "")).toBe(body);
    await expect(page.getByRole("checkbox", { name: ENCRYPT })).not.toBeChecked();
    await checkLook(page, testInfo, "a5-imported");

    // The four projects share one database and an entity ID must be unique, so keep the imported host and make the path unique.
    await field(page, "Entity ID").fill(`https://sp-meta.e2e.test/${name}`);
    await field(page, "Name").fill(name);
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    const row = page.locator("tr", { hasText: name });
    await expect(row).toBeVisible();
    await expect(row.getByText("encrypted assertions")).toHaveCount(0);
  });

  test("A6: an encrypted sign-in reaches the app, and an expired certificate fails closed", async ({ page, portalUser }, testInfo) => {
    const fx = fixtures();
    const posts: string[] = [];
    await page.route("https://sp-enc.e2e.test/acs", async (route) => {
      posts.push(route.request().postData() ?? "");
      await route.fulfill({ status: 200, contentType: "text/html", body: "<h1>SP received</h1>" });
    });
    let expiredHits = 0;
    await page.route("https://sp-expired.e2e.test/**", async (route) => {
      expiredHits++;
      await route.fulfill({ status: 200, contentType: "text/html", body: "<h1>must not happen</h1>" });
    });

    await page.goto(`/api/saml/idp/${fx.saml.encrypted_id}`);
    await expect(page).toHaveURL(/\/sso\?saml=/);
    await checkLook(page, testInfo, "a6-sign-in");
    await signInThroughForm(page, portalUser);
    await expect(page.getByRole("heading", { name: "SP received" })).toBeVisible();
    expect(posts).toHaveLength(1);
    const xml = Buffer.from(new URLSearchParams(posts[0]).get("SAMLResponse") ?? "", "base64").toString("utf8");
    expect(xml).toContain("EncryptedAssertion");
    expect(xml).not.toContain("<saml:Assertion");
    expect(xml).not.toContain("<Assertion");

    await page.goto(`/api/saml/idp/${fx.saml.expired_id}`);
    await expect(page).toHaveURL(/\/sso\?saml=/);
    await signInThroughForm(page, portalUser);
    await expect(page.getByRole("heading", { name: "Can't sign in" })).toBeVisible();
    await expect(page.locator(".alert.err")).toContainText("is set up to receive encrypted sign-ins, but its encryption certificate is missing or not valid");
    await expect(page.getByRole("link", { name: "Go to the self-service portal" })).toBeVisible();
    await checkLook(page, testInfo, "a6-expired");
    expect(expiredHits).toBe(0);
  });
});

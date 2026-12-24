import {
  auditRows, checkLook, createOidcApp, expect, field, fixtures, oidcSignIn, portalApiLogin, REDIRECT_URI, test, unique,
} from "./helpers";

const SID_BOX = "The app needs the session ID (sid) in logout notices";
const URI = "Back-channel logout URI (optional)";

test.describe("OIDC back-channel logout", () => {
  test("B1: a back-channel URI shows the sid checkbox and the badge", async ({ adminPage: page }, testInfo) => {
    const name = unique("B1", testInfo);
    const { ok_uri } = fixtures().backchannel;
    await page.goto("/admin/apps");
    await page.getByRole("button", { name: "Add app", exact: true }).click();
    await field(page, "Name").fill(name);
    await field(page, "Redirect URIs").fill(REDIRECT_URI);
    await expect(page.getByRole("checkbox", { name: SID_BOX })).toHaveCount(0);
    await field(page, URI).fill(ok_uri);
    const sid = page.getByRole("checkbox", { name: SID_BOX });
    await expect(sid).toBeVisible();
    await sid.check();
    await checkLook(page, testInfo, "b1-modal");
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();

    const row = page.locator("tr", { hasText: name });
    await expect(row.getByText("back-channel logout")).toBeVisible();
    await row.getByRole("button", { name: "Edit" }).click();
    await expect(field(page, URI)).toHaveValue(ok_uri);
    await expect(page.getByRole("checkbox", { name: SID_BOX })).toBeChecked();
  });

  test("B2: each invalid URI shows its error, and clearing the field hides the checkbox", async ({ adminPage: page, api }, testInfo) => {
    const name = unique("B2", testInfo);
    const { ok_uri } = fixtures().backchannel;
    await createOidcApp(api, { name, backchannel_logout_uri: ok_uri, backchannel_logout_session_required: true });
    await page.goto("/admin/apps");
    const row = page.locator("tr", { hasText: name });
    await row.getByRole("button", { name: "Edit" }).click();

    const cases: [string, string][] = [
      ["http://rp.example.com/bcl", "The address must use https."],
      ["https://10.0.0.5/bcl", "private or local network"],
      ["https://169.254.169.254/latest", "private or local network"],
      ["https://user:pw@rp.example.com/bcl", "must not contain a user name or password"],
      ["https://localhost/bcl", "private or local network"],
      ["https://rp.example.com/bcl#frag", "must not contain a #fragment"],
    ];
    for (const [uri, text] of cases) {
      await field(page, URI).fill(uri);
      await page.getByRole("button", { name: "Save" }).click();
      await expect(page.getByRole("dialog").locator(".alert.err")).toContainText(text);
      await expect(page.getByRole("dialog")).toBeVisible();
    }
    await checkLook(page, testInfo, "b2-error");

    await field(page, URI).fill("");
    await expect(page.getByRole("checkbox", { name: SID_BOX })).toHaveCount(0);
    await page.getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();

    await page.reload();
    await page.locator("tr", { hasText: name }).getByRole("button", { name: "Edit" }).click();
    await expect(field(page, URI)).toHaveValue(ok_uri);
  });

  test("B3: the audit log shows delivered and failed notices, and disabling an app notifies it", async ({ adminPage: page, api }, testInfo) => {
    test.setTimeout(120_000);
    const fx = fixtures();
    const u = fx.users[testInfo.project.name];
    const okName = unique("BCL OK", testInfo);
    const downName = unique("BCL Down", testInfo);
    const ok = await createOidcApp(api, { name: okName, backchannel_logout_uri: fx.backchannel.ok_uri });
    const down = await createOidcApp(api, { name: downName, backchannel_logout_uri: fx.backchannel.down_uri });
    await oidcSignIn(api, ok, u);
    await oidcSignIn(api, down, u);

    // The portal, signed in through the API session, signs the user out of every app.
    const token = await portalApiLogin(api, u);
    const user = await page.context().newPage();  // its own tab, so its sessionStorage holds the portal session only
    await user.addInitScript((t) => sessionStorage.setItem("omfa.user", t), token);
    await user.goto("/");
    await expect(user.getByRole("heading", { name: "Connected apps" })).toBeVisible();
    await user.getByRole("button", { name: "Sign out of all apps" }).click();
    await user.getByRole("dialog").getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(user).toHaveURL(/signed-out/);
    await user.close();

    await expect.poll(async () => (await auditRows(api, "sso_backchannel_logout")).filter((r) => r.client === okName && r.result === "success").length, { timeout: 20_000 }).toBe(1);
    await expect.poll(async () => (await auditRows(api, "sso_backchannel_logout")).filter((r) => r.client === downName && r.result === "failure").length, { timeout: 20_000 }).toBe(1);
    const rows = await auditRows(api, "sso_backchannel_logout");
    expect(rows.find((r) => r.client === okName && r.result === "success").detail).toMatch(/^delivered/);
    expect(rows.find((r) => r.client === downName && r.result === "failure").detail).toContain("not delivered");

    await page.goto("/admin/audit");
    await page.getByPlaceholder("action, IP, client…").fill("sso_backchannel_logout");
    await expect(page.locator("tr", { hasText: "sso backchannel logout" }).first()).toBeVisible();
    if ((page.viewportSize()?.width ?? 0) > 640) {  // the client and detail columns are hidden on small screens
      await expect(page.locator("tr", { hasText: okName }).first()).toBeVisible();
      await expect(page.locator("tr", { hasText: downName }).first()).toContainText("not delivered");
    }
    await checkLook(page, testInfo, "b3-audit");

    // Disabling an app that has a live session notifies it, with the app-disabled reason.
    await oidcSignIn(api, ok, u);
    await page.goto("/admin/apps");
    const row = page.locator("tr", { hasText: okName });
    await row.getByRole("button", { name: "Edit" }).click();
    await page.getByRole("checkbox", { name: "Enabled", exact: true }).uncheck();
    await page.getByRole("button", { name: "Save" }).click();
    await expect(page.getByRole("dialog")).toBeHidden();
    await expect(row.getByText("disabled", { exact: true })).toBeVisible();
    await expect.poll(async () => (await auditRows(api, "sso_backchannel_logout")).filter((r) => r.client === okName && r.result === "success" && String(r.detail).includes("app_disabled")).length, { timeout: 20_000 }).toBe(1);
    await checkLook(page, testInfo, "b3-disabled");
  });
});

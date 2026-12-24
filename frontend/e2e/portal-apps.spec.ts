import { APIRequestContext, Page, TestInfo } from "@playwright/test";
import { checkLook, createOidcApp, expect, oidcSignIn, PortalUser, signInThroughForm, test, unique } from "./helpers";

/** The Connected apps card (the recent-activity list can mention app names too). */
const connected = (page: Page) => page.locator(".card").filter({ has: page.getByRole("heading", { name: "Connected apps" }) });

async function twoApps(api: APIRequestContext, u: PortalUser, testInfo: TestInfo) {
  const names = { a: unique("Plain", testInfo), b: unique("Plain2", testInfo) };
  for (const name of [names.a, names.b]) {
    const created = await createOidcApp(api, { name, allow_refresh: false });
    await oidcSignIn(api, created, u, "openid");
  }
  return names;
}

test.describe("Portal connected apps", () => {
  test("C1: lists an app that was signed in to without refresh tokens", async ({ page, api, portalUser }, testInfo) => {
    const name = unique("Plain", testInfo);
    const app = await createOidcApp(api, { name, allow_refresh: false });
    await oidcSignIn(api, app, portalUser, "openid");

    await page.goto("/");
    await signInThroughForm(page, portalUser);
    await expect(page.getByRole("heading", { name: "Connected apps" })).toBeVisible();
    await expect(connected(page).locator("li", { hasText:name })).toBeVisible();
    await checkLook(page, testInfo, "c1-connected-apps");
  });

  test("C2: sign out of all apps asks first, then signs out", async ({ page, api, portalUser }, testInfo) => {
    const { a, b } = await twoApps(api, portalUser, testInfo);
    await page.goto("/");
    await signInThroughForm(page, portalUser);
    await expect(connected(page).locator("li", { hasText:a })).toBeVisible();
    await expect(connected(page).locator("li", { hasText:b })).toBeVisible();

    await page.getByRole("button", { name: "Sign out of all apps" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("heading", { name: "Sign out of all apps?" })).toBeVisible();
    await checkLook(page, testInfo, "c2-confirm");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toBeHidden();
    await expect(connected(page).locator("li", { hasText:a })).toBeVisible();
    await expect(connected(page).locator("li", { hasText:b })).toBeVisible();

    await page.getByRole("button", { name: "Sign out of all apps" }).click();
    await dialog.getByRole("button", { name: "Sign out", exact: true }).click();
    await expect(page).toHaveURL(/signed-out/);
    await checkLook(page, testInfo, "c2-signed-out");

    // The portal session is still valid. With no app left, the Connected apps section is not shown.
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Your sign-in methods" })).toBeVisible();
    await expect(page.getByRole("heading", { name: "Connected apps" })).toHaveCount(0);
  });

  test("C3: disconnect one app", async ({ page, api, portalUser }, testInfo) => {
    const { a, b } = await twoApps(api, portalUser, testInfo);
    await page.goto("/");
    await signInThroughForm(page, portalUser);
    const rowA = connected(page).locator("li", { hasText:a });
    await expect(rowA).toBeVisible();

    await rowA.getByRole("button", { name: "Disconnect" }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByRole("heading", { name: `Disconnect ${a}?` })).toBeVisible();
    await checkLook(page, testInfo, "c3-confirm");
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toBeHidden();
    await expect(rowA).toBeVisible();

    await rowA.getByRole("button", { name: "Disconnect" }).click();
    await dialog.getByRole("button", { name: "Disconnect", exact: true }).click();
    await expect(page.getByText(`${a} disconnected`)).toBeVisible();
    await expect(rowA).toHaveCount(0);
    await expect(connected(page).locator("li", { hasText:b })).toBeVisible();
  });
});

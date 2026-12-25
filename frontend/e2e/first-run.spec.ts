import { expect, expectNoHorizontalOverflow, expectTheme, shot, test } from "./helpers";

// The shared test server already has staff accounts, so its setup answers are replaced here. The API itself is covered by
// backend/tests/test_sprint10.py and, against a new server, by the test lab.
const STEP = { enroll_required: true, ticket: "t", secret: "JBSWY3DPEHPK3PXP", qr: "data:image/gif;base64,R0lGODlhAQABAAAAACw=" };

test("first run: create the administrator, then set up the authenticator", async ({ page }, info) => {
  let sent: any = null;
  await page.route("**/api/staff/setup", async (r) => {
    if (r.request().method() === "GET") return r.fulfill({ json: { needed: true } });
    sent = r.request().postDataJSON();
    return r.fulfill({ json: STEP });
  });
  await page.goto("/admin");
  await expect(page.getByRole("heading", { name: "Create the administrator" })).toBeVisible();
  await expectTheme(page, info.project.name);
  await expectNoHorizontalOverflow(page);
  await shot(page, info, "first-run");

  await page.getByLabel("Username").fill("greta");
  await page.getByLabel("Password", { exact: false }).first().fill("Correct-horse-9");
  await page.getByLabel("Confirm password").fill("different");
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByText("Passwords don't match")).toBeVisible();
  expect(sent).toBeNull();

  await page.getByLabel("Confirm password").fill("Correct-horse-9");
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByRole("heading", { name: "Set up staff MFA" })).toBeVisible();
  expect(sent).toEqual({ username: "greta", email: "", password: "Correct-horse-9" });
});

test("first run: somebody else was faster", async ({ page }) => {
  await page.route("**/api/staff/setup", (r) => r.request().method() === "GET" ? r.fulfill({ json: { needed: true } })
    : r.fulfill({ status: 409, json: { detail: "An administrator already exists. Sign in instead." } }));
  await page.goto("/helpdesk");
  await page.getByLabel("Username").fill("greta");
  await page.getByLabel("Password", { exact: false }).first().fill("Correct-horse-9");
  await page.getByLabel("Confirm password").fill("Correct-horse-9");
  await page.getByRole("button", { name: "Create administrator" }).click();
  await expect(page.getByRole("heading", { name: "Staff sign-in" })).toBeVisible();
});

test("a server with staff accounts shows the normal sign-in", async ({ page }) => {
  await page.goto("/admin");
  await expect(page.getByRole("heading", { name: "Staff sign-in" })).toBeVisible();
});

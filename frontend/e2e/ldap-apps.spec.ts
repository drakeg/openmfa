import { checkLook, expect, field, fixtures, test, unique } from "./helpers";

const REQUIRE_TLS = "Require TLS (LDAPS or StartTLS) before sign-in";

test.describe("LDAP apps admin", () => {
  test("D1: the page shows the proxy status and either the empty state or the list", async ({ adminPage: page }, testInfo) => {
    await page.goto("/admin/ldap");
    await expect(page.getByRole("heading", { name: "LDAP apps", exact: true })).toBeVisible();
    const status = page.locator('[aria-label="LDAP proxy status"]');
    await expect(status).toContainText("LDAP proxy: Online");
    await expect(status).toContainText(`LDAP port ${fixtures().ldap.port}`);
    await expect(status).toContainText("StartTLS off");
    await expect(page.getByText("No LDAP apps yet").or(page.locator("table.t"))).toBeVisible();
    await checkLook(page, testInfo, "d1-page");
  });

  test.describe.serial("create, edit and delete", () => {
    let name = "";

    test("D2: create an app", async ({ adminPage: page }, testInfo) => {
      name = unique("LDAP", testInfo);
      await page.goto("/admin/ldap");
      await page.getByRole("button", { name: "Add app", exact: true }).click();
      const dialog = page.getByRole("dialog");
      for (const label of ["Name", "Description", "Allowed client networks", "Directory", "Policy", "Second factor", "Service accounts", "Who can sign in", "Search base DN", "Max search results"]) {
        await expect(dialog.getByText(label, { exact: true }).first()).toBeVisible();
      }
      await expect(dialog.getByRole("checkbox", { name: REQUIRE_TLS })).toBeChecked();
      await expect(dialog.getByRole("checkbox", { name: "Allow service accounts to search" })).toBeChecked();
      await expect(dialog.getByRole("checkbox", { name: "Allow signed-in users to search" })).not.toBeChecked();
      await expect(dialog.getByRole("checkbox", { name: "Enabled", exact: true })).toBeChecked();
      await expect(field(page, "Max search results")).toHaveValue("1000");

      await field(page, "Name").fill(name);
      await field(page, "Allowed client networks").fill("10.0.0.5\n10.1.0.0/24");
      await field(page, "Directory").selectOption({ label: "E2E LDAP" });
      await field(page, "Second factor").selectOption({ label: "Code appended to password only" });
      await field(page, "Service accounts").fill("cn=svc,dc=example,dc=com");
      await dialog.getByRole("checkbox", { name: "E2E Group" }).check();
      await checkLook(page, testInfo, "d2-modal");
      await page.getByRole("button", { name: "Save" }).click();

      await expect(dialog).toBeHidden();
      await expect(page.locator(".toast", { hasText: "Saved" })).toBeVisible();
      const row = page.locator("tr", { hasText: name });
      await expect(row).toBeVisible();
      await expect(row.locator(".mono", { hasText: "10.0.0.5, 10.1.0.0/24" })).toBeVisible();
      await expect(row).toContainText("E2E LDAP");
      await expect(row).toContainText("Code appended to password only");
      await expect(row).toContainText("1 service account");
      await expect(row.getByText("upstream not encrypted")).toBeVisible();  // the seeded directory is ldap:// without StartTLS
      await checkLook(page, testInfo, "d2-row");
    });

    test("D3: validation errors keep the modal open", async ({ adminPage: page }, testInfo) => {
      const draft = unique("LDAP-draft", testInfo);
      await page.goto("/admin/ldap");
      await page.getByRole("button", { name: "Add app", exact: true }).click();
      const dialog = page.getByRole("dialog");
      const err = dialog.locator(".alert.err");
      const save = async () => { await dialog.getByRole("button", { name: "Save" }).click(); };
      await field(page, "Name").fill(draft);

      await save();
      await expect(err).toHaveText("Add at least one client IP address or CIDR range");
      await expect(dialog).toBeVisible();
      await checkLook(page, testInfo, "d3-error");

      await field(page, "Allowed client networks").fill("10.0.0.999");
      await save();
      await expect(err).toHaveText("Invalid network: 10.0.0.999");

      await field(page, "Allowed client networks").fill("10.0.0.5");
      await field(page, "Search base DN").fill("not a dn");
      await save();
      await expect(err).toContainText("Search base must be a DN");

      await field(page, "Search base DN").fill("");
      await field(page, "Max search results").fill("0");
      await save();
      await expect(err).toHaveText("Max search results must be between 1 and 10000");
      await expect(dialog).toBeVisible();

      await dialog.getByRole("button", { name: "Cancel" }).click();
      await expect(dialog).toBeHidden();
      await expect(page.locator("tr", { hasText: draft })).toHaveCount(0);
    });

    test("D4: turning TLS off shows a warning and a badge", async ({ adminPage: page }, testInfo) => {
      await page.goto("/admin/ldap");
      const row = page.locator("tr", { hasText: name });
      await row.getByRole("button", { name: "Edit" }).click();
      const dialog = page.getByRole("dialog");
      await dialog.getByRole("checkbox", { name: REQUIRE_TLS }).uncheck();
      await expect(dialog.getByText("Passwords and codes will cross the network in clear text.")).toBeVisible();
      await checkLook(page, testInfo, "d4-warning");
      await dialog.getByRole("button", { name: "Save" }).click();
      await expect(dialog).toBeHidden();
      await expect(row.getByText("TLS not required")).toBeVisible();

      await row.getByRole("button", { name: "Edit" }).click();
      await dialog.getByRole("checkbox", { name: REQUIRE_TLS }).check();
      await expect(dialog.getByText("Passwords and codes will cross the network in clear text.")).toHaveCount(0);
      await dialog.getByRole("button", { name: "Save" }).click();
      await expect(dialog).toBeHidden();
      await expect(row.getByText("TLS not required")).toHaveCount(0);
    });

    test("D5: delete asks first", async ({ adminPage: page }, testInfo) => {
      await page.goto("/admin/ldap");
      const row = page.locator("tr", { hasText: name });
      await row.getByRole("button", { name: "Delete" }).click();
      const dialog = page.getByRole("dialog");
      await expect(dialog.getByRole("heading", { name: `Delete ${name}?` })).toBeVisible();
      await checkLook(page, testInfo, "d5-confirm");
      await dialog.getByRole("button", { name: "Cancel" }).click();
      await expect(dialog).toBeHidden();
      await expect(row).toBeVisible();

      await row.getByRole("button", { name: "Delete" }).click();
      await dialog.getByRole("button", { name: "Delete", exact: true }).click();
      await expect(page.locator(".toast", { hasText: "Deleted" })).toBeVisible();
      await expect(row).toHaveCount(0);
    });
  });

  test("D6: with no eligible directory the form says so and cannot be saved", async ({ adminPage: page }, testInfo) => {
    await page.route("**/api/admin/directories", (route) => route.fulfill({ status: 200, contentType: "application/json", body: "[]" }));
    await page.goto("/admin/ldap");
    await page.getByRole("button", { name: "Add app", exact: true }).click();
    const dialog = page.getByRole("dialog");
    await expect(dialog.getByText("Add an Active Directory or LDAP directory first")).toBeVisible();
    await expect(dialog.getByRole("button", { name: "Save" })).toBeDisabled();
    await checkLook(page, testInfo, "d6-no-directory");
  });
});

import { checkLook, expect, field, modal, test } from "./helpers";

test("go-live check: grouped results with links to the page that fixes them", async ({ adminPage: page }, info) => {
  await page.goto("/admin/go-live");
  await expect(page.getByRole("heading", { name: "Go-live check" })).toBeVisible();
  const server = page.getByRole("region", { name: "Server" });
  await expect(server.getByRole("listitem").filter({ hasText: "HTTPS" }).getByText("Fix first")).toBeVisible();
  await expect(page.getByText(/to fix before you go live/)).toBeVisible();
  await checkLook(page, info, "go-live");
  await page.getByRole("region", { name: "People" }).getByRole("link", { name: "Open" }).first().click();
  await expect(page).not.toHaveURL(/go-live/);
});

test("unknown device: add it as a client from the list, or dismiss it", async ({ adminPage: page, api }, info) => {
  const n = 10 + ["light", "dark", "mobile-light", "mobile-dark"].indexOf(info.project.name) + info.retry * 20;
  let list = [`203.0.113.${n}`, "2001:db8::7"].map((address) => ({ address, first_seen_at: new Date().toISOString(), last_seen_at: new Date().toISOString() }));
  await page.route("**/api/admin/radius-clients/unknown", (r) => r.fulfill({ json: list }));
  await page.route("**/api/admin/radius-clients/unknown/*", (r) => {
    expect(r.request().method()).toBe("DELETE");
    list = list.filter((x) => x.address !== decodeURIComponent(r.request().url().split("/").pop()!));
    return r.fulfill({ json: { ok: true } });
  });
  await page.goto("/admin/radius");
  const box = page.getByRole("region", { name: "Unknown devices" });
  await expect(box.getByText(`203.0.113.${n}`)).toBeVisible();
  await checkLook(page, info, "unknown-devices");

  await box.getByRole("listitem").filter({ hasText: "2001:db8::7" }).getByRole("button", { name: "Dismiss" }).click();
  await expect(box.getByText("2001:db8::7")).toHaveCount(0);

  const add = box.getByRole("button", { name: "Add as client" });
  await add.click();
  await expect(field(page, "IP address or CIDR")).toHaveValue(`203.0.113.${n}`);
  await modal(page).getByRole("button", { name: "Cancel" }).click();
  await add.click(); // opens again after Cancel
  const name = `dev-${info.project.name}-${Date.now()}`;
  await field(page, "Short name").fill(name);
  await modal(page).getByRole("button", { name: "Generate a strong secret" }).click();
  list = [];
  await modal(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("cell", { name })).toBeVisible();
  await expect(box).toHaveCount(0);
  const made = (await (await api.get("/api/admin/radius-clients")).json()).find((c: any) => c.name === name);
  expect(made.address).toBe(`203.0.113.${n}`);
  await api.delete(`/api/admin/radius-clients/${made.id}`);
});

test("directories: nested groups are on for a new one, and not offered for RADIUS servers", async ({ adminPage: page }) => {
  await page.goto("/admin/directories");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(modal(page).getByLabel("Include nested groups")).toBeChecked();
  await field(page, "Type").selectOption("radius");
  await expect(modal(page).getByLabel("Include nested groups")).toHaveCount(0);
});

test("RADIUS client: the limit per caller is on for a new one and can be turned off", async ({ adminPage: page, api }, info) => {
  await page.goto("/admin/radius");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  const limit = modal(page).getByLabel("Limit wrong guesses per caller");
  await expect(limit).toBeChecked();
  const name = `limit-${info.project.name}-${Date.now()}`;
  await field(page, "Short name").fill(name);
  await field(page, "IP address or CIDR").fill("192.0.2.77");
  await modal(page).getByRole("button", { name: "Generate a strong secret" }).click();
  await limit.uncheck();
  await checkLook(page, info, "radius-client-form");
  await modal(page).getByRole("button", { name: "Save" }).click();
  await expect(page.getByRole("cell", { name })).toBeVisible();
  const made = (await (await api.get("/api/admin/radius-clients")).json()).find((c: any) => c.name === name);
  expect(made.limit_callers).toBe(false);
  await api.delete(`/api/admin/radius-clients/${made.id}`);
});

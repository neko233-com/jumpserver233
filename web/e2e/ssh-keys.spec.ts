import { test, expect, request } from "@playwright/test";

// Synthetic public key: the private half was generated for this test only and
// discarded, so it can never sign in anywhere.
const syntheticKey =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbwNaW8dj5YJfN7D0mdepIc4I/7njv7I9a8X/sh/CAB e2e@example.invalid";
const origin = "http://127.0.0.1:5177";
const apiOrigin = "http://127.0.0.1:8083";
const admin = { username: "sshkey.admin", password: "synthetic-ssh-key-password-233" };

test("registers, lists and revokes an operator SSH public key with credential proof", async ({
  browser,
}) => {
  test.setTimeout(90_000);
  const api = await request.newContext({ baseURL: apiOrigin });
  const bootstrap = await api.post("/api/v1/authentication/bootstrap", { data: admin });
  expect(bootstrap.status()).toBe(201);
  const context = await browser.newContext({ locale: "en-US", baseURL: origin });
  const page = await context.newPage();

  await page.goto("/login");
  await page.getByLabel("Username", { exact: true }).fill(admin.username);
  await page.getByLabel("Password", { exact: true }).fill(admin.password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await expect(page).toHaveURL(/\/console$/);

  await page.getByRole("link", { name: "Profile", exact: true }).click();
  await expect(page.getByRole("heading", { name: "SSH public keys", exact: true })).toBeVisible();
  await expect(page.getByText("No SSH public key is registered yet.", { exact: true })).toBeVisible();
  const panel = page.locator(".ssh-keys-panel");
  const keyEndpoint = (r: { url: () => string }) => r.url().endsWith("/api/v1/users/me/ssh-keys");

  // Registration is bound to the password proof; the API test covers the
  // empty-password rejection, here we exercise the happy path.
  await panel.getByLabel("Label", { exact: true }).fill("Workstation");
  await panel.getByLabel("Public key", { exact: true }).fill(syntheticKey);
  await panel.getByLabel("Password", { exact: true }).fill(admin.password);
  const created = page.waitForResponse((r) => keyEndpoint(r) && r.request().method() === "POST");
  await panel.getByRole("button", { name: "Register key", exact: true }).click();
  expect((await created).status()).toBe(201);
  await expect(page.getByRole("status")).toHaveText(/Key registered/);

  const keys = (
    (await (await page.request.get("/api/v1/users/me/ssh-keys")).json()) as {
      keys: { id: string; name: string; fingerprint: string }[];
    }
  ).keys;
  expect(keys).toHaveLength(1);
  expect(keys[0].name).toBe("Workstation");
  expect(keys[0].fingerprint).toMatch(/^SHA256:/);
  await expect(page.getByText(keys[0].fingerprint, { exact: true })).toBeVisible();

  // The same material cannot be registered twice.
  await panel.getByLabel("Label", { exact: true }).fill("Copy");
  await panel.getByLabel("Public key", { exact: true }).fill(syntheticKey);
  await panel.getByLabel("Password", { exact: true }).fill(admin.password);
  const duplicate = page.waitForResponse((r) => keyEndpoint(r) && r.request().method() === "POST");
  await panel.getByRole("button", { name: "Register key", exact: true }).click();
  expect((await duplicate).status()).toBe(409);

  // Removal needs the same proof and takes effect immediately.
  const removal = (r: { url: () => string }) =>
    r.url().includes("/api/v1/users/me/ssh-keys/");
  await panel.getByLabel("Password", { exact: true }).fill("");
  page.once("dialog", (dialog) => void dialog.accept());
  const refused = page.waitForResponse((r) => removal(r) && r.request().method() === "DELETE");
  await panel.getByRole("button", { name: "Remove", exact: true }).click();
  expect((await refused).status()).toBe(401);

  await panel.getByLabel("Password", { exact: true }).fill(admin.password);
  page.once("dialog", (dialog) => void dialog.accept());
  const removed = page.waitForResponse((r) => removal(r) && r.request().method() === "DELETE");
  await panel.getByRole("button", { name: "Remove", exact: true }).click();
  expect((await removed).status()).toBe(204);
  await expect(page.getByText("No SSH public key is registered yet.", { exact: true })).toBeVisible();
  await expect(page.locator("body")).not.toContainText(keys[0].fingerprint);
});
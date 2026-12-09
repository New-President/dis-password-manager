import { test, expect } from "@playwright/test";

const password = "Original!Pass123";
const rotatedPassword = "Changed!Pass456";

async function registerAndLogin(page, username = "alice", masterPassword = password) {
  await page.goto("/register");
  await page.getByLabel("Username:", { exact: true }).fill(username);
  await page.getByLabel("Password:", { exact: true }).fill(masterPassword);
  await page.getByRole("button", { name: "Register", exact: true }).click();
  await expect(page).toHaveURL(/\/login$/);
  await expect(page.getByText("Registration successful! Please log in.")).toBeVisible();
  await page.getByLabel("Username:", { exact: true }).fill(username);
  await page.getByLabel("Password:", { exact: true }).fill(masterPassword);
  await page.getByRole("button", { name: "Login", exact: true }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
}

async function addEntry(page, service, secret = "Service!Pass123") {
  await page.getByLabel("Service Name:", { exact: true }).fill(service);
  await page.getByLabel("Username:", { exact: true }).fill("me@example.test");
  await page.getByLabel("Password:", { exact: true }).fill(secret);
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await expect(page.locator(".service-name", { hasText: service })).toBeVisible();
}

test.beforeEach(async ({ context }) => {
  // The optional HIBP lookup is isolated from network availability; every
  // other request must stay on this static site's origin.
  await context.route("https://api.pwnedpasswords.com/**", (route) => route.fulfill({ status: 200, body: "" }));
});

test("register, validate login, CRUD, generator, search, change password and delete", async ({ page }) => {
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(message.text());
  });
  await page.goto("/dashboard");
  await expect(page).toHaveURL(/\/login$/);
  await page.getByLabel("Username:", { exact: true }).fill("missing");
  await page.getByLabel("Password:", { exact: true }).fill("wrong");
  await page.getByRole("button", { name: "Login", exact: true }).click();
  await expect(page.getByText("Invalid username or password.")).toBeVisible();
  await registerAndLogin(page);

  await page.getByRole("button", { name: "Generate", exact: true }).click();
  await expect(page.locator("#generated-password")).toHaveText(/.{16}/);
  const generated = await page.locator("#generated-password").innerText();
  await page.getByRole("button", { name: "Use", exact: true }).click();
  await expect(page.getByLabel("Password:", { exact: true })).toHaveValue(generated);
  await addEntry(page, "mail", generated);
  await addEntry(page, "github");
  await page.reload();
  await expect(page.locator(".service-name")).toHaveCount(2);
  await page.getByLabel("Search:", { exact: true }).fill("mail");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await expect(page.locator(".service-name")).toHaveCount(1);
  await page.getByRole("button", { name: "View", exact: true }).click();
  await expect(page.locator(".secret")).toHaveText(generated);
  await page.getByLabel("Change:", { exact: true }).selectOption("service");
  await page.getByLabel("Change To:", { exact: true }).fill("email");
  await page.getByRole("button", { name: "Submit", exact: true }).click();
  await expect(page.locator(".service-name")).toHaveText("email");
  await page.getByLabel("Change:", { exact: true }).selectOption("username");
  await page.getByLabel("Change To:", { exact: true }).fill("updated-user");
  await page.getByRole("button", { name: "Submit", exact: true }).click();
  await expect(page.locator("#expanded-details")).toContainText("updated-user");
  await page.getByLabel("Change:", { exact: true }).selectOption("password");
  await page.getByLabel("Change To:", { exact: true }).fill("Updated!Secret456");
  await page.getByRole("button", { name: "Submit", exact: true }).click();
  await expect(page.locator(".secret")).toHaveText("Updated!Secret456");
  await page.getByRole("button", { name: "Clear", exact: true }).click();
  await page.getByRole("button", { name: "Remove github", exact: true }).click();
  await expect(page.locator(".service-name")).toHaveCount(1);

  await page.getByRole("link", { name: "Profile", exact: true }).click();
  await page.locator("#current_password").fill(password);
  await page.locator("#new_password").fill(rotatedPassword);
  await page.locator("#confirm_password").fill(rotatedPassword);
  await page.locator("#profile-form button[type=submit]").click();
  await expect(page.getByText("Successfully changed password.")).toBeVisible();
  await page.getByRole("button", { name: "Logout", exact: true }).click();
  await page.goto("/login");
  await page.getByLabel("Username:", { exact: true }).fill("alice");
  await page.getByLabel("Password:", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Login", exact: true }).click();
  await expect(page.getByText("Invalid username or password.")).toBeVisible();
  await page.getByLabel("Password:", { exact: true }).fill(rotatedPassword);
  await page.getByRole("button", { name: "Login", exact: true }).click();
  await expect(page).toHaveURL(/\/dashboard$/);
  await page.getByRole("button", { name: "View", exact: true }).click();
  await expect(page.locator(".secret")).toHaveText("Updated!Secret456");
  await expect(page.locator("body")).toHaveJSProperty("scrollWidth", await page.locator("body").evaluate((node) => node.clientWidth));
  await page.getByRole("link", { name: "Profile", exact: true }).click();
  await page.locator("#delete_current_password").fill(rotatedPassword);
  page.once("dialog", (dialog) => dialog.accept());
  await page.getByRole("button", { name: "Delete account", exact: true }).click();
  await expect(page).toHaveURL("/");
  expect(errors).toEqual([]);
});

test("downloaded encrypted backup restores in a fresh browser and validates wrong passwords", async ({ page, browser, baseURL }, testInfo) => {
  await registerAndLogin(page);
  await addEntry(page, "github", "Portable!Secret123");
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download", exact: true }).click();
  const download = await downloading;
  const backupPath = testInfo.outputPath("backup.json");
  await download.saveAs(backupPath);

  const fresh = await browser.newContext({ baseURL });
  try {
    const restored = await fresh.newPage();
    await registerAndLogin(restored, "restored", rotatedPassword);
    await restored.getByRole("link", { name: "Upload", exact: true }).click();
    await restored.getByRole("button", { name: "Submit", exact: true }).click();
    await expect(restored.getByText("No file detected, please try again.")).toBeVisible();
    await restored.locator("#file-input").setInputFiles({ name: "bad.json", mimeType: "application/json", buffer: Buffer.from("not json") });
    await restored.getByRole("button", { name: "Submit", exact: true }).click();
    await expect(restored.getByText("Invalid json format, please try a different file.")).toBeVisible();
    await restored.locator("#file-input").setInputFiles(backupPath);
    await restored.getByLabel("Backup master password").fill("wrong");
    await restored.getByRole("button", { name: "Submit", exact: true }).click();
    await expect(restored.getByText(/Could not unlock backup/)).toBeVisible();
    await restored.getByLabel("Backup master password").fill(password);
    await restored.getByRole("button", { name: "Submit", exact: true }).click();
    await expect(restored).toHaveURL(/\/dashboard$/);
    await expect(restored.getByText("Imported 1 password(s).")).toBeVisible();
    await fresh.route("https://api.pwnedpasswords.com/**", (route) => route.fulfill({ status: 200, body: "" }));
    await restored.getByRole("button", { name: "View", exact: true }).click();
    await expect(restored.locator(".secret")).toHaveText("Portable!Secret123");
  } finally {
    await fresh.close();
  }
});

test("two tabs preserve overlapping writes and invalidate stale sessions", async ({ page, context }) => {
  await registerAndLogin(page);
  const other = await context.newPage();
  await other.goto("/login");
  await other.getByLabel("Username:", { exact: true }).fill("alice");
  await other.getByLabel("Password:", { exact: true }).fill(password);
  await other.getByRole("button", { name: "Login", exact: true }).click();
  await expect(other).toHaveURL(/\/dashboard$/);
  // Exercise the actual browser lock across separate JS realms while each
  // dashboard receives ordinary storage events from the other tab.
  await Promise.all([page, other].map((tab, index) => tab.evaluate(async (n) => {
    const vault = await import("/js/vault.js");
    const results = await Promise.all(Array.from({ length: 8 }, (_, i) => vault.addEntry(`tab${n}-${i}`, "me", `secret${i}`)));
    if (results.some((result) => !result.ok)) throw new Error("Write failed");
  }, index)));
  await page.reload();
  await expect(page.locator(".service-name")).toHaveCount(16);
  await other.reload();
  await page.getByRole("link", { name: "Profile", exact: true }).click();
  await page.locator("#current_password").fill(password);
  await page.locator("#new_password").fill(rotatedPassword);
  await page.locator("#confirm_password").fill(rotatedPassword);
  await page.locator("#profile-form button[type=submit]").click();
  await expect(page.getByText("Successfully changed password.")).toBeVisible();
  await expect(other).toHaveURL(/\/login$/);
  await expect(other.locator(".secret")).toHaveCount(0);
});

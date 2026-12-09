/**
 * ui.js — shared page helpers: auth guards, flash messages, navigation bar,
 * downloads and small DOM utilities.
 *
 * IMPORTANT for page authors:
 *  - The site is served with a strict Content-Security-Policy
 *    (script-src 'self'), so NO inline <script> blocks and NO inline event
 *    handler attributes (onclick=, ondrop=, ...). Put code in /js/pages/*.js
 *    and load it with <script type="module" src="/js/pages/<page>.js"></script>.
 *  - Never put user data into innerHTML; use textContent / el() below.
 */

import { getSession, logout, isEnvironmentSupported } from "./vault.js";

const FLASH_KEY = "dispm:v1:flash";

// ---------------------------------------------------------------------------
// Flash messages (survive one redirect, like Flask's flash())
// ---------------------------------------------------------------------------

/** Queue a message to be shown on the next page that calls takeFlashes(). */
export function flash(category, message) {
  const list = readFlashes();
  list.push({ category, message });
  sessionStorage.setItem(FLASH_KEY, JSON.stringify(list));
}

function readFlashes() {
  try {
    const list = JSON.parse(sessionStorage.getItem(FLASH_KEY) || "[]");
    return Array.isArray(list) ? list : [];
  } catch (_) {
    return [];
  }
}

/** Returns all queued messages [{category, message}] and clears the queue. */
export function takeFlashes() {
  const list = readFlashes();
  sessionStorage.removeItem(FLASH_KEY);
  return list;
}

/**
 * Renders a message into `container` as <p|div class="cls">text</p>.
 * Returns the created element.
 */
export function showMessage(container, message, cls = "error", tag = "p") {
  const node = el(tag, { class: cls }, message);
  container.appendChild(node);
  return node;
}

/**
 * Takes all queued flashes and renders the ones whose category is a key of
 * `categoryClassMap` into `container` (value = CSS class to use).
 * Example: renderFlashes(box, { invalid_login: "error", success: "success" })
 */
export function renderFlashes(container, categoryClassMap, tag = "p") {
  for (const { category, message } of takeFlashes()) {
    if (Object.prototype.hasOwnProperty.call(categoryClassMap, category)) {
      showMessage(container, message, categoryClassMap[category], tag);
    }
  }
}

// ---------------------------------------------------------------------------
// Navigation / guards
// ---------------------------------------------------------------------------

/** Navigate to a site path, e.g. go("/dashboard"). */
export function go(path) {
  window.location.assign(path);
}

/**
 * Guard for pages that need a logged-in user.
 * - Not logged in -> redirects to /login, returns null.
 * - Master password expired and !allowExpired -> flashes "change_password"
 *   and redirects to /profile, returns null.
 * Otherwise returns { username, passwordExpired }.
 * Callers must `return` immediately when this returns null.
 */
export function requireAuth({ allowExpired = false } = {}) {
  if (!ensureSupported()) return null;
  const session = getSession();
  if (!session) {
    go("/login");
    return null;
  }
  if (session.passwordExpired && !allowExpired) {
    flash("change_password", "Your password has expired. Please change it.");
    go("/profile");
    return null;
  }
  return session;
}

/** For home/login/register: if already logged in, go to /dashboard. Returns true if redirecting. */
export function redirectIfLoggedIn() {
  if (getSession()) {
    go("/dashboard");
    return true;
  }
  return false;
}

/** Logs out and returns to the home page. */
export function logoutAndGoHome() {
  logout();
  go("/");
}

/**
 * Shows a full-page notice if the browser lacks storage/WebCrypto support
 * (e.g. storage disabled, or the page was opened over plain http on a
 * non-localhost host). Returns false when unsupported.
 */
export function ensureSupported() {
  if (isEnvironmentSupported()) return true;
  document.body.replaceChildren(
    el(
      "div",
      { class: "unsupported" },
      el("h1", {}, "Browser not supported"),
      el(
        "p",
        {},
        "This password manager stores your data securely in this browser. " +
          "Please enable cookies/site storage and open the site over HTTPS (or localhost)."
      )
    )
  );
  return false;
}

/**
 * Inserts the shared navigation bar at the top of <body>
 * (Dashboard, Upload, Profile, Logout). Requires /css/common.css.
 */
export function renderNav() {
  // Lock other open pages immediately after deletion, site-data clearing, or a
  // master-password change in another tab. Keep in-flight edits alive when
  // another tab saves entries; the dashboard can refresh its list in place.
  window.addEventListener("storage", (event) => {
    if (event.storageArea !== localStorage) return;
    const session = getSession();
    if (!session) {
      document.body.replaceChildren();
      go("/login");
    } else if (event.key === `dispm:v1:user:${session.username}`) {
      window.dispatchEvent(new Event("dispm:vault-changed"));
    }
  });
  const logoutBtn = el("button", { type: "button", class: "nav-logout" }, "Logout");
  logoutBtn.addEventListener("click", logoutAndGoHome);
  const nav = el(
    "nav",
    { class: "navigation" },
    el(
      "ul",
      {},
      el("li", {}, el("a", { href: "/dashboard" }, "Dashboard")),
      el("li", {}, el("a", { href: "/upload" }, "Upload")),
      el("li", {}, el("a", { href: "/profile" }, "Profile")),
      el("li", {}, logoutBtn)
    )
  );
  document.body.prepend(nav);
  return nav;
}

// ---------------------------------------------------------------------------
// DOM helpers
// ---------------------------------------------------------------------------

/**
 * Tiny element factory. Children may be strings (inserted as text, never
 * parsed as HTML), nodes, null/false (skipped) or arrays.
 *   el("button", { type: "submit", class: "remove-btn" }, "Remove")
 * Attribute keys starting with "on" are NOT supported (use addEventListener).
 */
export function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs || {})) {
    if (value === null || value === undefined || value === false) continue;
    if (key.startsWith("on")) throw new Error("Use addEventListener instead of " + key);
    node.setAttribute(key, value === true ? "" : String(value));
  }
  appendChildren(node, children);
  return node;
}

function appendChildren(node, children) {
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (Array.isArray(child)) appendChildren(node, child);
    else if (child instanceof Node) node.appendChild(child);
    else node.appendChild(document.createTextNode(String(child)));
  }
}

/**
 * Disables a button and swaps its label while an async task runs
 * (PBKDF2 key derivation takes ~0.5–1 s). Returns the task's result.
 */
export async function withBusy(button, busyLabel, task) {
  const original = button ? button.textContent : "";
  if (button) {
    button.disabled = true;
    button.textContent = busyLabel;
  }
  try {
    return await task();
  } finally {
    if (button) {
      button.disabled = false;
      button.textContent = original;
    }
  }
}

/** Triggers a browser download of `data` as pretty-printed JSON. */
export function downloadJson(filename, data) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = el("a", { href: url, download: filename });
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * vault.js — client-side storage + crypto core for the DIS Password Manager.
 *
 * Everything is stored in the visitor's own browser (localStorage), so the
 * site can be deployed as purely static files (e.g. on Vercel) with no
 * database and no server-side file writes.
 *
 * Security model
 * --------------
 * - Each account has a random 256-bit AES-GCM "data encryption key" (DEK).
 * - The DEK is wrapped (AES-GCM) with a "key encryption key" (KEK) derived
 *   from the master password via PBKDF2-SHA256 (600k iterations, random salt).
 * - Logging in = deriving the KEK and unwrapping the DEK. AES-GCM's
 *   authentication tag doubles as the password verifier, so no password hash
 *   is stored at all.
 * - Every stored service password is encrypted individually with the DEK.
 *   Changing the master password only re-wraps the DEK, so encrypted backups
 *   stay importable after a password change.
 * - While logged in, the raw DEK lives in sessionStorage for the tab session;
 *   logout clears it. Browsers may preserve sessions when restoring tabs.
 *
 * Storage layout (all keys prefixed with "dispm:v1:")
 * -------------------------------------------------
 * localStorage   "dispm:v1:user:<username>" -> JSON UserRecord
 * sessionStorage "dispm:v1:session"         -> JSON { username, dek, wrappedKey, passwordExpired }
 *
 * UserRecord = {
 *   version: 1,
 *   username: string,
 *   createdAt: ISO string,
 *   passwordChangedAt: ISO string,
 *   kdf: { name: "PBKDF2", hash: "SHA-256", iterations: number, salt: base64 },
 *   wrappedKey: base64(iv[12] || ciphertext),
 *   vault: { [serviceName]: [serviceUsername, "v1:" + base64(iv[12] || ciphertext)] }
 * }
 *
 * The vault object keeps the exact shape of the original Flask app's
 * <user>_passwords.json files ({ service: [username, password] }).
 */

const PREFIX = "dispm:v1:";
const USER_PREFIX = PREFIX + "user:";
const SESSION_KEY = PREFIX + "session";
const ENC_PREFIX = "v1:";
const BACKUP_FORMAT = "dis-password-manager-backup";
const snapshots = new WeakMap();
const pendingWrites = new Map();

export const PBKDF2_ITERATIONS = 600000;
/** Master passwords expire after 4 weeks (same rule as the original app). */
export const PASSWORD_MAX_AGE_MS = 4 * 7 * 24 * 60 * 60 * 1000;
export const USERNAME_MAX_LENGTH = 20;

// ---------------------------------------------------------------------------
// Environment helpers (resolved lazily so tests can install polyfills)
// ---------------------------------------------------------------------------

function local() {
  return globalThis.localStorage;
}
function sess() {
  return globalThis.sessionStorage;
}
function subtle() {
  return globalThis.crypto.subtle;
}

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function bytesToBase64(bytes) {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  }
  return btoa(binary);
}

function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/** Returns true when localStorage + sessionStorage + WebCrypto are usable. */
export function isEnvironmentSupported() {
  try {
    if (!globalThis.crypto || !globalThis.crypto.subtle) return false;
    const probe = PREFIX + "probe";
    local().setItem(probe, "1");
    local().removeItem(probe);
    sess().setItem(probe, "1");
    sess().removeItem(probe);
    return true;
  } catch (_) {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Low-level crypto
// ---------------------------------------------------------------------------

async function deriveKek(password, saltBytes, iterations) {
  const baseKey = await subtle().importKey(
    "raw",
    encoder.encode(password),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return subtle().deriveKey(
    { name: "PBKDF2", hash: "SHA-256", salt: saltBytes, iterations },
    baseKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

async function importDek(rawBytes) {
  return subtle().importKey("raw", rawBytes, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

async function aesEncrypt(key, plainBytes) {
  const iv = randomBytes(12);
  const ct = new Uint8Array(
    await subtle().encrypt({ name: "AES-GCM", iv }, key, plainBytes),
  );
  const out = new Uint8Array(iv.length + ct.length);
  out.set(iv, 0);
  out.set(ct, iv.length);
  return out;
}

async function aesDecrypt(key, blob) {
  if (blob.length < 12 + 16) throw new Error("Ciphertext too short");
  const iv = blob.subarray(0, 12);
  const ct = blob.subarray(12);
  return new Uint8Array(
    await subtle().decrypt({ name: "AES-GCM", iv }, key, ct),
  );
}

async function encryptString(dek, text) {
  return (
    ENC_PREFIX + bytesToBase64(await aesEncrypt(dek, encoder.encode(text)))
  );
}

async function decryptString(dek, token) {
  if (typeof token !== "string" || !token.startsWith(ENC_PREFIX)) {
    throw new Error("Not an encrypted value");
  }
  const bytes = base64ToBytes(token.slice(ENC_PREFIX.length));
  return decoder.decode(await aesDecrypt(dek, bytes));
}

async function wrapDek(password, dekRaw, iterations = PBKDF2_ITERATIONS) {
  const salt = randomBytes(16);
  const kek = await deriveKek(password, salt, iterations);
  const wrapped = await aesEncrypt(kek, dekRaw);
  return {
    kdf: {
      name: "PBKDF2",
      hash: "SHA-256",
      iterations,
      salt: bytesToBase64(salt),
    },
    wrappedKey: bytesToBase64(wrapped),
  };
}

/** Returns the raw DEK bytes, or null if the password is wrong. */
async function unwrapDek(record, password) {
  try {
    const kek = await deriveKek(
      password,
      base64ToBytes(record.kdf.salt),
      record.kdf.iterations,
    );
    return await aesDecrypt(kek, base64ToBytes(record.wrappedKey));
  } catch (_) {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Record persistence
// ---------------------------------------------------------------------------

function userKey(username) {
  return USER_PREFIX + username;
}

function readRecord(username) {
  if (typeof username !== "string" || username === "") return null;
  const raw = local().getItem(userKey(username));
  if (!raw) return null;
  try {
    const rec = JSON.parse(raw);
    if (!rec || typeof rec !== "object" || !rec.vault) return null;
    snapshots.set(rec, raw);
    return rec;
  } catch (_) {
    return null;
  }
}

function writeRecord(record) {
  assertRecordCurrent(record);
  try {
    const raw = JSON.stringify(record);
    local().setItem(userKey(record.username), raw);
    snapshots.set(record, raw);
  } catch (err) {
    throw new Error(
      "Could not save to this browser's storage (it may be full or disabled).",
    );
  }
}

function assertRecordCurrent(record) {
  if (
    local().getItem(userKey(record.username)) !==
    (snapshots.get(record) ?? null)
  ) {
    throw new Error(
      "Your account changed in another tab. Reload and try again.",
    );
  }
}

// Web Locks serialize the entire read/encrypt/write operation across tabs.
// The queue also supports test environments; the snapshot check rejects stale
// writes in older browsers without Web Locks instead of silently losing data.
function withAccountLock(username, action) {
  const name = userKey(username);
  if (globalThis.navigator?.locks?.request) {
    return globalThis.navigator.locks.request(name, action);
  }
  const result = (pendingWrites.get(name) ?? Promise.resolve()).then(action);
  const settled = result.catch(() => {});
  pendingWrites.set(name, settled);
  void settled.then(() => {
    if (pendingWrites.get(name) === settled) pendingWrites.delete(name);
  });
  return result;
}

async function withUnlockedWrite(action, { allowExpired = false } = {}) {
  const initial = sess().getItem(SESSION_KEY);
  const session = readSessionRaw();
  if (!session) throw new Error("Not logged in.");
  return withAccountLock(session.username, async () => {
    if (sess().getItem(SESSION_KEY) !== initial)
      throw new Error("Your session changed. Please try again.");
    return action(await requireUnlocked({ allowExpired }));
  });
}

// ---------------------------------------------------------------------------
// Validation helpers (mirror the original Flask rules)
// ---------------------------------------------------------------------------

/** "Strong" | "Moderate" | "Weak" — identical scoring to the original app. */
export function checkPasswordStrength(password) {
  const pw = String(password ?? "");
  let score = 0;
  if (pw.length >= 8) score += 1;
  if (/\p{Lu}/u.test(pw) && /\p{Ll}/u.test(pw)) score += 1;
  if (/\p{Nd}/u.test(pw)) score += 1;
  if (/[^\p{L}\p{N}]/u.test(pw)) score += 1;
  if (score === 4) return "Strong";
  if (score >= 2) return "Moderate";
  return "Weak";
}

/** Returns an error message, or null if the username is valid. */
export function validateUsername(username) {
  const u = String(username ?? "");
  if (u.length === 0) return "Username is required.";
  if (!/^[\p{L}\p{N}]+$/u.test(u)) return "Username must be alphanumeric.";
  if (u.length > USERNAME_MAX_LENGTH) return "Username is too long.";
  return null;
}

/**
 * Validates the JSON upload format: an object whose every value is a
 * 2-element array of strings ([serviceUsername, password]).
 */
export function validateVaultFormat(data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;
  for (const value of Object.values(data)) {
    if (!Array.isArray(value) || value.length !== 2) return false;
    if (typeof value[0] !== "string" || typeof value[1] !== "string")
      return false;
  }
  return true;
}

function randomIndex(max) {
  // Unbiased integer in [0, max) using rejection sampling.
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  do {
    globalThis.crypto.getRandomValues(buf);
  } while (buf[0] >= limit);
  return buf[0] % max;
}

/**
 * Generates a 16-character password with at least one lowercase, uppercase,
 * digit and punctuation character (cryptographically random, shuffled).
 */
export function generatePassword(length = 16) {
  const lower = "abcdefghijklmnopqrstuvwxyz";
  const upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
  const digits = "0123456789";
  const punct = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
  const all = lower + upper + digits + punct;
  const n = Math.max(4, length);
  const chars = [
    lower[randomIndex(lower.length)],
    upper[randomIndex(upper.length)],
    digits[randomIndex(digits.length)],
    punct[randomIndex(punct.length)],
  ];
  while (chars.length < n) chars.push(all[randomIndex(all.length)]);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomIndex(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

function readSessionRaw() {
  const raw = sess().getItem(SESSION_KEY);
  if (!raw) return null;
  try {
    const s = JSON.parse(raw);
    if (!s || typeof s.username !== "string" || typeof s.dek !== "string")
      return null;
    return s;
  } catch (_) {
    return null;
  }
}

function writeSession(s) {
  sess().setItem(SESSION_KEY, JSON.stringify(s));
}

/**
 * Returns { username, passwordExpired } for the logged-in user, or null.
 * Also returns null (and clears the session) if the account no longer exists.
 */
export function getSession() {
  const s = readSessionRaw();
  if (!s) return null;
  const record = readRecord(s.username);
  if (!record || s.wrappedKey !== record.wrappedKey) {
    logout();
    return null;
  }
  return { username: s.username, passwordExpired: isExpired(record) };
}

export function logout() {
  sess().removeItem(SESSION_KEY);
  sess().removeItem(PREFIX + "generated");
  sess().removeItem(PREFIX + "search");
  sess().removeItem(PREFIX + "flash");
}

async function requireUnlocked({ allowExpired = false } = {}) {
  if (!getSession()) throw new Error("Not logged in.");
  const s = readSessionRaw();
  const record = readRecord(s.username);
  if (!allowExpired && isExpired(record))
    throw new Error("Your password has expired. Please change it in Profile.");
  const dek = await importDek(base64ToBytes(s.dek));
  return { session: s, record, dek };
}

function isExpired(record, now = Date.now()) {
  const changed = Date.parse(record.passwordChangedAt);
  if (Number.isNaN(changed)) return true;
  return now - changed > PASSWORD_MAX_AGE_MS;
}

// ---------------------------------------------------------------------------
// Accounts
// ---------------------------------------------------------------------------

/** Returns true if an account with this exact username exists on this device. */
export function userExists(username) {
  return local().getItem(userKey(username)) !== null;
}

/**
 * Registers a new account on this device.
 * @returns {Promise<{ok: true} | {ok: false, error: string}>}
 */
export async function register(username, password) {
  const usernameError = validateUsername(username);
  if (usernameError) return { ok: false, error: usernameError };
  if (checkPasswordStrength(password) !== "Strong") {
    return { ok: false, error: "Password does not meet requirements." };
  }
  return withAccountLock(username, async () => {
    if (userExists(username)) {
      return {
        ok: false,
        error: "Username already exists. Please try another.",
      };
    }
    const dekRaw = randomBytes(32);
    const wrapped = await wrapDek(password, dekRaw);
    const now = new Date().toISOString();
    writeRecord({
      version: 1,
      username,
      createdAt: now,
      passwordChangedAt: now,
      kdf: wrapped.kdf,
      wrappedKey: wrapped.wrappedKey,
      vault: {},
    });
    return { ok: true };
  });
}

/**
 * Logs in and starts a session in this tab.
 * @returns {Promise<{ok: true, passwordExpired: boolean} | {ok: false, error: string}>}
 */
export async function login(username, password) {
  return withAccountLock(username, async () => {
    const record = readRecord(username);
    const fail = { ok: false, error: "Invalid username or password." };
    if (!record) return fail;
    const dekRaw = await unwrapDek(record, String(password ?? ""));
    if (!dekRaw) return fail;
    assertRecordCurrent(record);
    const passwordExpired = isExpired(record);
    writeSession({
      username: record.username,
      dek: bytesToBase64(dekRaw),
      wrappedKey: record.wrappedKey,
      passwordExpired,
    });
    return { ok: true, passwordExpired };
  });
}

/**
 * Changes the master password of the logged-in user (same rules and error
 * messages as the original profile page).
 * @returns {Promise<{ok: true} | {ok: false, error: string}>}
 */
export async function changeMasterPassword(
  currentPassword,
  newPassword,
  confirmPassword,
) {
  return withUnlockedWrite(
    async ({ session, record }) => {
      const dekRaw = await unwrapDek(record, String(currentPassword ?? ""));
      if (!dekRaw) return { ok: false, error: "Password is wrong." };
      if (checkPasswordStrength(newPassword) !== "Strong") {
        return { ok: false, error: "Password does not meet requirements." };
      }
      if (confirmPassword !== undefined && newPassword !== confirmPassword) {
        return {
          ok: false,
          error: "New Password and Confirm New Password does not match.",
        };
      }
      if (newPassword === currentPassword) {
        return {
          ok: false,
          error: "New Password cannot be the same as your current password.",
        };
      }
      const wrapped = await wrapDek(
        newPassword,
        dekRaw,
        record.kdf.iterations || PBKDF2_ITERATIONS,
      );
      record.kdf = wrapped.kdf;
      record.wrappedKey = wrapped.wrappedKey;
      record.passwordChangedAt = new Date().toISOString();
      writeRecord(record);
      writeSession({
        ...session,
        wrappedKey: record.wrappedKey,
        passwordExpired: false,
      });
      return { ok: true };
    },
    { allowExpired: true },
  );
}

/**
 * Permanently deletes the logged-in account and all of its stored passwords
 * from this device, then logs out. Requires the current master password.
 */
export async function deleteAccount(currentPassword) {
  return withUnlockedWrite(
    async ({ record }) => {
      const dekRaw = await unwrapDek(record, String(currentPassword ?? ""));
      if (!dekRaw) return { ok: false, error: "Password is wrong." };
      assertRecordCurrent(record);
      local().removeItem(userKey(record.username));
      logout();
      return { ok: true };
    },
    { allowExpired: true },
  );
}

// ---------------------------------------------------------------------------
// Vault operations (all require a logged-in session)
// ---------------------------------------------------------------------------

/** Returns the list of stored service names (insertion order). */
export async function listServices() {
  const { record } = await requireUnlocked();
  return Object.keys(record.vault);
}

/**
 * Returns { service, username, password } with the password decrypted,
 * or null if the service does not exist.
 */
export async function getEntry(service) {
  const { record, dek } = await requireUnlocked();
  if (!Object.prototype.hasOwnProperty.call(record.vault, service)) return null;
  const [username, token] = record.vault[service];
  return { service, username, password: await decryptString(dek, token) };
}

/** Returns an error message for an unusable service name, or null. */
function serviceNameError(name) {
  if (name === "") return "Service name is required.";
  // "__proto__" would hit Object.prototype's setter instead of creating a key.
  if (name === "__proto__") return "This service name is not allowed.";
  return null;
}

/** Adds (or overwrites) a service entry, like the original add_password. */
export async function addEntry(service, serviceUsername, password) {
  const name = String(service ?? "");
  const nameError = serviceNameError(name);
  if (nameError) return { ok: false, error: nameError };
  return withUnlockedWrite(async ({ record, dek }) => {
    record.vault[name] = [
      String(serviceUsername ?? ""),
      await encryptString(dek, String(password ?? "")),
    ];
    writeRecord(record);
    return { ok: true };
  });
}

/** Renames a service. Fails if the new name is already taken. */
export async function renameService(oldName, newName) {
  return withUnlockedWrite(async ({ record }) => {
    const target = String(newName ?? "");
    const nameError = serviceNameError(target);
    if (nameError) return { ok: false, error: nameError };
    if (!Object.prototype.hasOwnProperty.call(record.vault, oldName)) {
      return { ok: false, error: "Service not found." };
    }
    if (Object.prototype.hasOwnProperty.call(record.vault, target)) {
      return {
        ok: false,
        error:
          "Another service with the same name already exists. Please try again.",
      };
    }
    // Rebuild to keep the renamed entry in its original position.
    const rebuilt = {};
    for (const [key, value] of Object.entries(record.vault)) {
      if (key === oldName) rebuilt[target] = value;
      else rebuilt[key] = value;
    }
    record.vault = rebuilt;
    writeRecord(record);
    return { ok: true };
  });
}

export async function updateServiceUsername(service, newUsername) {
  return withUnlockedWrite(async ({ record }) => {
    if (!Object.prototype.hasOwnProperty.call(record.vault, service)) {
      return { ok: false, error: "Service not found." };
    }
    record.vault[service][0] = String(newUsername ?? "");
    writeRecord(record);
    return { ok: true };
  });
}

export async function updateServicePassword(service, newPassword) {
  return withUnlockedWrite(async ({ record, dek }) => {
    if (!Object.prototype.hasOwnProperty.call(record.vault, service)) {
      return { ok: false, error: "Service not found." };
    }
    record.vault[service][1] = await encryptString(
      dek,
      String(newPassword ?? ""),
    );
    writeRecord(record);
    return { ok: true };
  });
}

export async function removeEntry(service) {
  return withUnlockedWrite(async ({ record }) => {
    if (!Object.prototype.hasOwnProperty.call(record.vault, service)) {
      return { ok: false, error: "Service not found." };
    }
    delete record.vault[service];
    writeRecord(record);
    return { ok: true };
  });
}

/**
 * Exports the vault in the original { service: [username, password] } shape.
 * - plaintext=false (default): passwords stay encrypted ("v1:..."); the file
 *   can only be re-imported into the same account.
 * - plaintext=true: passwords are decrypted (portable, but unprotected).
 */
export async function exportVault({ plaintext = false } = {}) {
  const { record, dek } = await requireUnlocked();
  const out = {};
  for (const [service, [username, token]] of Object.entries(record.vault)) {
    out[service] = [
      username,
      plaintext ? await decryptString(dek, token) : token,
    ];
  }
  return out;
}

/** A portable, authenticated backup, recoverable with the backup-time password. */
export async function exportBackup() {
  const { record, dek } = await requireUnlocked();
  const entries = {};
  for (const [service, [username, token]] of Object.entries(record.vault)) {
    entries[service] = [username, await decryptString(dek, token)];
  }
  return {
    format: BACKUP_FORMAT,
    version: 1,
    kdf: { ...record.kdf },
    wrappedKey: record.wrappedKey,
    encryptedVault: await encryptString(dek, JSON.stringify(entries)),
  };
}

function validBackup(data) {
  if (
    data.version !== 1 ||
    data.kdf?.name !== "PBKDF2" ||
    data.kdf.hash !== "SHA-256"
  )
    return false;
  // Bound work and reject malformed cryptographic parameters before deriving.
  if (
    !Number.isInteger(data.kdf.iterations) ||
    data.kdf.iterations < 100000 ||
    data.kdf.iterations > 2000000
  )
    return false;
  try {
    return (
      base64ToBytes(data.kdf.salt).length === 16 &&
      base64ToBytes(data.wrappedKey).length === 60 &&
      typeof data.encryptedVault === "string" &&
      data.encryptedVault.startsWith(ENC_PREFIX) &&
      base64ToBytes(data.encryptedVault.slice(ENC_PREFIX.length)).length >= 28
    );
  } catch (_) {
    return false;
  }
}

function looksLikeLegacyFernet(value) {
  // Tokens produced by the old Flask app's server-side key (Fernet).
  return /^gAAAAA[A-Za-z0-9_-]{50,}={0,2}$/.test(value);
}

/**
 * Restores portable encrypted backups using their backup-time password, or
 * merges an uploaded { service: [username, password] } object into the vault
 * (existing services with the same name are overwritten, like the original).
 *
 * Each password may be either:
 *  - an encrypted "v1:..." value exported from THIS account (kept as-is), or
 *  - a plain-text password (encrypted on import).
 * Encrypted values from another account and legacy server-encrypted values
 * cannot be decrypted and are skipped.
 *
 * @returns {Promise<{ok: true, imported: number, skipped: string[]} | {ok: false, error: string}>}
 */
export async function importVault(data, { backupPassword = "" } = {}) {
  const portable = data?.format === BACKUP_FORMAT;
  if (portable) {
    if (!validBackup(data))
      return { ok: false, error: "Invalid or unsupported encrypted backup." };
    if (!backupPassword)
      return {
        ok: false,
        error:
          "Enter the master password used when this backup was downloaded.",
      };
  } else if (!validateVaultFormat(data)) {
    return {
      ok: false,
      error: "Invalid json format, please try a different file.",
    };
  }
  return withUnlockedWrite(async ({ record, dek }) => {
    if (portable) {
      try {
        const sourceKey = await unwrapDek(data, backupPassword);
        if (!sourceKey || sourceKey.length !== 32)
          throw new Error("Invalid key");
        const sourceDek = await importDek(sourceKey);
        data = JSON.parse(await decryptString(sourceDek, data.encryptedVault));
      } catch (_) {
        return {
          ok: false,
          error:
            "Could not unlock backup. Check its master password and that the file is intact.",
        };
      }
    }
    if (!validateVaultFormat(data)) {
      return {
        ok: false,
        error: "Invalid json format, please try a different file.",
      };
    }
    const additions = {};
    const skipped = [];
    for (const [service, [username, password]] of Object.entries(data)) {
      if (serviceNameError(service)) {
        skipped.push(service);
        continue;
      }
      if (!portable && password.startsWith(ENC_PREFIX)) {
        try {
          await decryptString(dek, password);
          additions[service] = [username, password];
        } catch (_) {
          skipped.push(service);
        }
      } else if (!portable && looksLikeLegacyFernet(password)) {
        skipped.push(service);
      } else {
        additions[service] = [username, await encryptString(dek, password)];
      }
    }
    const imported = Object.keys(additions).length;
    if (imported === 0 && skipped.length > 0) {
      return {
        ok: false,
        error:
          "None of the passwords in this file could be decrypted by your account. " +
          "Encrypted exports can only be imported into the account that created them.",
      };
    }
    for (const [service, value] of Object.entries(additions)) {
      record.vault[service] = value;
    }
    writeRecord(record);
    return { ok: true, imported, skipped };
  });
}

// ---------------------------------------------------------------------------
// Have I Been Pwned (k-anonymity range API; only 5 hash chars leave the device)
// ---------------------------------------------------------------------------

/**
 * Returns how many times the password appears in known breaches.
 * Throws on network errors.
 */
export async function checkPwnedPassword(password) {
  const digest = new Uint8Array(
    await subtle().digest("SHA-1", encoder.encode(String(password ?? ""))),
  );
  const hex = Array.from(digest, (b) => b.toString(16).padStart(2, "0"))
    .join("")
    .toUpperCase();
  const first5 = hex.slice(0, 5);
  const tail = hex.slice(5);
  const response = await globalThis.fetch(
    `https://api.pwnedpasswords.com/range/${first5}`,
  );
  if (!response.ok) throw new Error(`Error fetching: ${response.status}`);
  const text = await response.text();
  for (const line of text.split(/\r?\n/)) {
    const [hash, count] = line.split(":");
    if (hash && hash.trim().toUpperCase() === tail) {
      return parseInt(count, 10) || 0;
    }
  }
  return 0;
}

// Exposed for unit tests only.
export const __test__ = {
  SESSION_KEY,
  USER_PREFIX,
  encryptString,
  decryptString,
  readRecord,
  writeRecord,
  isExpired,
  looksLikeLegacyFernet,
};

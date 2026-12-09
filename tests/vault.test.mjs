import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  MemoryStorage,
  installStorageShims,
  resetStorageShims,
} from "./helpers/storage-shim.mjs";

installStorageShims();
const vault = await import("../public/js/vault.js");

const STRONG_PW_A = "Alpha!Pass123";
const STRONG_PW_B = "Beta@Pass456";
const STRONG_PW_NEW = "Gamma#Pass789";

function readStoredRecord(username) {
  const raw = globalThis.localStorage.getItem(`dispm:v1:user:${username}`);
  return raw ? JSON.parse(raw) : null;
}

describe("storage shim & environment check", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("supports Storage API methods (setItem/getItem/key/length/removeItem/clear)", () => {
    const store = new MemoryStorage();
    assert.equal(store.length, 0);
    assert.equal(store.getItem("missing"), null);
    assert.equal(store.key(0), null);

    store.setItem("a", 123);
    store.setItem("b", "val");
    assert.equal(store.length, 2);
    assert.equal(store.getItem("a"), "123");
    assert.equal(store.key(0), "a");
    assert.equal(store.key(1), "b");
    assert.equal(store.key(2), null);
    assert.equal(store.key(-1), null);

    store.removeItem("a");
    assert.equal(store.length, 1);
    assert.equal(store.getItem("a"), null);

    store.clear();
    assert.equal(store.length, 0);
  });

  it("isEnvironmentSupported returns true when shims and WebCrypto are present and false if storage throws", () => {
    assert.equal(vault.isEnvironmentSupported(), true);

    const origLocal = globalThis.localStorage;
    try {
      Object.defineProperty(globalThis, "localStorage", {
        value: {
          setItem() {
            throw new Error("QuotaExceededError");
          },
          removeItem() {},
        },
        configurable: true,
        writable: true,
      });
      assert.equal(vault.isEnvironmentSupported(), false);
    } finally {
      Object.defineProperty(globalThis, "localStorage", {
        value: origLocal,
        configurable: true,
        writable: true,
      });
    }
  });
});

describe("validation helpers", () => {
  it("validateUsername rejects empty, non-alphanumeric, and >20 char usernames, and accepts valid ones", () => {
    assert.equal(vault.validateUsername(""), "Username is required.");
    assert.equal(vault.validateUsername(null), "Username is required.");
    assert.equal(vault.validateUsername(undefined), "Username is required.");

    assert.equal(
      vault.validateUsername("alice_1"),
      "Username must be alphanumeric."
    );
    assert.equal(
      vault.validateUsername("bob smith"),
      "Username must be alphanumeric."
    );
    assert.equal(
      vault.validateUsername("user@example.com"),
      "Username must be alphanumeric."
    );

    assert.equal(
      vault.validateUsername("a".repeat(21)),
      "Username is too long."
    );

    assert.equal(vault.validateUsername("alice"), null);
    assert.equal(vault.validateUsername("User123"), null);
    assert.equal(vault.validateUsername("a".repeat(20)), null);
  });

  it("checkPasswordStrength classifies Weak, Moderate, and Strong passwords", () => {
    assert.equal(vault.checkPasswordStrength(""), "Weak");
    assert.equal(vault.checkPasswordStrength("abc"), "Weak");
    assert.equal(vault.checkPasswordStrength("abcdefgh"), "Weak");
    assert.equal(vault.checkPasswordStrength("1234567"), "Weak");

    assert.equal(vault.checkPasswordStrength("12345678"), "Moderate");
    assert.equal(vault.checkPasswordStrength("Abcdefgh"), "Moderate");
    assert.equal(vault.checkPasswordStrength("Abcdefg1"), "Moderate");
    assert.equal(vault.checkPasswordStrength("Ab1!"), "Moderate");

    assert.equal(vault.checkPasswordStrength("Abcdef1!"), "Strong");
    assert.equal(vault.checkPasswordStrength(STRONG_PW_A), "Strong");
  });

  it("validateVaultFormat validates object structure and member types", () => {
    assert.equal(vault.validateVaultFormat(null), false);
    assert.equal(vault.validateVaultFormat(undefined), false);
    assert.equal(vault.validateVaultFormat("string"), false);
    assert.equal(vault.validateVaultFormat(42), false);
    assert.equal(vault.validateVaultFormat([]), false);
    assert.equal(vault.validateVaultFormat([["u", "p"]]), false);

    assert.equal(vault.validateVaultFormat({ svc: [] }), false);
    assert.equal(vault.validateVaultFormat({ svc: ["only-user"] }), false);
    assert.equal(
      vault.validateVaultFormat({ svc: ["user", "pass", "extra"] }),
      false
    );
    assert.equal(vault.validateVaultFormat({ svc: "not-an-array" }), false);

    assert.equal(vault.validateVaultFormat({ svc: [123, "pass"] }), false);
    assert.equal(vault.validateVaultFormat({ svc: ["user", null] }), false);
    assert.equal(vault.validateVaultFormat({ svc: ["user", 999] }), false);

    assert.equal(vault.validateVaultFormat({}), true);
    assert.equal(
      vault.validateVaultFormat({
        github: ["alice", "secret"],
        mail: ["alice@example.com", "pw2"],
      }),
      true
    );
  });
});

describe("generatePassword", () => {
  it("generates length 16 by default, always contains lower/upper/digit/punctuation, and is Strong", () => {
    for (let i = 0; i < 200; i++) {
      const pw = vault.generatePassword();
      assert.equal(pw.length, 16);
      assert.match(pw, /[a-z]/);
      assert.match(pw, /[A-Z]/);
      assert.match(pw, /[0-9]/);
      assert.match(pw, /[^a-zA-Z0-9]/);
      assert.equal(vault.checkPasswordStrength(pw), "Strong");
    }
    assert.equal(vault.generatePassword(24).length, 24);
    assert.equal(vault.generatePassword(2).length, 4);
  });
});

describe("registration, login, session, and logout", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("registers a valid user, rejects invalid/weak/duplicate inputs, and stores no plaintext passwords", async () => {
    assert.deepEqual(await vault.register("bad_name", STRONG_PW_A), {
      ok: false,
      error: "Username must be alphanumeric.",
    });
    assert.deepEqual(await vault.register("alice", "weakpass"), {
      ok: false,
      error: "Password does not meet requirements.",
    });
    assert.deepEqual(await vault.register("alice", "Moderate1"), {
      ok: false,
      error: "Password does not meet requirements.",
    });

    assert.deepEqual(await vault.register("alice", STRONG_PW_A), { ok: true });
    assert.equal(vault.userExists("alice"), true);

    assert.deepEqual(await vault.register("alice", STRONG_PW_B), {
      ok: false,
      error: "Username already exists. Please try another.",
    });

    const loginRes = await vault.login("alice", STRONG_PW_A);
    assert.deepEqual(loginRes, { ok: true, passwordExpired: false });

    const secretServicePw = "MyS3cretServicePass!";
    await vault.addEntry("github", "alice@gh", secretServicePw);

    const rawRecord = globalThis.localStorage.getItem("dispm:v1:user:alice");
    assert.ok(rawRecord, "expected user record under dispm:v1:user:alice");
    const serialized = JSON.stringify(JSON.parse(rawRecord));
    assert.equal(serialized.includes(STRONG_PW_A), false);
    assert.equal(serialized.includes(secretServicePw), false);
  });

  it("handles login errors identically for wrong password and unknown user, and detects expired passwords", async () => {
    await vault.register("alice", STRONG_PW_A);

    assert.deepEqual(await vault.login("unknownuser", STRONG_PW_A), {
      ok: false,
      error: "Invalid username or password.",
    });
    assert.deepEqual(await vault.login("alice", "Wrong!Pass999"), {
      ok: false,
      error: "Invalid username or password.",
    });
    assert.equal(vault.getSession(), null);

    assert.deepEqual(await vault.login("alice", STRONG_PW_A), {
      ok: true,
      passwordExpired: false,
    });
    assert.deepEqual(vault.getSession(), {
      username: "alice",
      passwordExpired: false,
    });

    vault.logout();
    assert.equal(vault.getSession(), null);

    // Backdate passwordChangedAt past 4 weeks
    const rec = readStoredRecord("alice");
    rec.passwordChangedAt = new Date(
      Date.now() - vault.PASSWORD_MAX_AGE_MS - 60_000
    ).toISOString();
    globalThis.localStorage.setItem("dispm:v1:user:alice", JSON.stringify(rec));

    assert.deepEqual(await vault.login("alice", STRONG_PW_A), {
      ok: true,
      passwordExpired: true,
    });
    assert.deepEqual(vault.getSession(), {
      username: "alice",
      passwordExpired: true,
    });

    // Deleting the stored user record invalidates the session on getSession()
    globalThis.localStorage.removeItem("dispm:v1:user:alice");
    assert.equal(vault.getSession(), null);
    assert.equal(globalThis.sessionStorage.getItem("dispm:v1:session"), null);
  });
});

describe("vault operations & encryption", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("throws when vault operations are called while not logged in", async () => {
    await assert.rejects(() => vault.listServices(), /Not logged in\./);
    await assert.rejects(() => vault.getEntry("github"), /Not logged in\./);
    await assert.rejects(
      () => vault.addEntry("github", "u", "p"),
      /Not logged in\./
    );
    await assert.rejects(
      () => vault.renameService("github", "gh"),
      /Not logged in\./
    );
    await assert.rejects(
      () => vault.updateServiceUsername("github", "u2"),
      /Not logged in\./
    );
    await assert.rejects(
      () => vault.updateServicePassword("github", "p2"),
      /Not logged in\./
    );
    await assert.rejects(() => vault.removeEntry("github"), /Not logged in\./);
    await assert.rejects(() => vault.exportVault(), /Not logged in\./);
    await assert.rejects(
      () => vault.importVault({ github: ["u", "p"] }),
      /Not logged in\./
    );
    await assert.rejects(
      () => vault.changeMasterPassword(STRONG_PW_A, STRONG_PW_NEW, STRONG_PW_NEW),
      /Not logged in\./
    );
    await assert.rejects(
      () => vault.deleteAccount(STRONG_PW_A),
      /Not logged in\./
    );
  });

  it("performs CRUD operations, preserves order on rename, and enforces rename conflict errors", async () => {
    await vault.register("alice", STRONG_PW_A);
    await vault.login("alice", STRONG_PW_A);

    assert.deepEqual(await vault.listServices(), []);
    assert.equal(await vault.getEntry("missing"), null);
    assert.deepEqual(await vault.addEntry("", "u", "p"), {
      ok: false,
      error: "Service name is required.",
    });

    assert.deepEqual(await vault.addEntry("alpha", "u1", "pw1"), { ok: true });
    assert.deepEqual(await vault.addEntry("beta", "u2", "pw2"), { ok: true });
    assert.deepEqual(await vault.addEntry("gamma", "u3", "pw3"), { ok: true });
    assert.deepEqual(await vault.listServices(), ["alpha", "beta", "gamma"]);

    assert.deepEqual(await vault.getEntry("beta"), {
      service: "beta",
      username: "u2",
      password: "pw2",
    });

    assert.deepEqual(await vault.updateServiceUsername("beta", "u2_new"), {
      ok: true,
    });
    assert.deepEqual(await vault.updateServicePassword("beta", "pw2_new"), {
      ok: true,
    });
    assert.deepEqual(await vault.getEntry("beta"), {
      service: "beta",
      username: "u2_new",
      password: "pw2_new",
    });

    assert.deepEqual(
      await vault.updateServiceUsername("nonexistent", "u"),
      { ok: false, error: "Service not found." }
    );
    assert.deepEqual(
      await vault.updateServicePassword("nonexistent", "p"),
      { ok: false, error: "Service not found." }
    );

    // Rename keeps original position
    assert.deepEqual(await vault.renameService("beta", "bravo"), { ok: true });
    assert.deepEqual(await vault.listServices(), ["alpha", "bravo", "gamma"]);
    assert.equal(await vault.getEntry("beta"), null);
    assert.deepEqual(await vault.getEntry("bravo"), {
      service: "bravo",
      username: "u2_new",
      password: "pw2_new",
    });

    // Rename conflict error
    assert.deepEqual(await vault.renameService("bravo", "gamma"), {
      ok: false,
      error: "Another service with the same name already exists. Please try again.",
    });
    assert.deepEqual(await vault.renameService("missing", "delta"), {
      ok: false,
      error: "Service not found.",
    });
    assert.deepEqual(await vault.renameService("bravo", ""), {
      ok: false,
      error: "Service name is required.",
    });

    // Remove
    assert.deepEqual(await vault.removeEntry("bravo"), { ok: true });
    assert.deepEqual(await vault.listServices(), ["alpha", "gamma"]);
    assert.deepEqual(await vault.removeEntry("bravo"), {
      ok: false,
      error: "Service not found.",
    });
  });

  it("encrypts stored service passwords with v1: prefix and unique random IVs", async () => {
    await vault.register("alice", STRONG_PW_A);
    await vault.login("alice", STRONG_PW_A);

    const samePassword = "Identical!Password#99";
    await vault.addEntry("svc1", "u1", samePassword);
    await vault.addEntry("svc2", "u2", samePassword);

    const rec = readStoredRecord("alice");
    const token1 = rec.vault.svc1[1];
    const token2 = rec.vault.svc2[1];

    assert.equal(token1.startsWith("v1:"), true);
    assert.equal(token2.startsWith("v1:"), true);
    assert.equal(token1.includes(samePassword), false);
    assert.equal(token2.includes(samePassword), false);
    assert.notEqual(token1, token2);

    assert.equal((await vault.getEntry("svc1")).password, samePassword);
    assert.equal((await vault.getEntry("svc2")).password, samePassword);
  });
});

describe("changeMasterPassword", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("validates errors and rotates master password while keeping entries and prior encrypted exports importable", async () => {
    await vault.register("alice", STRONG_PW_A);
    await vault.login("alice", STRONG_PW_A);
    await vault.addEntry("github", "alice", "gh-secret");
    await vault.addEntry("email", "alice@mail", "mail-secret");

    const encryptedBackupBeforeChange = await vault.exportVault({
      plaintext: false,
    });

    assert.deepEqual(
      await vault.changeMasterPassword("Wrong!Pass1", STRONG_PW_NEW, STRONG_PW_NEW),
      { ok: false, error: "Password is wrong." }
    );
    assert.deepEqual(
      await vault.changeMasterPassword(STRONG_PW_A, "weak", "weak"),
      { ok: false, error: "Password does not meet requirements." }
    );
    assert.deepEqual(
      await vault.changeMasterPassword(
        STRONG_PW_A,
        STRONG_PW_NEW,
        "Different!Pass1"
      ),
      {
        ok: false,
        error: "New Password and Confirm New Password does not match.",
      }
    );
    assert.deepEqual(
      await vault.changeMasterPassword(STRONG_PW_A, STRONG_PW_A, STRONG_PW_A),
      {
        ok: false,
        error: "New Password cannot be the same as your current password.",
      }
    );

    assert.deepEqual(
      await vault.changeMasterPassword(
        STRONG_PW_A,
        STRONG_PW_NEW,
        STRONG_PW_NEW
      ),
      { ok: true }
    );
    assert.equal(vault.getSession().passwordExpired, false);

    // Existing entries still decrypt in current session
    assert.equal((await vault.getEntry("github")).password, "gh-secret");

    // Old password no longer logs in; new password does
    vault.logout();
    assert.deepEqual(await vault.login("alice", STRONG_PW_A), {
      ok: false,
      error: "Invalid username or password.",
    });
    assert.deepEqual(await vault.login("alice", STRONG_PW_NEW), {
      ok: true,
      passwordExpired: false,
    });
    assert.equal((await vault.getEntry("email")).password, "mail-secret");

    // Encrypted export taken BEFORE the password change can still be imported after it
    await vault.removeEntry("github");
    assert.equal(await vault.getEntry("github"), null);
    const importRes = await vault.importVault(encryptedBackupBeforeChange);
    assert.deepEqual(importRes, { ok: true, imported: 2, skipped: [] });
    assert.equal((await vault.getEntry("github")).password, "gh-secret");
  });
});

describe("exportVault & importVault", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("exports encrypted vs plaintext and handles mixed, foreign, legacy Fernet, all-skipped, invalid, and overwrite imports", async () => {
    // Create second user to produce foreign encrypted entries
    await vault.register("bob", STRONG_PW_B);
    await vault.login("bob", STRONG_PW_B);
    await vault.addEntry("bobSvc", "bob", "bob-secret");
    const bobEncryptedExport = await vault.exportVault();
    vault.logout();

    // Primary user alice
    await vault.register("alice", STRONG_PW_A);
    await vault.login("alice", STRONG_PW_A);
    await vault.addEntry("ownSvc", "alice", "own-secret");
    await vault.addEntry("overwriteMe", "oldUser", "old-pw");

    const aliceEncrypted = await vault.exportVault();
    assert.equal(aliceEncrypted.ownSvc[1].startsWith("v1:"), true);

    const alicePlain = await vault.exportVault({ plaintext: true });
    assert.deepEqual(alicePlain, {
      ownSvc: ["alice", "own-secret"],
      overwriteMe: ["oldUser", "old-pw"],
    });

    // Invalid format
    assert.deepEqual(await vault.importVault(["not", "an", "object"]), {
      ok: false,
      error: "Invalid json format, please try a different file.",
    });
    assert.deepEqual(await vault.importVault({ bad: [123, "pw"] }), {
      ok: false,
      error: "Invalid json format, please try a different file.",
    });

    const legacyFernetToken = "gAAAAABn" + "A".repeat(80);

    // All-skipped import returns ok: false
    const allSkippedRes = await vault.importVault({
      foreign: bobEncryptedExport.bobSvc,
      legacy: ["legacyUser", legacyFernetToken],
    });
    assert.equal(allSkippedRes.ok, false);
    assert.match(allSkippedRes.error, /None of the passwords/);

    // Mixed import: plaintext + own encrypted + overwrite + foreign + legacy
    const mixedRes = await vault.importVault({
      plainNew: ["plainUser", "plain-pw-1"],
      ownSvc: aliceEncrypted.ownSvc,
      overwriteMe: ["newUser", "new-pw"],
      foreignSvc: bobEncryptedExport.bobSvc,
      legacySvc: ["legacyUser", legacyFernetToken],
    });
    assert.equal(mixedRes.ok, true);
    assert.equal(mixedRes.imported, 3);
    assert.deepEqual(mixedRes.skipped, ["foreignSvc", "legacySvc"]);

    // Plaintext entry was encrypted in storage and decrypts cleanly
    const rec = readStoredRecord("alice");
    assert.equal(rec.vault.plainNew[1].startsWith("v1:"), true);
    assert.equal(rec.vault.plainNew[1].includes("plain-pw-1"), false);
    assert.deepEqual(await vault.getEntry("plainNew"), {
      service: "plainNew",
      username: "plainUser",
      password: "plain-pw-1",
    });

    // Existing same-name service was overwritten
    assert.deepEqual(await vault.getEntry("overwriteMe"), {
      service: "overwriteMe",
      username: "newUser",
      password: "new-pw",
    });
    assert.equal(await vault.getEntry("foreignSvc"), null);
    assert.equal(await vault.getEntry("legacySvc"), null);
  });
});

describe("prototype-pollution hardening", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("rejects or skips the __proto__ service name in add, rename and import", async () => {
    await vault.register("proto", STRONG_PW_A);
    await vault.login("proto", STRONG_PW_A);
    const add = await vault.addEntry("__proto__", "u", "p");
    assert.equal(add.ok, false);
    await vault.addEntry("normal", "u", "p");
    const rename = await vault.renameService("normal", "__proto__");
    assert.equal(rename.ok, false);
    const data = JSON.parse('{"__proto__": ["x", "evil"], "ok": ["y", "fine"]}');
    const imported = await vault.importVault(data);
    assert.equal(imported.ok, true);
    assert.equal(imported.imported, 1);
    assert.deepEqual(imported.skipped, ["__proto__"]);
    assert.deepEqual(await vault.listServices(), ["normal", "ok"]);
    const stored = readStoredRecord("proto");
    assert.equal(Object.getPrototypeOf(stored.vault), Object.prototype);
    assert.equal(Object.prototype.hasOwnProperty.call(stored.vault, "__proto__"), false);
  });
});

describe("deleteAccount & multi-user isolation", () => {
  beforeEach(() => {
    resetStorageShims();
  });

  it("isolates data between two users and deletes account only with correct password", async () => {
    await vault.register("alice", STRONG_PW_A);
    await vault.login("alice", STRONG_PW_A);
    await vault.addEntry("sharedName", "alice-u", "alice-pw");
    await vault.addEntry("aliceOnly", "a-only", "a-secret");
    vault.logout();

    await vault.register("bob", STRONG_PW_B);
    await vault.login("bob", STRONG_PW_B);
    await vault.addEntry("sharedName", "bob-u", "bob-pw");

    assert.deepEqual(await vault.listServices(), ["sharedName"]);
    assert.deepEqual(await vault.getEntry("sharedName"), {
      service: "sharedName",
      username: "bob-u",
      password: "bob-pw",
    });
    assert.equal(await vault.getEntry("aliceOnly"), null);

    // Wrong password rejected for deleteAccount
    assert.deepEqual(await vault.deleteAccount("Wrong!Pass1"), {
      ok: false,
      error: "Password is wrong.",
    });
    assert.equal(vault.userExists("bob"), true);
    assert.deepEqual(vault.getSession(), {
      username: "bob",
      passwordExpired: false,
    });

    // Correct password removes bob's record and session, leaving alice untouched
    assert.deepEqual(await vault.deleteAccount(STRONG_PW_B), { ok: true });
    assert.equal(vault.userExists("bob"), false);
    assert.equal(vault.getSession(), null);

    assert.equal(vault.userExists("alice"), true);
    await vault.login("alice", STRONG_PW_A);
    assert.deepEqual(await vault.listServices(), ["sharedName", "aliceOnly"]);
    assert.deepEqual(await vault.getEntry("sharedName"), {
      service: "sharedName",
      username: "alice-u",
      password: "alice-pw",
    });
  });
});

describe("checkPwnedPassword", () => {
  const originalFetch = globalThis.fetch;

  afterEach(() => {
    globalThis.fetch = originalFetch;
  });

  it("queries only the first 5 SHA-1 chars, parses matching breach counts, returns 0 if absent, and rejects on non-ok response", async () => {
    const sha1 = createHash("sha1")
      .update("password")
      .digest("hex")
      .toUpperCase();
    const first5 = sha1.slice(0, 5);
    const tail = sha1.slice(5);

    const requestedUrls = [];
    globalThis.fetch = async (url) => {
      requestedUrls.push(url);
      return {
        ok: true,
        status: 200,
        async text() {
          return [
            "00000000000000000000000000000000000:1",
            `${tail}:42`,
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:7",
          ].join("\r\n");
        },
      };
    };

    const count = await vault.checkPwnedPassword("password");
    assert.equal(count, 42);
    assert.deepEqual(requestedUrls, [
      `https://api.pwnedpasswords.com/range/${first5}`,
    ]);
    assert.equal(requestedUrls[0].includes(tail), false);

    // Non-matching response -> 0
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      async text() {
        return "00000000000000000000000000000000000:10\n";
      },
    });
    assert.equal(await vault.checkPwnedPassword("password"), 0);

    // Non-ok response -> rejects
    globalThis.fetch = async () => ({
      ok: false,
      status: 503,
      async text() {
        return "Service Unavailable";
      },
    });
    await assert.rejects(
      () => vault.checkPwnedPassword("password"),
      /Error fetching: 503/
    );
  });
});

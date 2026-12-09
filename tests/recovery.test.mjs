import { beforeEach, describe, it } from "node:test";
import assert from "node:assert/strict";
import { installStorageShims, resetStorageShims } from "./helpers/storage-shim.mjs";
import * as vault from "../public/js/vault.js";

installStorageShims();
const originalPassword = "Original!Pass123";
const newPassword = "Changed!Pass456";
const recordKey = "dispm:v1:user:alice";
const sessionKey = "dispm:v1:session";

beforeEach(() => resetStorageShims());

async function unlock() {
  await vault.register("alice", originalPassword);
  await vault.login("alice", originalPassword);
}

describe("portable encrypted backups", () => {
  it("restores after all browser data is lost, including passwords resembling encrypted tokens", async () => {
    await unlock();
    await vault.addEntry("private service", "private username", "v1:literal-password");
    const backup = await vault.exportBackup();
    const json = JSON.stringify(backup);
    for (const secret of [originalPassword, "private service", "private username", "v1:literal-password"]) {
      assert.equal(json.includes(secret), false);
    }

    localStorage.clear();
    sessionStorage.clear();
    await vault.register("alice", newPassword);
    await vault.login("alice", newPassword);
    await vault.addEntry("existing", "keep", "keep-password");
    assert.deepEqual(await vault.importVault(backup, { backupPassword: originalPassword }), {
      ok: true, imported: 1, skipped: [],
    });
    assert.equal((await vault.getEntry("private service")).password, "v1:literal-password");
    assert.equal((await vault.getEntry("existing")).password, "keep-password");
    vault.logout();
    assert.equal((await vault.login("alice", originalPassword)).ok, false);
    assert.equal((await vault.login("alice", newPassword)).ok, true);
    assert.equal((await vault.getEntry("private service")).username, "private username");
  });

  it("requires the backup-time password after rotation, rejects tampering, and never partially imports", async () => {
    await unlock();
    await vault.addEntry("github", "me", "secret");
    const backup = await vault.exportBackup();
    await vault.changeMasterPassword(originalPassword, newPassword, newPassword);
    const before = localStorage.getItem(recordKey);
    assert.equal((await vault.importVault(backup)).ok, false);
    assert.equal((await vault.importVault(backup, { backupPassword: newPassword })).ok, false);
    const corrupt = structuredClone(backup);
    corrupt.encryptedVault = corrupt.encryptedVault.slice(0, 15) +
      (corrupt.encryptedVault[15] === "A" ? "B" : "A") + corrupt.encryptedVault.slice(16);
    assert.equal((await vault.importVault(corrupt, { backupPassword: originalPassword })).ok, false);
    const hostile = structuredClone(backup);
    hostile.kdf.iterations = 2 ** 31;
    assert.equal((await vault.importVault(hostile, { backupPassword: originalPassword })).ok, false);
    assert.equal(localStorage.getItem(recordKey), before);
    assert.equal((await vault.importVault(backup, { backupPassword: originalPassword })).ok, true);
    const latest = await vault.exportBackup();
    assert.equal((await vault.importVault(latest, { backupPassword: newPassword })).ok, true);
  });
});

describe("storage integrity and session invalidation", () => {
  it("preserves simultaneous writes and a master-password change", async () => {
    await unlock();
    const results = await Promise.all([
      ...Array.from({ length: 12 }, (_, n) => vault.addEntry(`service${n}`, "me", `password${n}`)),
      vault.changeMasterPassword(originalPassword, newPassword, newPassword),
    ]);
    assert.ok(results.every((result) => result.ok));
    vault.logout();
    assert.equal((await vault.login("alice", newPassword)).ok, true);
    assert.equal((await vault.listServices()).length, 12);
    assert.equal((await vault.getEntry("service11")).password, "password11");
  });

  it("serializes duplicate registrations rather than replacing the first account", async () => {
    const results = await Promise.all([
      vault.register("alice", originalPassword), vault.register("alice", newPassword),
    ]);
    assert.equal(results.filter((result) => result.ok).length, 1);
    assert.equal((await vault.login("alice", originalPassword)).ok, true);
  });

  it("rejects a stale tab after password rotation or account deletion and recreation", async () => {
    await unlock();
    const staleSession = sessionStorage.getItem(sessionKey);
    await vault.changeMasterPassword(originalPassword, newPassword, newPassword);
    sessionStorage.setItem(sessionKey, staleSession);
    assert.equal(vault.getSession(), null);
    await assert.rejects(vault.addEntry("bad", "bad", "bad"), /Not logged in/);

    await vault.login("alice", newPassword);
    const deletedSession = sessionStorage.getItem(sessionKey);
    await vault.deleteAccount(newPassword);
    await vault.register("alice", originalPassword);
    sessionStorage.setItem(sessionKey, deletedSession);
    assert.equal(vault.getSession(), null);
    await assert.rejects(vault.addEntry("bad", "bad", "bad"), /Not logged in/);
    await vault.login("alice", originalPassword);
    assert.deepEqual(await vault.listServices(), []);
  });

  it("rejects an asynchronous write if another tab changes the record without a lock", async () => {
    await unlock();
    const originalEncrypt = crypto.subtle.encrypt;
    let started;
    let release;
    const ready = new Promise((resolve) => { started = resolve; });
    const barrier = new Promise((resolve) => { release = resolve; });
    crypto.subtle.encrypt = async function (...args) {
      started();
      await barrier;
      return originalEncrypt.apply(this, args);
    };
    try {
      const promise = vault.addEntry("racing", "me", "secret");
      await ready;
      const changed = JSON.parse(localStorage.getItem(recordKey));
      changed.changedElsewhere = true;
      localStorage.setItem(recordKey, JSON.stringify(changed));
      release();
      await assert.rejects(promise, /changed in another tab/);
      assert.equal(JSON.parse(localStorage.getItem(recordKey)).changedElsewhere, true);
    } finally {
      release();
      crypto.subtle.encrypt = originalEncrypt;
    }
  });

  it("preserves saved data on quota failure and clears generated secrets on logout", async () => {
    await unlock();
    await vault.addEntry("saved", "me", "secret");
    const before = localStorage.getItem(recordKey);
    const originalSet = localStorage.setItem.bind(localStorage);
    localStorage.setItem = () => { throw new Error("QuotaExceededError"); };
    await assert.rejects(vault.addEntry("unsaved", "me", "secret"), /Could not save/);
    localStorage.setItem = originalSet;
    assert.equal(localStorage.getItem(recordKey), before);
    sessionStorage.setItem("dispm:v1:generated", "generated-secret");
    vault.logout();
    assert.equal(sessionStorage.getItem("dispm:v1:generated"), null);
  });
});

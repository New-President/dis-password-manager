/**
 * In-memory Web Storage API shim for Node tests.
 */
export class MemoryStorage {
  #store = new Map();

  get length() {
    return this.#store.size;
  }

  key(index) {
    if (!Number.isInteger(index) || index < 0 || index >= this.#store.size) {
      return null;
    }
    let i = 0;
    for (const k of this.#store.keys()) {
      if (i === index) return k;
      i += 1;
    }
    return null;
  }

  getItem(key) {
    const k = String(key);
    return this.#store.has(k) ? this.#store.get(k) : null;
  }

  setItem(key, value) {
    this.#store.set(String(key), String(value));
  }

  removeItem(key) {
    this.#store.delete(String(key));
  }

  clear() {
    this.#store.clear();
  }
}

export function createMemoryStorage() {
  return new MemoryStorage();
}

/**
 * Installs fresh in-memory localStorage and sessionStorage onto globalThis.
 */
export function installStorageShims() {
  const localStorage = new MemoryStorage();
  const sessionStorage = new MemoryStorage();
  Object.defineProperty(globalThis, "localStorage", {
    value: localStorage,
    configurable: true,
    writable: true,
  });
  Object.defineProperty(globalThis, "sessionStorage", {
    value: sessionStorage,
    configurable: true,
    writable: true,
  });
  return { localStorage, sessionStorage };
}

/**
 * Resets globalThis.localStorage and globalThis.sessionStorage to empty state
 * (installing fresh shims if not already installed).
 */
export function resetStorageShims() {
  if (
    !(globalThis.localStorage instanceof MemoryStorage) ||
    !(globalThis.sessionStorage instanceof MemoryStorage)
  ) {
    return installStorageShims();
  }
  globalThis.localStorage.clear();
  globalThis.sessionStorage.clear();
  return {
    localStorage: globalThis.localStorage,
    sessionStorage: globalThis.sessionStorage,
  };
}

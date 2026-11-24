// Keeps the last opened PDF in IndexedDB so a reload reopens it. Bytes never
// leave the browser.
//
// The copy is encrypted (AES-GCM) with a key the server hands only to a
// signed-in session (/api/file-key), and filed under a per-account slot id.
// After logout the bytes stay on disk but cannot be read, another account on
// the same browser never sees them, and logging back in reopens the file.
const DB_NAME = "reader";
const STORE = "file";
/** Unencrypted record written by earlier versions; removed on unlock. */
const LEGACY_KEY = "current";

let fileKey = null;
let slot = null;

function openDb() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => {
      if (!request.result.objectStoreNames.contains(STORE)) {
        request.result.createObjectStore(STORE);
      }
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

/** Run `action(store)` in one transaction and resolve with its request result once committed. */
async function withStore(mode, action) {
  const db = await openDb();
  try {
    const tx = db.transaction(STORE, mode);
    const request = action(tx.objectStore(STORE));
    await new Promise((resolve, reject) => {
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
      tx.onabort = () => reject(tx.error);
    });
    return request.result;
  } finally {
    db.close();
  }
}

function hexBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Import a 64-hex-character key as a non-extractable AES-GCM key. */
export function importKey(hex) {
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new Error("bad file key");
  return crypto.subtle.importKey("raw", hexBytes(hex), "AES-GCM", false, ["encrypt", "decrypt"]);
}

/** Encrypt bytes; returns `{iv, data}` with a fresh random IV. */
export async function seal(key, bytes) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, bytes);
  return { iv, data };
}

/** Decrypt `{iv, data}`; rejects if the key is wrong or the data was altered. */
export function unseal(key, box) {
  return crypto.subtle.decrypt({ name: "AES-GCM", iv: box.iv }, key, box.data);
}

/**
 * Fetch this account's file key. Until it succeeds nothing is saved or
 * restored. Returns false when encryption is unavailable (no Web Crypto,
 * signed out, or offline).
 */
export async function unlockFiles() {
  try {
    if (!globalThis.crypto?.subtle) return false;
    const response = await fetch("/api/file-key", { credentials: "same-origin" });
    if (response.status === 401) {
      window.location.assign("/login");
      return false;
    }
    if (!response.ok) return false;
    const { key, id } = await response.json();
    if (!/^[0-9a-f]{32}$/.test(id)) return false;
    fileKey = await importKey(key);
    slot = `file:${id}`;
  } catch {
    return false;
  }
  // Drop the unencrypted copy older versions kept.
  withStore("readwrite", (store) => store.delete(LEGACY_KEY)).catch(() => {});
  return true;
}

export async function saveFile(name, bytes) {
  if (!fileKey) throw new Error("file storage is locked");
  const file = await seal(fileKey, bytes);
  const label = await seal(fileKey, new TextEncoder().encode(name));
  return withStore("readwrite", (store) => store.put({ v: 2, file, label }, slot));
}

export async function loadFile() {
  if (!fileKey) return null;
  const record = await withStore("readonly", (store) => store.get(slot));
  if (record?.v !== 2) return null;
  const bytes = await unseal(fileKey, record.file);
  if (!bytes.byteLength) return null;
  let name = "PDF";
  try {
    name = new TextDecoder().decode(await unseal(fileKey, record.label)) || name;
  } catch {
    // The file itself decrypted; a damaged label is not worth losing it.
  }
  return { name, bytes };
}

export function clearFile() {
  if (!slot) return Promise.resolve();
  return withStore("readwrite", (store) => store.delete(slot));
}

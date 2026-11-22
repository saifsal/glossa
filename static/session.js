// Keeps the last opened PDF in IndexedDB so a reload reopens it. Bytes never
// leave the browser.
const DB_NAME = "reader";
const STORE = "file";
const KEY = "current";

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

export function saveFile(name, bytes) {
  return withStore("readwrite", (store) => store.put({ name, bytes }, KEY));
}

export async function loadFile() {
  const record = await withStore("readonly", (store) => store.get(KEY));
  if (!record?.bytes?.byteLength) return null;
  return { name: record.name || "PDF", bytes: record.bytes };
}

export function clearFile() {
  return withStore("readwrite", (store) => store.delete(KEY));
}

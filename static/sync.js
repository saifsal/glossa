// Syncs lookup preferences and per-document reading positions with the
// signed-in account. Documents are identified by a SHA-256 of their bytes,
// computed here; the PDF itself never leaves the browser. Sync is a
// convenience: every failure is ignored and localStorage keeps working.

const csrf = document.querySelector('meta[name="csrf-token"]')?.content || "";
const PREFS_DELAY = 500;
const POSITION_DELAY = 800;

let prefsTimer = 0;
let positionTimer = 0;

async function call(method, url, body) {
  try {
    const response = await fetch(url, {
      method,
      headers: body === undefined
        ? {}
        : { "content-type": "application/json", "x-csrf-token": csrf },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
    });
    if (response.status === 401) {
      window.location.assign("/login");
      return null;
    }
    if (!response.ok || response.status === 204) return null;
    return await response.json();
  } catch {
    return null;
  }
}

/** The account's saved preferences, or null when none are saved or sync fails. */
export async function fetchPrefs() {
  const answer = await call("GET", "/api/prefs");
  return answer?.prefs ?? null;
}

/** Save preferences shortly after the last change. */
export function pushPrefs(prefs) {
  clearTimeout(prefsTimer);
  prefsTimer = setTimeout(() => call("PUT", "/api/prefs", prefs), PREFS_DELAY);
}

/** Lowercase hex SHA-256 of a document's bytes, or null if unavailable. */
export async function hashBytes(bytes) {
  try {
    const digest = await crypto.subtle.digest("SHA-256", bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
  } catch {
    return null;
  }
}

/** The saved `{page, scale}` for a document hash, or null. */
export async function fetchPosition(hash) {
  const answer = await call("GET", `/api/positions/${hash}`);
  return answer?.position ?? null;
}

/** Save a document's page and zoom (`scale` null = fit width) after a pause. */
export function pushPosition(hash, page, scale) {
  clearTimeout(positionTimer);
  positionTimer = setTimeout(
    () => call("PUT", `/api/positions/${hash}`, { page, scale }),
    POSITION_DELAY,
  );
}

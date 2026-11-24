// Selection parsing and cached calls to the /api/define and /api/translate proxies.
const MAX_WORDS = 3;
const wordPattern = /^[\p{L}\p{M}\p{N}]+(?:['’-][\p{L}\p{M}\p{N}]+)*$/u;
const cache = new Map();

/** Language catalog from SSR `<option>` elements (filled once at boot). */
export let LANGUAGES = [];

export function loadLanguagesFromSelect(select) {
  LANGUAGES = [...select.options].map((option) => ({
    code: option.value,
    title: option.textContent.trim(),
    rtl: option.hasAttribute("data-rtl"),
  }));
}

export function languageByCode(code) {
  return LANGUAGES.find((language) => language.code === code) || LANGUAGES[0];
}

/**
 * Turn selected text into a lookup query: a single word, or a phrase of up to
 * MAX_WORDS words. Leading and trailing punctuation is ignored. Longer
 * selections return null rather than looking up only their first words.
 */
export function parseSelection(raw) {
  const query = String(raw)
    .replace(/\s+/g, " ")
    .trim()
    .replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}]+$/gu, "");
  if (!query) return null;
  if (query.split(" ").length > MAX_WORDS) return null;
  if (query.includes(" ")) return { kind: "phrase", query };
  return wordPattern.test(query) ? { kind: "word", query } : null;
}

export async function lookup(selection, targetCode, mode, sourceCode = "en") {
  if (mode === "definition") {
    const english =
      selection.kind === "word"
        ? await cached(`en:${selection.query.toLowerCase()}`, () =>
            getJson(`/api/define?q=${encodeURIComponent(selection.query)}`),
          )
        : { status: "phrase" };
    return { query: selection.query, kind: selection.kind, mode: "definition", english };
  }
  const source = languageByCode(sourceCode);
  const target = languageByCode(targetCode);
  // Case can change a translation ("Polish" vs "polish"), so keep it in the key.
  const translation = await cached(
    `${source.code}|${target.code}:${selection.query}`,
    () =>
      getJson(
        `/api/translate?q=${encodeURIComponent(selection.query)}&from=${encodeURIComponent(source.code)}&lang=${encodeURIComponent(target.code)}`,
      ),
  );
  return {
    query: selection.query,
    kind: selection.kind,
    mode: "translation",
    translation,
  };
}

async function getJson(url) {
  const response = await fetch(url);
  if (response.status === 401) {
    // The session ended (expired, or signed out elsewhere).
    window.location.assign("/login");
  }
  if (!response.ok) throw new Error(`lookup ${response.status}`);
  return response.json();
}

async function cached(key, load) {
  if (cache.has(key)) return cache.get(key);
  try {
    const value = await load();
    if (value?.status !== "error" && value?.result?.status !== "error") cache.set(key, value);
    return value;
  } catch (error) {
    console.error(error);
    return { status: "error", result: { status: "error" } };
  }
}

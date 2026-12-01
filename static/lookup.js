// Selection parsing and browser-side dictionary / MyMemory lookups with
// localStorage caching. Upstream calls need no API key and allow CORS.
const MAX_WORDS = 3;
const wordPattern = /^[\p{L}\p{M}\p{N}]+(?:['’-][\p{L}\p{M}\p{N}]+)*$/u;
const DICTIONARY = "https://api.dictionaryapi.dev/api/v2/entries/en/";
const TRANSLATE = "https://api.mymemory.translated.net/get";
const AUDIO_ORIGIN = "https://api.dictionaryapi.dev/";
const CACHE_PREFIX = "glossa:lookup:v1:";
const CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const memory = new Map();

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
            define(selection.query),
          )
        : { status: "phrase" };
    return { query: selection.query, kind: selection.kind, mode: "definition", english };
  }
  const source = languageByCode(sourceCode);
  const target = languageByCode(targetCode);
  // Case can change a translation ("Polish" vs "polish"), so keep it in the key.
  const translation = await cached(
    `${source.code}|${target.code}:${selection.query}`,
    () => translate(selection.query, source, target),
  );
  return {
    query: selection.query,
    kind: selection.kind,
    mode: "translation",
    translation,
  };
}

async function define(word) {
  const response = await fetch(DICTIONARY + encodeURIComponent(word));
  if (response.status === 404) return { status: "missing" };
  if (!response.ok) throw new Error(`define ${response.status}`);
  return shapeEnglish(await response.json());
}

async function translate(text, source, target) {
  if (source.code.toLowerCase() === target.code.toLowerCase()) {
    return {
      code: target.code,
      title: target.title,
      rtl: target.rtl,
      from: source.code,
      result: { status: "ok", translations: [text] },
    };
  }
  const url = new URL(TRANSLATE);
  url.searchParams.set("q", text);
  url.searchParams.set("langpair", `${source.code}|${target.code}`);
  const response = await fetch(url);
  if (!response.ok) throw new Error(`translate ${response.status}`);
  const data = await response.json();
  const status = data.responseStatus;
  if (status !== 200 && status !== "200") throw new Error("translate upstream");
  const cleaned = sanitize(data.responseData?.translatedText || "");
  const result = usable(cleaned)
    ? { status: "ok", translations: [cleaned] }
    : { status: "missing", translations: [] };
  return {
    code: target.code,
    title: target.title,
    rtl: target.rtl,
    from: source.code,
    result,
  };
}

function shapeEnglish(data) {
  const entry = Array.isArray(data) ? data[0] : null;
  if (!entry) return { status: "missing" };
  const phonetics = Array.isArray(entry.phonetics) ? entry.phonetics : [];
  const phonetic =
    (typeof entry.phonetic === "string" && entry.phonetic) ||
    phonetics.map((p) => p.text).find(Boolean) ||
    null;
  const audio =
    phonetics.map((p) => p.audio).find((a) => typeof a === "string" && a.startsWith(AUDIO_ORIGIN)) ||
    null;
  const meanings = (Array.isArray(entry.meanings) ? entry.meanings : [])
    .slice(0, 2)
    .map((meaning) => {
      const definitions = (Array.isArray(meaning.definitions) ? meaning.definitions : [])
        .slice(0, 2)
        .map((d) => ({
          definition: d.definition,
          example: typeof d.example === "string" ? d.example : undefined,
        }))
        .filter((d) => d.definition);
      if (!definitions.length) return null;
      return {
        partOfSpeech: meaning.partOfSpeech || "",
        definitions,
      };
    })
    .filter(Boolean);
  if (!meanings.length) return { status: "missing" };
  return { status: "ok", phonetic, audio, meanings };
}

/** Decode entities, drop tags, collapse whitespace (MyMemory may return markup). */
function sanitize(value) {
  const decoded = decodeEntities(String(value));
  const stripped = stripAllTags(decoded);
  return stripped.split(/\s+/).filter(Boolean).join(" ");
}

function usable(value) {
  return Boolean(value) && !/^[\s.]*$/.test(value);
}

function decodeEntities(text) {
  return text.replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (match, body) => {
    const ch = entity(body);
    return ch == null ? match : ch;
  });
}

function entity(body) {
  if (body[0] === "#") {
    const hex = body[1] === "x" || body[1] === "X";
    const n = Number.parseInt(hex ? body.slice(2) : body.slice(1), hex ? 16 : 10);
    if (!Number.isFinite(n) || n < 0 || n > 0x10ffff) return null;
    try {
      return String.fromCodePoint(n);
    } catch {
      return null;
    }
  }
  const named = {
    amp: "&",
    lt: "<",
    gt: ">",
    quot: '"',
    apos: "'",
    nbsp: "\u00a0",
  };
  return Object.hasOwn(named, body) ? named[body] : null;
}

function opensTag(next) {
  return next != null && (/[A-Za-z]/.test(next) || next === "/" || next === "!");
}

function stripTags(text) {
  let out = "";
  for (let i = 0; i < text.length; ) {
    if (text[i] === "<" && opensTag(text[i + 1])) {
      const end = text.indexOf(">", i + 1);
      if (end === -1) {
        out += text[i];
        i += 1;
      } else {
        i = end + 1;
      }
    } else {
      out += text[i];
      i += 1;
    }
  }
  return out;
}

function stripAllTags(text) {
  let current = stripTags(text);
  for (;;) {
    const next = stripTags(current);
    if (next.length === current.length) return next;
    current = next;
  }
}

async function cached(key, load) {
  if (memory.has(key)) return memory.get(key);
  const stored = readStore(key);
  if (stored !== undefined) {
    memory.set(key, stored);
    return stored;
  }
  try {
    const value = await load();
    if (value?.status !== "error" && value?.result?.status !== "error") {
      memory.set(key, value);
      writeStore(key, value);
    }
    return value;
  } catch (error) {
    console.error(error);
    return { status: "error", result: { status: "error" } };
  }
}

function readStore(key) {
  try {
    const raw = localStorage.getItem(CACHE_PREFIX + key);
    if (!raw) return undefined;
    const row = JSON.parse(raw);
    if (!row || typeof row.exp !== "number" || Date.now() > row.exp) {
      localStorage.removeItem(CACHE_PREFIX + key);
      return undefined;
    }
    return row.v;
  } catch {
    return undefined;
  }
}

function writeStore(key, value) {
  try {
    localStorage.setItem(
      CACHE_PREFIX + key,
      JSON.stringify({ exp: Date.now() + CACHE_TTL_MS, v: value }),
    );
  } catch {
    // Quota or private mode: memory cache still helps within the tab.
  }
}

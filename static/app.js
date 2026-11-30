// PDF viewer UI: file opening, paging, zoom, selection lookups, and the
// lookup popover. PDF.js is loaded lazily through pdf-engine.js.
import {
  LANGUAGES,
  languageByCode,
  loadLanguagesFromSelect,
  lookup,
  parseSelection,
} from "./lookup.js?v=0.1.9";
import { clearFile, loadFile, saveFile, unlockFiles } from "./session.js?v=0.1.9";
import { fetchPosition, fetchPrefs, hashBytes, pushPosition, pushPrefs } from "./sync.js?v=0.1.9";

let pdfModule = null;

function loadPdfModule() {
  if (!pdfModule) pdfModule = import("./pdf-engine.js?v=0.1.9");
  return pdfModule;
}

const fileStatus = document.querySelector("#file-status");

const fileInput = document.querySelector("#file");
const prevButton = document.querySelector("#prev");
const nextButton = document.querySelector("#next");
const pageForm = document.querySelector("#page-form");
const pageInput = document.querySelector("#page-input");
const pageCount = document.querySelector("#page-count");
const toolbar = document.querySelector(".toolbar");
const zoomOutButton = document.querySelector("#zoom-out");
const zoomInButton = document.querySelector("#zoom-in");
const zoomForm = document.querySelector("#zoom-form");
const zoomInput = document.querySelector("#zoom-input");
const empty = document.querySelector("#empty");
const pageEl = document.querySelector("#page");
const canvas = document.querySelector("#canvas");
const textLayer = document.querySelector("#text-layer");
const scanNote = document.querySelector("#scan-note");
const viewer = document.querySelector(".viewer");
const pop = document.querySelector("#lookup-pop");
const boot = document.querySelector("#boot");
const lookupBar = document.querySelector(".lookup-bar");
const lookupLangs = document.querySelector(".lookup-langs");
const languageFromSelect = document.querySelector("#language-from");
const languageSelect = document.querySelector("#language");
const lookupEl = document.querySelector("#lookup");
const modeTranslate = document.querySelector("#mode-translate");
const modeDefine = document.querySelector("#mode-define");
const LANGUAGE_KEY = "reader-language";
const SOURCE_LANGUAGE_KEY = "reader-source-language";
const RECENT_KEY = "reader-recent-languages";
const MODE_KEY = "reader-lookup-mode";
const PAGE_KEY = "reader-page";
const SCALE_KEY = "reader-scale";
const RECENT_LIMIT = 3;
const DEFAULT_LANGUAGE = "da";
const DEFAULT_SOURCE_LANGUAGE = "en";

const MIN_SCALE = 0.35;
const MAX_SCALE = 2.5;
const SCALE_STEP = 0.1;
const PHONE = window.matchMedia("(max-width: 700px)");
const POP_GAP = 8;
const POP_MARGIN = 8;
const TAP_SLOP = 10;

const NO_TEXT = "This page has no selectable text.";

let pdf = null;
let pageNumber = 1;
let scale = 1;
let lookupId = 0;
let openId = 0;
let drawId = 0;
let sessionWrite = Promise.resolve();
let selectionTimer = 0;
let currentSelection = null;
let followWidth = true;
let resizeTimer = 0;
let persistPlace = false;
let pronunciation = null;
let mode = savedMode();
let sticky = false;
let lastAnchor = null;
let tap = null;
/** SHA-256 of the open document once known; positions sync under it. */
let docHash = null;

/** Read a localStorage key; storage may be blocked (private mode, policies). */
function stored(key) {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

/** Remove a localStorage key, ignoring blocked storage. */
function forget(key) {
  try {
    localStorage.removeItem(key);
  } catch {
    // Storage is optional.
  }
}

/** Write a localStorage key; persistence is a convenience, so failures are ignored. */
function store(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    // Storage is optional.
  }
}

loadLanguagesFromSelect(languageSelect);
rememberLanguage(savedSourceLanguage());
rememberLanguage(savedLanguage());
renderLanguageSelect(languageFromSelect, savedSourceLanguage());
renderLanguageSelect(languageSelect, savedLanguage());
syncMode();
languageFromSelect.addEventListener("change", () => {
  const code = languageFromSelect.value;
  store(SOURCE_LANGUAGE_KEY, code);
  rememberLanguage(code);
  pushPrefs(currentPrefs());
  renderLanguageSelect(languageFromSelect, code);
  renderLanguageSelect(languageSelect, languageSelect.value);
  if (currentSelection && mode === "translation") showLookup(currentSelection);
});
languageSelect.addEventListener("change", () => {
  const code = languageSelect.value;
  store(LANGUAGE_KEY, code);
  rememberLanguage(code);
  pushPrefs(currentPrefs());
  renderLanguageSelect(languageFromSelect, languageFromSelect.value);
  renderLanguageSelect(languageSelect, code);
  if (currentSelection && mode === "translation") showLookup(currentSelection);
});

for (const [button, mode] of [
  [modeTranslate, "translation"],
  [modeDefine, "definition"],
]) {
  button.addEventListener("pointerdown", () => {
    sticky = true;
  });
  button.addEventListener("click", () => setMode(mode));
}
for (const select of [languageFromSelect, languageSelect]) {
  select.addEventListener("pointerdown", () => {
    sticky = true;
  });
}
lookupBar.addEventListener("pointerdown", (event) => {
  if (event.target.closest("select")) return;
  event.preventDefault();
});
lookupEl.addEventListener("pointerdown", () => {
  sticky = true;
});

fileInput.addEventListener("change", () => {
  const file = fileInput.files?.[0];
  fileInput.value = "";
  if (file) openFile(file);
});

document.addEventListener("dragover", (event) => {
  event.preventDefault();
});

document.addEventListener("drop", (event) => {
  event.preventDefault();
  const file = event.dataTransfer?.files?.[0];
  if (file) openFile(file);
});

prevButton.addEventListener("click", () => changePage(-1));
nextButton.addEventListener("click", () => changePage(1));
pageForm.addEventListener("submit", (event) => {
  event.preventDefault();
  jumpToInput();
});
pageInput.addEventListener("change", jumpToInput);
zoomOutButton.addEventListener("click", () => changeScale(-SCALE_STEP));
zoomInButton.addEventListener("click", () => changeScale(SCALE_STEP));
zoomForm.addEventListener("submit", (event) => {
  event.preventDefault();
  jumpToZoom();
});
zoomInput.addEventListener("change", jumpToZoom);

document.addEventListener("keydown", (event) => {
  if (event.metaKey || event.ctrlKey || event.altKey) return;
  if (event.target.closest("input, textarea, select, button, [contenteditable]")) return;
  if (event.key === "ArrowLeft") changePage(-1);
  if (event.key === "ArrowRight") changePage(1);
});

document.addEventListener("selectionchange", () => {
  window.clearTimeout(selectionTimer);
  selectionTimer = window.setTimeout(onSelection, 180);
});

textLayer.addEventListener("pointerdown", (event) => {
  textLayer.classList.add("selecting");
  if (event.button !== 0) return;
  tap = { x: event.clientX, y: event.clientY, pointerId: event.pointerId };
});
document.addEventListener("pointerup", (event) => {
  textLayer.classList.remove("selecting");
  const start = tap;
  tap = null;
  if (start && event.pointerId === start.pointerId && isTap(event, start) && selectionCollapsed()) {
    const x = event.clientX;
    const y = event.clientY;
    window.setTimeout(() => {
      if (!selectionCollapsed()) return;
      selectWordAt(x, y);
    }, 0);
  }
  if (pop.hidden) return;
  window.clearTimeout(selectionTimer);
  selectionTimer = window.setTimeout(onSelection, 180);
});
document.addEventListener("pointercancel", () => {
  textLayer.classList.remove("selecting");
  tap = null;
});

document.addEventListener("pointerdown", (event) => {
  if (pop.hidden) return;
  if (pop.contains(event.target)) return;
  sticky = false;
});

window.addEventListener("resize", () => {
  pinToolbar();
  placePop();
  if (!pdf || !followWidth) return;
  window.clearTimeout(resizeTimer);
  resizeTimer = window.setTimeout(() => draw(), 150);
});

PHONE.addEventListener("change", pinToolbar);
if (window.visualViewport) {
  visualViewport.addEventListener("resize", () => {
    pinToolbar();
    placePop();
  });
  visualViewport.addEventListener("scroll", () => {
    pinToolbar();
    placePop();
  });
}
viewer.addEventListener("scroll", placePop, { passive: true });
// Settings belong to the account (and come back from the server on login), so
// the next person on this browser does not inherit them. The PDF stays, but
// encrypted under this account's key.
document.querySelector(".toolbar-account")?.addEventListener("submit", () => {
  for (const key of [LANGUAGE_KEY, SOURCE_LANGUAGE_KEY, RECENT_KEY, MODE_KEY, PAGE_KEY, SCALE_KEY]) forget(key);
});
pinToolbar();

bootApp();

async function bootApp() {
  document.documentElement.classList.add("ready");
  boot.hidden = true;
  // The account's settings (languages, zoom) apply before the last PDF reopens.
  const [, unlocked] = await Promise.all([syncPrefs(), unlockFiles()]);
  if (unlocked) await restoreFile(++openId);
}

/** Lookup preferences as they are saved for the account. */
function currentPrefs() {
  return {
    language: savedLanguage(),
    source_language: savedSourceLanguage(),
    recent: savedRecent(),
    mode,
    zoom: savedScale(),
  };
}

/** Apply the account's preferences, or save this browser's if it has none. */
async function syncPrefs() {
  const prefs = await fetchPrefs();
  if (!prefs) {
    pushPrefs(currentPrefs());
    return;
  }
  if (knownLanguage(prefs.source_language)) store(SOURCE_LANGUAGE_KEY, prefs.source_language);
  if (knownLanguage(prefs.language)) store(LANGUAGE_KEY, prefs.language);
  if (Array.isArray(prefs.recent)) store(RECENT_KEY, JSON.stringify(prefs.recent.filter(knownLanguage)));
  if (prefs.mode === "translation" || prefs.mode === "definition") store(MODE_KEY, prefs.mode);
  if (typeof prefs.zoom === "number") store(SCALE_KEY, String(prefs.zoom));
  else if (prefs.zoom === null) forget(SCALE_KEY);
  renderLanguageSelect(languageFromSelect, savedSourceLanguage());
  renderLanguageSelect(languageSelect, savedLanguage());
  mode = savedMode();
  syncMode();
}

/**
 * Fingerprint the opened document, then jump to the account's saved place in
 * it, or save the current place if there is none.
 */
async function syncPlace(bytes, opened) {
  const hash = await hashBytes(bytes);
  if (!hash || pdf !== opened) return;
  docHash = hash;
  const place = await fetchPosition(hash);
  if (pdf !== opened) return;
  if (!place) {
    pushPlace();
    return;
  }
  let changed = false;
  if (typeof place.scale === "number" && place.scale >= MIN_SCALE && place.scale <= MAX_SCALE) {
    followWidth = false;
    changed = changed || scale !== place.scale;
    scale = place.scale;
  }
  if (Number.isInteger(place.page) && place.page >= 1 && place.page <= pdf.numPages && place.page !== pageNumber) {
    pageNumber = place.page;
    changed = true;
  }
  if (changed) {
    hidePop();
    rememberPage(pageNumber);
    rememberScale();
    await draw();
  }
}

function pushPlace() {
  if (docHash && pdf) pushPosition(docHash, pageNumber, followWidth ? null : scale);
}

async function openFile(file) {
  const id = ++openId;
  const namedPdf = file.name.toLowerCase().endsWith(".pdf");
  if (file.type && file.type !== "application/pdf" && !namedPdf) {
    showFileStatus("Choose a PDF file.");
    return;
  }

  showFileStatus("Opening PDF…");
  let bytes;
  let opened;
  try {
    bytes = await file.arrayBuffer();
    if (id !== openId) return;
    // A new document opens at the account's zoom (or fits the width).
    const zoom = savedScale();
    opened = await openBuffer(bytes, file.name, 1, id, zoom == null ? null : { scale: zoom });
    if (!opened) return;
    syncPlace(bytes, opened);
  } catch {
    if (id === openId) showFileStatus("The PDF could not be opened.");
    return;
  }

  // IndexedDB writes must finish in the same order as successful opens.
  const write = sessionWrite.then(() => saveFile(file.name, bytes));
  sessionWrite = write.catch(() => {});
  try {
    await write;
  } catch {
    if (pdf === opened) showFileStatus("This PDF couldn't be saved, so it won't reopen on your next visit.");
    return;
  }
  if (pdf === opened) {
    persistPlace = true;
    rememberPage(pageNumber);
  }
}

async function openBuffer(buffer, name, requestedPage, id, place = null) {
  const { openDocument, releaseDocument } = await loadPdfModule();
  if (id !== openId) return false;
  let next;
  try {
    next = await openDocument(buffer);
  } catch {
    if (id === openId) showFileStatus("This file could not be opened as a PDF.");
    return false;
  }
  if (id !== openId) {
    await next.destroy();
    return false;
  }

  const previous = pdf;
  pdf = next;
  docHash = null;
  persistPlace = false;
  const requested = Number(requestedPage);
  pageNumber =
    Number.isInteger(requested) && requested >= 1 && requested <= next.numPages ? requested : 1;
  if (place?.scale != null) {
    followWidth = false;
    scale = place.scale;
  } else {
    followWidth = true;
  }
  hidePop();
  document.title = name;
  empty.hidden = true;
  pageEl.hidden = false;
  showFileStatus("");
  try {
    await releaseDocument(previous);
  } catch {
    // The new document is already current if the previous one cannot be released.
  }
  await draw();
  return next;
}

async function restoreFile(id) {
  let saved;
  try {
    saved = await loadFile();
  } catch {
    return;
  }
  if (!saved || id !== openId) return;

  showFileStatus("Opening the last PDF…");
  try {
    const opened = await openBuffer(saved.bytes, saved.name, savedPage(), id, {
      scale: savedScale(),
    });
    if (opened && pdf === opened) {
      persistPlace = true;
      rememberPage(pageNumber);
      rememberScale();
      syncPlace(saved.bytes, opened);
    }
  } catch {
    if (id !== openId) return;
    showFileStatus("The saved PDF could not be opened.");
    const clear = sessionWrite.then(() => clearFile());
    sessionWrite = clear.catch(() => {});
  }
}

function savedPage() {
  const page = Number(stored(PAGE_KEY));
  return Number.isInteger(page) && page >= 1 ? page : 1;
}

function rememberPage(page) {
  if (persistPlace) store(PAGE_KEY, String(page));
  pushPlace();
}

function savedScale() {
  const value = Number(stored(SCALE_KEY));
  if (!Number.isFinite(value)) return null;
  const rounded = Math.round(value * 100) / 100;
  if (rounded < MIN_SCALE || rounded > MAX_SCALE) return null;
  return rounded;
}

function rememberScale() {
  pushPlace();
  if (!persistPlace || followWidth) return;
  store(SCALE_KEY, String(scale));
}

function changePage(delta) {
  if (!pdf) return;
  goToPage(pageNumber + delta);
}

function jumpToInput() {
  if (!pdf) return;
  goToPage(Number(pageInput.value));
}

function goToPage(requested) {
  if (!pdf) return;
  const page = Number(requested);
  if (!Number.isInteger(page) || page < 1 || page > pdf.numPages) {
    pageInput.value = String(pageNumber);
    return;
  }
  if (page === pageNumber) return;
  pageNumber = page;
  rememberPage(pageNumber);
  hidePop();
  draw();
}

function changeScale(delta) {
  if (!pdf) return;
  const current = Math.round(scale * 100) / 100;
  let next;
  if (delta > 0) {
    // Next 10% stop above the current value; pass through 100% when crossing it.
    next = Math.round((Math.floor(current * 10) / 10 + SCALE_STEP) * 100) / 100;
    if (current < 1 && next > 1) next = 1;
  } else {
    next = Math.round((Math.ceil(current * 10) / 10 - SCALE_STEP) * 100) / 100;
    if (current > 1 && next < 1) next = 1;
  }
  next = Math.min(MAX_SCALE, Math.max(MIN_SCALE, next));
  if (next === current) return;
  setScale(next);
}

function jumpToZoom() {
  if (!pdf) return;
  setScale(Number(zoomInput.value) / 100);
}

/** Set an absolute zoom factor (1 = 100%). Invalid values restore the control. */
function setScale(requested) {
  if (!pdf) return;
  const next = Math.round(Number(requested) * 100) / 100;
  if (!Number.isFinite(next) || next < MIN_SCALE || next > MAX_SCALE) {
    updateControls();
    return;
  }
  followWidth = false;
  if (next === Math.round(scale * 100) / 100) {
    updateControls();
    return;
  }
  scale = next;
  rememberScale();
  // The chosen zoom is also the account's default for other documents.
  store(SCALE_KEY, String(scale));
  pushPrefs(currentPrefs());
  draw();
}

async function draw() {
  const id = ++drawId;
  const doc = pdf;
  const page = pageNumber;
  updateControls();
  scanNote.hidden = true;
  scanNote.textContent = NO_TEXT;
  try {
    const { renderPage } = await loadPdfModule();
    if (id !== drawId) return;
    if (followWidth) {
      const next = await scaleForWidth(doc, page);
      if (!next || id !== drawId) return;
      scale = next;
      updateControls();
    }
    hidePop();
    const result = await renderPage(doc, page, scale, pageEl, canvas, textLayer);
    if (!result || id !== drawId) return;
    scanNote.hidden = result.hasText;
  } catch {
    if (id !== drawId) return;
    scanNote.hidden = false;
    scanNote.textContent = "This page could not be drawn.";
  }
}

async function scaleForWidth(doc, page) {
  if (!PHONE.matches) return 1;
  const style = getComputedStyle(viewer);
  const available =
    viewer.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
  const { fittedScale } = await loadPdfModule();
  const fitted = await fittedScale(doc, page, Math.max(available, 200));
  const stepped = Math.round(fitted * 100) / 100;
  return Math.min(MAX_SCALE, Math.max(MIN_SCALE, stepped));
}

function updateControls() {
  const open = Boolean(pdf);
  prevButton.disabled = !open || pageNumber <= 1;
  nextButton.disabled = !open || pageNumber >= pdf.numPages;
  zoomOutButton.disabled = !open || scale <= MIN_SCALE;
  zoomInButton.disabled = !open || scale >= MAX_SCALE;
  pageInput.disabled = !open;
  zoomInput.disabled = !open;
  pageInput.max = open ? String(pdf.numPages) : "";
  pageCount.textContent = open ? `/ ${pdf.numPages}` : "/ —";
  if (document.activeElement !== pageInput) pageInput.value = open ? String(pageNumber) : "";
  if (document.activeElement !== zoomInput) {
    zoomInput.value = open ? String(Math.round(scale * 100)) : "";
  }
}

function showFileStatus(message) {
  fileStatus.textContent = message;
  fileStatus.hidden = !message;
}

function onSelection() {
  const text = selectedText();
  const selection = text ? parseSelection(text) : null;
  if (!selection) {
    const domSelection = document.getSelection();
    const inPop =
      sticky || pop.contains(document.activeElement) || pop.contains(domSelection?.anchorNode);
    if (!inPop) hidePop();
    return;
  }

  anchorBox(); // Records lastAnchor so the popover can follow scrolling.
  const same =
    currentSelection?.query === selection.query && currentSelection?.kind === selection.kind;
  currentSelection = selection;
  showPop();
  if (!same || lookupEl.childElementCount === 0) showLookup(selection);
}

function showPop() {
  pop.hidden = false;
  placePop();
}

function hidePop() {
  if (pop.hidden && !currentSelection) return;
  pop.hidden = true;
  sticky = false;
  lastAnchor = null;
  currentSelection = null;
  lookupId += 1;
  stopPronunciation();
}

function isTap(event, start) {
  const dx = event.clientX - start.x;
  const dy = event.clientY - start.y;
  return dx * dx + dy * dy <= TAP_SLOP * TAP_SLOP;
}

function selectionCollapsed() {
  const selection = document.getSelection();
  return !selection || selection.isCollapsed;
}

function selectWordAt(x, y) {
  const hit = document.elementFromPoint(x, y);
  if (!hit || !textLayer.contains(hit)) return;
  const caret = caretAt(x, y);
  if (!caret || !textLayer.contains(caret.startContainer)) return;
  const word = wordRange(caret);
  if (!word) return;
  const selection = document.getSelection();
  if (!selection) return;
  selection.removeAllRanges();
  selection.addRange(word);
}

function caretAt(x, y) {
  if (document.caretRangeFromPoint) {
    const range = document.caretRangeFromPoint(x, y);
    if (range) return range;
  }
  if (document.caretPositionFromPoint) {
    const position = document.caretPositionFromPoint(x, y);
    if (!position) return null;
    const range = document.createRange();
    range.setStart(position.offsetNode, position.offset);
    range.collapse(true);
    return range;
  }
  return null;
}

function wordRange(caret) {
  const node = caret.startContainer;
  if (node.nodeType !== Node.TEXT_NODE) return null;
  const text = node.textContent || "";
  let index = caret.startOffset;
  if (index > 0 && (index >= text.length || !isWordChar(text[index]))) index -= 1;
  if (index < 0 || !isWordChar(text[index])) return null;
  let start = index;
  let end = index + 1;
  while (start > 0 && isWordChar(text[start - 1])) start -= 1;
  while (end < text.length && isWordChar(text[end])) end += 1;
  const range = document.createRange();
  range.setStart(node, start);
  range.setEnd(node, end);
  return range;
}

function isWordChar(char) {
  return /[\p{L}\p{M}\p{N}'’-]/u.test(char);
}

function placePop() {
  if (pop.hidden) return;
  const anchor = anchorBox();
  if (!anchor) return;

  const viewport = window.visualViewport;
  const viewLeft = viewport?.offsetLeft || 0;
  const viewTop = viewport?.offsetTop || 0;
  const viewWidth = viewport?.width || window.innerWidth;
  const viewHeight = viewport?.height || window.innerHeight;
  const minTop = Math.max(viewTop, toolbar.getBoundingClientRect().bottom) + POP_MARGIN;
  const maxBottom = viewTop + viewHeight - POP_MARGIN;
  const minLeft = viewLeft + POP_MARGIN;
  const maxRight = viewLeft + viewWidth - POP_MARGIN;

  const box = pop.getBoundingClientRect();
  const width = box.width;
  const height = box.height;
  let above = true;
  let top = anchor.top - height - POP_GAP;
  if (top < minTop) {
    above = false;
    top = anchor.bottom + POP_GAP;
  }
  const maxTop = Math.max(minTop, maxBottom - height);
  top = Math.min(Math.max(top, minTop), maxTop);

  let left = anchor.left + anchor.width / 2 - width / 2;
  const maxLeft = Math.max(minLeft, maxRight - width);
  left = Math.min(Math.max(left, minLeft), maxLeft);
  const caret = Math.min(width - 18, Math.max(18, anchor.left + anchor.width / 2 - left));

  pop.classList.toggle("above", above);
  pop.classList.toggle("below", !above);
  pop.style.setProperty("--caret", `${Math.round(caret)}px`);
  pop.style.left = `${Math.round(left)}px`;
  pop.style.top = `${Math.round(top)}px`;
}

function anchorBox() {
  const selection = document.getSelection();
  if (
    selection &&
    selection.rangeCount > 0 &&
    textLayer.contains(selection.anchorNode) &&
    textLayer.contains(selection.focusNode)
  ) {
    const rects = [...selection.getRangeAt(0).getClientRects()].filter(
      (rect) => rect.width > 0 || rect.height > 0,
    );
    if (rects.length) {
      const rect = rects[0];
      lastAnchor = {
        scrollTop: viewer.scrollTop,
        scrollLeft: viewer.scrollLeft,
        top: rect.top,
        left: rect.left,
        width: rect.width,
        height: rect.height,
      };
      return {
        top: rect.top,
        left: rect.left,
        width: rect.width,
        height: rect.height,
        bottom: rect.bottom,
        right: rect.right,
      };
    }
  }
  if (!lastAnchor) return null;
  const top = lastAnchor.top - (viewer.scrollTop - lastAnchor.scrollTop);
  const left = lastAnchor.left - (viewer.scrollLeft - lastAnchor.scrollLeft);
  return {
    top,
    left,
    width: lastAnchor.width,
    height: lastAnchor.height,
    bottom: top + lastAnchor.height,
    right: left + lastAnchor.width,
  };
}

function pinToolbar() {
  const viewport = window.visualViewport;
  if (!PHONE.matches || !viewport) {
    toolbar.style.transform = "";
    toolbar.style.width = "";
    return;
  }
  const scale = viewport.scale || 1;
  toolbar.style.width = `${viewport.width * scale}px`;
  toolbar.style.transform = `translate(${viewport.offsetLeft}px, ${viewport.offsetTop}px) scale(${1 / scale})`;
}

function knownLanguage(code) {
  return LANGUAGES.some((language) => language.code === code);
}

function savedLanguage() {
  const code = stored(LANGUAGE_KEY);
  return knownLanguage(code) ? code : languageByCode(DEFAULT_LANGUAGE).code;
}

function savedSourceLanguage() {
  const code = stored(SOURCE_LANGUAGE_KEY);
  return knownLanguage(code) ? code : languageByCode(DEFAULT_SOURCE_LANGUAGE).code;
}

function savedRecent() {
  try {
    const parsed = JSON.parse(stored(RECENT_KEY) || "[]");
    return Array.isArray(parsed) ? parsed.filter(knownLanguage) : [];
  } catch {
    return [];
  }
}

function rememberLanguage(code) {
  const next = [code, ...savedRecent().filter((item) => item !== code)].slice(0, RECENT_LIMIT + 1);
  store(RECENT_KEY, JSON.stringify(next));
}

function renderLanguageSelect(select, selected) {
  const fallback =
    select === languageFromSelect ? DEFAULT_SOURCE_LANGUAGE : DEFAULT_LANGUAGE;
  const recent = savedRecent().filter((code) => code !== selected).slice(0, RECENT_LIMIT);
  const pinned = new Set(recent);
  select.replaceChildren();
  for (const code of recent) appendLanguage(select, code);
  for (const language of LANGUAGES) {
    if (pinned.has(language.code)) continue;
    appendLanguage(select, language.code);
  }
  select.value = knownLanguage(selected) ? selected : languageByCode(fallback).code;
  fitLanguageSelect(select);
}

function appendLanguage(select, code) {
  const language = languageByCode(code);
  if (!language) return;
  const option = el("option", null, language.title);
  option.value = language.code;
  if (language.rtl) option.setAttribute("data-rtl", "");
  select.append(option);
}

/** Size the closed select to its selected label; leave the open list native. */
function fitLanguageSelect(select) {
  const label = select.selectedOptions[0]?.textContent?.trim() || "";
  const probe = document.createElement("span");
  const style = getComputedStyle(select);
  probe.textContent = label;
  probe.style.cssText = [
    "position:absolute",
    "visibility:hidden",
    "white-space:nowrap",
    `font:${style.font}`,
    `font-weight:${style.fontWeight}`,
    `letter-spacing:${style.letterSpacing}`,
    "padding:0 0.6rem",
  ].join(";");
  document.body.append(probe);
  select.style.width = `${Math.ceil(probe.getBoundingClientRect().width) + 2}px`;
  probe.remove();
}

function savedMode() {
  return stored(MODE_KEY) === "definition" ? "definition" : "translation";
}

function setMode(next) {
  if (mode === next) return;
  mode = next;
  store(MODE_KEY, mode);
  pushPrefs(currentPrefs());
  syncMode();
  if (currentSelection) showLookup(currentSelection);
}

function syncMode() {
  modeTranslate.setAttribute("aria-pressed", String(mode === "translation"));
  modeDefine.setAttribute("aria-pressed", String(mode === "definition"));
  lookupLangs.hidden = mode !== "translation";
}

async function showLookup(selection) {
  const id = ++lookupId;
  const code = languageSelect.value;
  const from = languageFromSelect.value;
  renderLoading(selection.query);
  const result = await lookup(selection, code, mode, from);
  if (id !== lookupId) return;
  renderResult(result);
}

function selectedText() {
  const selection = document.getSelection();
  if (!selection || selection.isCollapsed || selection.rangeCount === 0) return "";
  if (!textLayer.contains(selection.anchorNode) || !textLayer.contains(selection.focusNode)) {
    return "";
  }
  return selection.toString();
}

function renderLoading(query) {
  stopPronunciation();
  lookupEl.replaceChildren(el("p", "hint", `Looking up “${query}”…`));
  placePop();
}

function renderResult(result) {
  stopPronunciation();
  lookupEl.replaceChildren();
  if (result.mode === "definition") lookupEl.append(definitionSection(result));
  else lookupEl.append(translationSection(result.translation));
  placePop();
}

function definitionSection(result) {
  const section = el("section", "lang english");
  const head = el("header", "word-head");
  head.append(el("h1", null, result.query));
  if (result.english.status === "ok" && result.english.audio) {
    head.append(playButton(result.english.audio));
  }
  section.append(head);

  const english = result.english;
  if (english.status === "ok" && english.phonetic) {
    section.append(el("p", "phonetic", english.phonetic));
  }
  if (english.status === "phrase") {
    section.append(el("p", "message", "Definitions are for single words."));
    return section;
  }
  if (english.status === "missing") {
    section.append(el("p", "message", "No English definition found."));
    return section;
  }
  if (english.status !== "ok") {
    section.append(el("p", "message", "The English definition could not be loaded."));
    return section;
  }

  for (const meaning of english.meanings) {
    const block = el("article", "meaning");
    if (meaning.partOfSpeech) block.append(el("p", "pos", meaning.partOfSpeech));
    const list = el("ol", "definitions");
    for (const item of meaning.definitions) {
      const entry = el("li");
      entry.append(el("p", null, item.definition));
      if (item.example) entry.append(el("p", "example", item.example));
      list.append(entry);
    }
    block.append(list);
    section.append(block);
  }
  return section;
}

function translationSection(translation) {
  const section = el("section", "lang");
  const result = translation.result;

  if (result.status === "missing") {
    section.append(el("p", "message", `No ${translation.title} equivalent found.`));
    return section;
  }
  if (result.status !== "ok") {
    section.append(el("p", "message", `The ${translation.title} equivalent could not be loaded.`));
    return section;
  }

  const list = el("ul", "equivalents");
  list.lang = translation.code;
  if (translation.rtl) list.dir = "rtl";
  for (const word of result.translations) list.append(el("li", null, word));
  section.append(list);
  return section;
}

function playButton(url) {
  const button = el("button", "play", "Play");
  button.type = "button";
  button.setAttribute("aria-label", "Play pronunciation");
  button.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    sticky = true;
  });
  button.addEventListener("pointerup", (event) => {
    if (!releasedOn(button, event)) return;
    togglePronunciation(url, button);
  });
  return button;
}

function releasedOn(node, event) {
  const box = node.getBoundingClientRect();
  return event.clientX >= box.left && event.clientX <= box.right && event.clientY >= box.top && event.clientY <= box.bottom;
}

function togglePronunciation(url, button) {
  if (pronunciation?.button === button) {
    stopPronunciation();
    return;
  }
  stopPronunciation();
  const audio = new Audio(url);
  pronunciation = { audio, button };
  setPlaying(button, true);
  audio.addEventListener("ended", () => {
    if (pronunciation?.audio !== audio) return;
    pronunciation = null;
    setPlaying(button, false);
  });
  audio.play().catch(() => {
    if (pronunciation?.audio !== audio) return;
    pronunciation = null;
    setPlaying(button, false);
  });
}

function stopPronunciation() {
  if (!pronunciation) return;
  pronunciation.audio.pause();
  setPlaying(pronunciation.button, false);
  pronunciation = null;
}

function setPlaying(button, playing) {
  button.textContent = playing ? "Stop" : "Play";
  button.setAttribute("aria-label", playing ? "Stop pronunciation" : "Play pronunciation");
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null) node.textContent = text;
  return node;
}

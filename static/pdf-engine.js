// PDF.js wrapper: opens documents and renders one page to a canvas plus a
// selectable text layer. Stale renders are cancelled by a generation counter.
import {
  getDocument,
  GlobalWorkerOptions,
  PixelsPerInch,
  TextLayer,
} from "/static/vendor/pdfjs/pdf.min.mjs?v=6.4.299-legacy";

// Query busts browsers that cached the modern build under max-age from an earlier deploy.
GlobalWorkerOptions.workerSrc = "/static/vendor/pdfjs/pdf.worker.min.mjs?v=6.4.299-legacy";

const MAX_CANVAS_DIM = 4096;
const MAX_CANVAS_AREA = 16777216;
const MAX_CANVAS_RATIO = 2;

let generation = 0;
let renderTask = null;
let textLayer = null;

export async function fittedScale(pdf, pageNumber, maxWidth) {
  const page = await pdf.getPage(pageNumber);
  const width = page.getViewport({ scale: PixelsPerInch.PDF_TO_CSS_UNITS }).width;
  if (!width) return 1;
  return maxWidth / width;
}

export function openDocument(data) {
  // Always copy: `new Uint8Array(arrayBuffer)` is a view, and PDF.js may
  // transfer that buffer to the worker, which would detach the caller's bytes.
  const view = data instanceof Uint8Array ? data : new Uint8Array(data);
  const bytes = new Uint8Array(view);
  const task = getDocument({ data: bytes });
  return task.promise.catch(async (error) => {
    await task.destroy().catch(() => {});
    throw error;
  });
}

export async function renderPage(pdf, pageNumber, scale, pageEl, canvas, textLayerEl) {
  const id = ++generation;
  cancelRender();

  const page = await pdf.getPage(pageNumber);
  if (id !== generation) return null;

  const viewport = page.getViewport({
    scale: scale * PixelsPerInch.PDF_TO_CSS_UNITS,
  });
  const bitmap = bitmapSize(viewport.width, viewport.height);
  const context = canvas.getContext("2d", { alpha: false });

  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  canvas.style.width = `${viewport.width}px`;
  canvas.style.height = `${viewport.height}px`;

  pageEl.style.width = `${viewport.width}px`;
  pageEl.style.height = `${viewport.height}px`;
  pageEl.style.setProperty("--scale-factor", String(viewport.scale));

  textLayerEl.replaceChildren();

  const task = page.render({
    canvasContext: context,
    canvas,
    viewport,
    transform: bitmap.ratio === 1 ? null : [bitmap.ratio, 0, 0, bitmap.ratio, 0, 0],
  });
  renderTask = task;

  try {
    // Text content after paint keeps the layer in lockstep with the canvas.
    const textContent = await page.getTextContent();
    await task.promise;
    if (id !== generation) return null;

    const layer = new TextLayer({
      textContentSource: textContent,
      container: textLayerEl,
      viewport,
    });
    textLayer = layer;
    await layer.render();
    if (id !== generation) return null;
    const end = document.createElement("div");
    end.className = "endOfContent";
    textLayerEl.append(end);

    const hasText = textContent.items.some((item) => item.str && item.str.trim());
    return { hasText };
  } catch (error) {
    if (isCancelled(error) || id !== generation) return null;
    throw error;
  } finally {
    if (id === generation) {
      renderTask = null;
      textLayer = null;
    }
  }
}

export async function releaseDocument(doc) {
  cancelRender();
  // cleanup frees page resources without tearing down the shared worker mid-draw.
  await doc?.cleanup?.();
}

function cancelRender() {
  renderTask?.cancel();
  textLayer?.cancel();
  renderTask = null;
  textLayer = null;
}

function isCancelled(error) {
  const name = error?.name;
  return name === "RenderingCancelledException" || name === "AbortException";
}

function bitmapSize(cssWidth, cssHeight) {
  const width = Math.max(cssWidth, 1);
  const height = Math.max(cssHeight, 1);
  const ratio = Math.min(
    window.devicePixelRatio || 1,
    MAX_CANVAS_RATIO,
    MAX_CANVAS_DIM / width,
    MAX_CANVAS_DIM / height,
    Math.sqrt(MAX_CANVAS_AREA / (width * height)),
  );
  return {
    ratio,
    width: Math.max(1, Math.floor(width * ratio)),
    height: Math.max(1, Math.floor(height * ratio)),
  };
}

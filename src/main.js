import './styles/main.css';
import { ENTITY_TYPES, SANITIZATION_MODES } from './engine/constants.js';
import { analyzeText, redactTextAnalysis, analyzeCSV, redactCSVAnalysis } from './engine/pipeline.js';
import { Pseudonymizer } from './engine/sanitizers/pseudonymizer.js';
import { SYNTHETIC_INCIDENT_SAMPLE, SYNTHETIC_CSV_SAMPLE } from './samples/cyberIncident.js';

// Application State
const state = {
  mode: SANITIZATION_MODES.FULL_MASK,
  enabledTypes: new Set(Object.values(ENTITY_TYPES)),
  pseudonymizer: new Pseudonymizer(),
  currentFormat: 'text', // 'text' | 'csv'
  fileName: 'sanitized_document.txt',
  lastResult: null,
  activeView: 'editor', // 'editor' | 'inspector'
  // Cached detection/parse state to avoid re-running detectors on mode/filter changes
  cachedContent: null,
  cachedFormat: null,
  cachedAnalysis: null,
  // Dirty flags for lazy rendering of hidden views
  highlightsDirty: false,
  inspectorDirty: false,
};

// DOM Elements
const inputEditor = document.getElementById('inputEditor');
const outputView = document.getElementById('outputView');
const highlightOverlay = document.getElementById('highlightOverlay');
const inspectorView = document.getElementById('inspectorView');
const viewEditorBtn = document.getElementById('viewEditorBtn');
const viewInspectorBtn = document.getElementById('viewInspectorBtn');

const totalEntitiesCount = document.getElementById('totalEntitiesCount');
const cardCount = document.getElementById('cardCount');
const aadhaarCount = document.getElementById('aadhaarCount');
const panCount = document.getElementById('panCount');
const emailCount = document.getElementById('emailCount');
const phoneCount = document.getElementById('phoneCount');
const ipCount = document.getElementById('ipCount');

const fileInput = document.getElementById('fileInput');
const toastEl = document.getElementById('toast');
const dropzoneOverlay = document.getElementById('dropzoneOverlay');

/**
 * Executes sanitization on current input and updates HUD & visible views.
 * Reuses cached detection/CSV analysis when input content and format are unchanged.
 * @param {object} [opts]
 * @param {boolean} [opts.detectionsChanged=true] - False when only redaction mode changed
 */
function runSanitization({ detectionsChanged = true } = {}) {
  const content = inputEditor.value;

  if (!content) {
    state.cachedContent = null;
    state.cachedFormat = null;
    state.cachedAnalysis = null;
    state.lastResult = null;
    state.highlightsDirty = false;
    state.inspectorDirty = false;
    outputView.value = '';
    if (highlightOverlay) highlightOverlay.innerHTML = '';
    if (inspectorView) inspectorView.innerHTML = '<span style="color: var(--text-dim);">No document loaded.</span>';
    updateCounters({
      totalEntities: 0,
      counts: Object.values(ENTITY_TYPES).reduce((a, t) => ({ ...a, [t]: 0 }), {}),
    });
    return;
  }

  const isCacheValid =
    state.cachedAnalysis !== null &&
    state.cachedContent === content &&
    state.cachedFormat === state.currentFormat;

  if (!isCacheValid) {
    state.cachedContent = content;
    state.cachedFormat = state.currentFormat;
    state.cachedAnalysis =
      state.currentFormat === 'csv' ? analyzeCSV(content) : analyzeText(content);
  }

  const options = {
    mode: state.mode,
    enabledTypes: state.enabledTypes,
    pseudonymizer: state.pseudonymizer,
  };

  const result =
    state.currentFormat === 'csv'
      ? redactCSVAnalysis(state.cachedAnalysis, options)
      : redactTextAnalysis(state.cachedAnalysis, options);

  state.lastResult = result;
  outputView.value = result.sanitized;
  updateCounters(result);

  if (detectionsChanged || !isCacheValid) {
    if (state.activeView === 'editor') {
      renderHighlights(content, result.detections);
      state.highlightsDirty = false;
      state.inspectorDirty = true;
    } else {
      renderInspector(content, result.detections);
      state.inspectorDirty = false;
      state.highlightsDirty = true;
    }
  }
}

const HTML_ESCAPE_MAP = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#039;',
};

/**
 * Escapes HTML characters in a single pass for safe highlight rendering.
 * @param {string} str
 * @returns {string}
 */
function escapeHTML(str) {
  return str.replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
}

/** Maximum annotated DOM nodes rendered in highlight/inspector views to keep large docs responsive. */
const MAX_HIGHLIGHT_DETECTIONS = 5000;

/**
 * Builds an HTML string with detected PII spans wrapped in the given tag/class format.
 * All text is HTML-escaped to prevent XSS from user-provided document content.
 * @param {string} text - Original document text
 * @param {Array} detections - Sorted detection objects with start/end/type/value
 * @param {function} wrapFn - (escapedValue, detection) => HTML string for each detection
 * @returns {string} Safe HTML
 */
function buildAnnotatedHTML(text, detections, wrapFn) {
  if (!detections || detections.length === 0) return escapeHTML(text);

  const parts = [];
  let cursor = 0;
  const limit = Math.min(detections.length, MAX_HIGHLIGHT_DETECTIONS);

  for (let i = 0; i < limit; i++) {
    const d = detections[i];
    if (d.start > cursor) {
      parts.push(escapeHTML(text.slice(cursor, d.start)));
    }
    parts.push(wrapFn(escapeHTML(d.value), d));
    cursor = d.end;
  }

  if (cursor < text.length) {
    parts.push(escapeHTML(text.slice(cursor)));
  }
  return parts.join('');
}

/**
 * Renders glowing backdrop highlight boxes behind the textarea.
 * Text inside this overlay is 100% transparent and has 0 padding/border
 * to prevent any geometry shifts or text collisions.
 */
function renderHighlights(text, detections) {
  if (!highlightOverlay) return;
  highlightOverlay.innerHTML = buildAnnotatedHTML(text, detections, (escaped, d) => {
    const tagClass = `pii-tag pii-tag-${d.type.toLowerCase()}`;
    return `<mark class="${tagClass}">${escaped}</mark>`;
  });
}

/**
 * Renders the dedicated interactive Entity Inspector view.
 */
function renderInspector(text, detections) {
  if (!inspectorView) return;
  inspectorView.innerHTML = buildAnnotatedHTML(text, detections, (escaped, d) => {
    const badgeClass = `inspector-badge inspector-badge-${d.type.toLowerCase()}`;
    return `<span class="${badgeClass}"><span class="inspector-type">${d.type}</span> ${escaped}</span>`;
  });
}

/**
 * Updates telemetry entity counter displays.
 */
function updateCounters(result) {
  if (totalEntitiesCount) totalEntitiesCount.textContent = result.totalEntities || 0;
  if (cardCount) cardCount.textContent = result.counts[ENTITY_TYPES.CREDIT_CARD] || 0;
  if (aadhaarCount) aadhaarCount.textContent = result.counts[ENTITY_TYPES.AADHAAR] || 0;
  if (panCount) panCount.textContent = result.counts[ENTITY_TYPES.PAN] || 0;
  if (emailCount) emailCount.textContent = result.counts[ENTITY_TYPES.EMAIL] || 0;
  if (phoneCount) phoneCount.textContent = result.counts[ENTITY_TYPES.PHONE] || 0;
  if (ipCount) ipCount.textContent = result.counts[ENTITY_TYPES.IP_ADDRESS] || 0;
}

let toastTimer = null;

/**
 * Displays a temporary toast notification.
 * @param {string} message
 */
function showToast(message) {
  if (!toastEl) return;
  if (toastTimer) clearTimeout(toastTimer);
  toastEl.textContent = message;
  toastEl.classList.add('show');
  toastTimer = setTimeout(() => {
    toastEl.classList.remove('show');
    toastTimer = null;
  }, 2500);
}

// Ingestion View Toggle (Editor vs Inspector) with lazy rendering of hidden view
if (viewEditorBtn && viewInspectorBtn) {
  viewEditorBtn.addEventListener('click', () => {
    state.activeView = 'editor';
    viewEditorBtn.classList.add('active');
    viewEditorBtn.setAttribute('aria-pressed', 'true');
    viewInspectorBtn.classList.remove('active');
    viewInspectorBtn.setAttribute('aria-pressed', 'false');
    inputEditor.style.display = 'block';
    highlightOverlay.style.display = 'block';
    inspectorView.style.display = 'none';
    if (state.highlightsDirty && state.lastResult) {
      renderHighlights(inputEditor.value, state.lastResult.detections);
      state.highlightsDirty = false;
    }
  });

  viewInspectorBtn.addEventListener('click', () => {
    state.activeView = 'inspector';
    viewInspectorBtn.classList.add('active');
    viewInspectorBtn.setAttribute('aria-pressed', 'true');
    viewEditorBtn.classList.remove('active');
    viewEditorBtn.setAttribute('aria-pressed', 'false');
    inputEditor.style.display = 'none';
    highlightOverlay.style.display = 'none';
    inspectorView.style.display = 'block';
    if (state.inspectorDirty && state.lastResult) {
      renderInspector(inputEditor.value, state.lastResult.detections);
      state.inspectorDirty = false;
    }
  });
}

// Mode Selection Event Listeners (detections unchanged, skip overlay/inspector re-render)
const modeButtons = document.querySelectorAll('.mode-btn');
modeButtons.forEach((btn) => {
  btn.addEventListener('click', () => {
    modeButtons.forEach((b) => {
      b.classList.remove('active');
      b.setAttribute('aria-pressed', 'false');
    });
    btn.classList.add('active');
    btn.setAttribute('aria-pressed', 'true');
    state.mode = btn.getAttribute('data-mode');
    runSanitization({ detectionsChanged: false });
  });
});

// Category Filter Chip Listeners (reuses cached detections, skips regex/CSV re-parsing)
document.querySelectorAll('.filter-chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    const type = chip.getAttribute('data-type');
    if (state.enabledTypes.has(type)) {
      state.enabledTypes.delete(type);
      chip.classList.remove('active');
      chip.setAttribute('aria-pressed', 'false');
    } else {
      state.enabledTypes.add(type);
      chip.classList.add('active');
      chip.setAttribute('aria-pressed', 'true');
    }
    runSanitization({ detectionsChanged: true });
  });
});

// Input Editor Event Listeners (debounced slightly to coalesce rapid keystrokes on large docs)
let inputDebounceTimer = null;
if (inputEditor) {
  inputEditor.addEventListener('input', () => {
    if (inputDebounceTimer) clearTimeout(inputDebounceTimer);
    inputDebounceTimer = setTimeout(() => {
      inputDebounceTimer = null;
      runSanitization();
    }, 50);
  });

  // Synchronized scrolling across editor, overlay, and output
  inputEditor.addEventListener('scroll', () => {
    if (highlightOverlay) {
      highlightOverlay.scrollTop = inputEditor.scrollTop;
      highlightOverlay.scrollLeft = inputEditor.scrollLeft;
    }
    if (outputView) {
      outputView.scrollTop = inputEditor.scrollTop;
    }
  });
}

if (inspectorView) {
  inspectorView.addEventListener('scroll', () => {
    if (outputView) outputView.scrollTop = inspectorView.scrollTop;
  });
}

if (outputView) {
  outputView.addEventListener('scroll', () => {
    if (state.activeView === 'editor' && inputEditor) {
      inputEditor.scrollTop = outputView.scrollTop;
    } else if (state.activeView === 'inspector' && inspectorView) {
      inspectorView.scrollTop = outputView.scrollTop;
    }
  });
}

// Action: Load Synthetic Incident Sample
const loadSampleBtn = document.getElementById('loadSampleBtn');
if (loadSampleBtn) {
  loadSampleBtn.addEventListener('click', () => {
    state.currentFormat = 'text';
    state.fileName = 'incident_investigation_sanitized.txt';
    state.pseudonymizer.reset();
    inputEditor.value = SYNTHETIC_INCIDENT_SAMPLE;
    runSanitization();
    showToast('Loaded Synthetic Incident Sample');
  });
}

// Action: Load Synthetic CSV Sample
const loadCsvBtn = document.getElementById('loadCsvBtn');
if (loadCsvBtn) {
  loadCsvBtn.addEventListener('click', () => {
    state.currentFormat = 'csv';
    state.fileName = 'customer_data_sanitized.csv';
    state.pseudonymizer.reset();
    inputEditor.value = SYNTHETIC_CSV_SAMPLE;
    runSanitization();
    showToast('Loaded Synthetic CSV Dataset');
  });
}

// Action: Copy Sanitized Text
const copyBtn = document.getElementById('copyBtn');
if (copyBtn) {
  copyBtn.addEventListener('click', async () => {
    if (!outputView || !outputView.value) return;
    try {
      await navigator.clipboard.writeText(outputView.value);
      showToast('Sanitized output copied to clipboard');
    } catch {
      showToast('Clipboard copy failed');
    }
  });
}

// Action: Download Sanitized File
const downloadBtn = document.getElementById('downloadBtn');
if (downloadBtn) {
  downloadBtn.addEventListener('click', () => {
    if (!outputView || !outputView.value) return;

    const mime = state.currentFormat === 'csv' ? 'text/csv;charset=utf-8;' : 'text/plain;charset=utf-8;';
    const blob = new Blob([outputView.value], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = state.fileName;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    showToast(`Downloaded: ${state.fileName}`);
  });
}

// Action: Clear Editor
const clearBtn = document.getElementById('clearBtn');
if (clearBtn) {
  clearBtn.addEventListener('click', () => {
    inputEditor.value = '';
    state.pseudonymizer.reset();
    runSanitization();
    showToast('Workspace cleared');
  });
}

// Action: File Upload Trigger
const uploadBtn = document.getElementById('uploadBtn');
if (uploadBtn && fileInput) {
  uploadBtn.addEventListener('click', () => {
    fileInput.click();
  });

  fileInput.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (!file) return;

    handleIncomingFile(file);
    fileInput.value = '';
  });
}

/** Maximum file size for in-browser processing (10 MB). */
const MAX_FILE_SIZE_BYTES = 10 * 1024 * 1024;

/** Allowed file extensions for upload. */
const ALLOWED_EXTENSIONS = ['.txt', '.csv'];

/**
 * Processes an uploaded or dropped file completely in-browser via FileReader.
 * Validates file type and size before reading to prevent browser freezes.
 * @param {File} file
 */
function handleIncomingFile(file) {
  // Validate file extension (handle filenames without a dot safely)
  const dotIdx = file.name.lastIndexOf('.');
  const ext = dotIdx !== -1 ? file.name.slice(dotIdx).toLowerCase() : '';
  if (!ALLOWED_EXTENSIONS.includes(ext)) {
    showToast('Unsupported file type. Please use .txt or .csv files.');
    return;
  }

  // Validate file size to prevent browser freezing on very large files
  if (file.size > MAX_FILE_SIZE_BYTES) {
    showToast('File exceeds 10 MB limit. Please use a smaller file.');
    return;
  }

  const isCSV = ext === '.csv';
  state.currentFormat = isCSV ? 'csv' : 'text';
  state.fileName = file.name.replace(/\.[^/.]+$/, '') + '_sanitized.' + (isCSV ? 'csv' : 'txt');
  state.pseudonymizer.reset();

  const reader = new FileReader();
  reader.onerror = () => {
    showToast('Failed to read file. Please try again.');
  };
  reader.onload = (event) => {
    inputEditor.value = event.target?.result || '';
    runSanitization();
    showToast(`Loaded ${file.name} (Local Processing)`);
  };
  reader.readAsText(file);
}

// Drag & Drop File Handling
window.addEventListener('dragover', (e) => {
  e.preventDefault();
  if (dropzoneOverlay) dropzoneOverlay.classList.add('active');
});

window.addEventListener('dragleave', (e) => {
  if (e.relatedTarget === null && dropzoneOverlay) {
    dropzoneOverlay.classList.remove('active');
  }
});

window.addEventListener('drop', (e) => {
  e.preventDefault();
  if (dropzoneOverlay) dropzoneOverlay.classList.remove('active');
  const file = e.dataTransfer?.files?.[0];
  if (file) {
    handleIncomingFile(file);
  }
});

// Load default sample on initial startup
window.addEventListener('DOMContentLoaded', () => {
  if (inputEditor && !inputEditor.value) {
    inputEditor.value = SYNTHETIC_INCIDENT_SAMPLE;
    runSanitization();
  }
});

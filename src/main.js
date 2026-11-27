import './styles/main.css';
import { ENTITY_TYPES, SANITIZATION_MODES } from './engine/constants.js';
import { sanitizeText, sanitizeCSV } from './engine/pipeline.js';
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
 * Executes sanitization on current input and updates HUD & views.
 */
function runSanitization() {
  const content = inputEditor.value;

  if (!content) {
    outputView.value = '';
    highlightOverlay.innerHTML = '';
    if (inspectorView) inspectorView.innerHTML = '<span style="color: var(--text-dim);">No document loaded.</span>';
    updateCounters({
      totalEntities: 0,
      counts: Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {}),
    });
    return;
  }

  let result;
  if (state.currentFormat === 'csv') {
    result = sanitizeCSV(content, {
      mode: state.mode,
      enabledTypes: state.enabledTypes,
      pseudonymizer: state.pseudonymizer,
    });
    renderHighlights(content, result.detections);
    renderInspector(content, result.detections);
  } else {
    result = sanitizeText(content, {
      mode: state.mode,
      enabledTypes: state.enabledTypes,
      pseudonymizer: state.pseudonymizer,
    });
    renderHighlights(content, result.detections);
    renderInspector(content, result.detections);
  }

  state.lastResult = result;
  outputView.value = result.sanitized;
  updateCounters(result);
}

/**
 * Escapes HTML characters for safe highlight rendering.
 * @param {string} str
 * @returns {string}
 */
function escapeHTML(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}

/**
 * Renders glowing backdrop highlight boxes behind the textarea.
 * Text inside this overlay is 100% transparent and has 0 padding/border
 * to prevent any geometry shifts or text collisions.
 */
function renderHighlights(text, detections) {
  if (!highlightOverlay) return;

  if (!detections || detections.length === 0) {
    highlightOverlay.innerHTML = escapeHTML(text);
    return;
  }

  let html = '';
  let cursor = 0;

  for (const d of detections) {
    html += escapeHTML(text.slice(cursor, d.start));
    const tagClass = `pii-tag pii-tag-${d.type.toLowerCase()}`;
    const escapedValue = escapeHTML(d.value);
    html += `<mark class="${tagClass}">${escapedValue}</mark>`;
    cursor = d.end;
  }

  html += escapeHTML(text.slice(cursor));
  highlightOverlay.innerHTML = html;
}

/**
 * Renders the dedicated interactive Entity Inspector view.
 */
function renderInspector(text, detections) {
  if (!inspectorView) return;

  if (!detections || detections.length === 0) {
    inspectorView.innerHTML = escapeHTML(text);
    return;
  }

  let html = '';
  let cursor = 0;

  for (const d of detections) {
    html += escapeHTML(text.slice(cursor, d.start));
    const badgeClass = `inspector-badge inspector-badge-${d.type.toLowerCase()}`;
    const escapedValue = escapeHTML(d.value);
    html += `<span class="${badgeClass}"><span class="inspector-type">${d.type}</span> ${escapedValue}</span>`;
    cursor = d.end;
  }

  html += escapeHTML(text.slice(cursor));
  inspectorView.innerHTML = html;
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

/**
 * Displays a temporary toast notification.
 * @param {string} message
 */
function showToast(message) {
  if (!toastEl) return;
  toastEl.textContent = message;
  toastEl.classList.add('show');
  setTimeout(() => {
    toastEl.classList.remove('show');
  }, 2500);
}

// Ingestion View Toggle (Editor vs Inspector)
if (viewEditorBtn && viewInspectorBtn) {
  viewEditorBtn.addEventListener('click', () => {
    state.activeView = 'editor';
    viewEditorBtn.classList.add('active');
    viewInspectorBtn.classList.remove('active');
    inputEditor.style.display = 'block';
    highlightOverlay.style.display = 'block';
    inspectorView.style.display = 'none';
  });

  viewInspectorBtn.addEventListener('click', () => {
    state.activeView = 'inspector';
    viewInspectorBtn.classList.add('active');
    viewEditorBtn.classList.remove('active');
    inputEditor.style.display = 'none';
    highlightOverlay.style.display = 'none';
    inspectorView.style.display = 'block';
  });
}

// Mode Selection Event Listeners
document.querySelectorAll('.mode-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.mode-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.mode = btn.getAttribute('data-mode');
    runSanitization();
  });
});

// Category Filter Chip Listeners
document.querySelectorAll('.filter-chip').forEach((chip) => {
  chip.addEventListener('click', () => {
    const type = chip.getAttribute('data-type');
    if (state.enabledTypes.has(type)) {
      state.enabledTypes.delete(type);
      chip.classList.remove('active');
    } else {
      state.enabledTypes.add(type);
      chip.classList.add('active');
    }
    runSanitization();
  });
});

// Input Editor Event Listeners
if (inputEditor) {
  inputEditor.addEventListener('input', () => {
    runSanitization();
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

/**
 * Processes an uploaded or dropped file completely in-browser via FileReader.
 * @param {File} file
 */
function handleIncomingFile(file) {
  const isCSV = file.name.endsWith('.csv');
  state.currentFormat = isCSV ? 'csv' : 'text';
  state.fileName = file.name.replace(/\.[^/.]+$/, '') + '_sanitized.' + (isCSV ? 'csv' : 'txt');
  state.pseudonymizer.reset();

  const reader = new FileReader();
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

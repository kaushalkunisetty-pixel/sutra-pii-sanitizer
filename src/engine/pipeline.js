import { ENTITY_TYPES, SANITIZATION_MODES } from './constants.js';
import { detectAllEntities } from './detectors/index.js';
import { applyFullMask } from './sanitizers/fullMask.js';
import { applyPartialMask } from './sanitizers/partialMask.js';
import { Pseudonymizer } from './sanitizers/pseudonymizer.js';
import { parseCSVWithPositions, serializeCSV } from './parsers/csvParser.js';

/** Returns a zero-initialised counts object for all entity types. */
function emptyCountsMap() {
  return Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {});
}

/**
 * Counts occurrences of double-quote characters in str[from..to) without allocating slices or arrays.
 * @param {string} str
 * @param {number} from
 * @param {number} to
 * @returns {number}
 */
function countQuotes(str, from, to) {
  let count = 0;
  let pos = str.indexOf('"', from);
  while (pos !== -1 && pos < to) {
    count++;
    pos = str.indexOf('"', pos + 1);
  }
  return count;
}

/**
 * Builds a sanitized string by replacing active detection spans according to the selected mode.
 * @param {string} text
 * @param {Array} activeDetections
 * @param {string} mode
 * @param {Pseudonymizer} pseudonymizer
 * @returns {string}
 */
function buildSanitizedText(text, activeDetections, mode, pseudonymizer) {
  if (activeDetections.length === 0) return text;

  const parts = [];
  let cursor = 0;

  for (const entity of activeDetections) {
    if (entity.start > cursor) {
      parts.push(text.slice(cursor, entity.start));
    }

    if (mode === SANITIZATION_MODES.PARTIAL_MASK) {
      parts.push(applyPartialMask(entity));
    } else if (mode === SANITIZATION_MODES.PSEUDONYMIZE) {
      parts.push(pseudonymizer.getPseudonym(entity));
    } else {
      parts.push(applyFullMask(entity));
    }

    cursor = entity.end;
  }

  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }

  return parts.join('');
}

/**
 * Runs PII detection once on plain text and returns reusable analysis data.
 * @param {string} text
 * @returns {{ original: string, allDetections: Array }}
 */
export function analyzeText(text) {
  if (!text || typeof text !== 'string') {
    return { original: '', allDetections: [] };
  }
  return {
    original: text,
    allDetections: detectAllEntities(text),
  };
}

/**
 * Applies filtering and redaction to a pre-analyzed text result without re-running detectors.
 * @param {{ original: string, allDetections: Array }} analysis
 * @param {object} [options]
 * @returns {{
 *   original: string,
 *   sanitized: string,
 *   detections: Array<{type: string, value: string, start: number, end: number, normalized: string}>,
 *   counts: Record<string, number>,
 *   totalEntities: number,
 *   mode: string
 * }}
 */
export function redactTextAnalysis(analysis, options = {}) {
  const {
    mode = SANITIZATION_MODES.FULL_MASK,
    enabledTypes = new Set(Object.values(ENTITY_TYPES)),
    pseudonymizer = new Pseudonymizer(),
  } = options;

  const { original, allDetections } = analysis;
  const counts = emptyCountsMap();

  if (!original) {
    return {
      original: '',
      sanitized: '',
      detections: [],
      counts,
      totalEntities: 0,
      mode,
    };
  }

  const activeDetections = enabledTypes.size === Object.keys(ENTITY_TYPES).length
    ? allDetections
    : allDetections.filter((d) => enabledTypes.has(d.type));

  for (const detection of activeDetections) {
    counts[detection.type] = (counts[detection.type] || 0) + 1;
  }

  const sanitized = buildSanitizedText(original, activeDetections, mode, pseudonymizer);

  return {
    original,
    sanitized,
    detections: activeDetections,
    counts,
    totalEntities: activeDetections.length,
    mode,
  };
}

/**
 * Sanitizes a single plain text string.
 * @param {string} text - Input text
 * @param {object} options
 * @param {string} [options.mode=SANITIZATION_MODES.FULL_MASK] - Redaction mode
 * @param {Set<string>} [options.enabledTypes] - Set of entity types to redact
 * @param {Pseudonymizer} [options.pseudonymizer] - Reusable pseudonymizer instance
 * @returns {{
 *   original: string,
 *   sanitized: string,
 *   detections: Array<{type: string, value: string, start: number, end: number, normalized: string}>,
 *   counts: Record<string, number>,
 *   totalEntities: number,
 *   mode: string
 * }}
 */
export function sanitizeText(text, options = {}) {
  return redactTextAnalysis(analyzeText(text), options);
}

/**
 * Parses CSV once and runs PII detection on all non-header cells, returning reusable analysis data.
 * @param {string} csvContent
 * @param {boolean} [hasHeader=true]
 * @returns {{ original: string, parsedRows: Array, rowAnalyses: Array }}
 */
export function analyzeCSV(csvContent, hasHeader = true) {
  if (!csvContent || typeof csvContent !== 'string') {
    return { original: '', parsedRows: [], rowAnalyses: [] };
  }

  const parsedRows = parseCSVWithPositions(csvContent);
  if (parsedRows.length === 0) {
    return { original: csvContent, parsedRows: [], rowAnalyses: [] };
  }

  const rowAnalyses = [];
  for (let r = 0; r < parsedRows.length; r++) {
    const row = parsedRows[r];
    if (r === 0 && hasHeader) {
      rowAnalyses.push({ isHeader: true, cells: row.map((cell) => cell.value) });
      continue;
    }

    const cellEntries = [];
    for (let c = 0; c < row.length; c++) {
      const cell = row[c];
      const cellText = cell.value;
      // Skip detection on empty or < 3 char cells (shortest possible PII is 3-char IPv6 '::1')
      const rawDetections = cellText.length >= 3 ? detectAllEntities(cellText) : [];
      const mappedDetections = rawDetections.map((d) => {
        const quotesBefore = cell.isQuoted ? countQuotes(cellText, 0, d.start) : 0;
        const absStart = cell.contentStart + d.start + quotesBefore;
        const quotesInside = cell.isQuoted ? countQuotes(cellText, d.start, d.end) : 0;
        const absEnd = absStart + (d.end - d.start) + quotesInside;
        return {
          cellDetection: d,
          absDetection: {
            ...d,
            start: absStart,
            end: absEnd,
            row: r,
            col: c,
          },
        };
      });
      cellEntries.push({ value: cellText, detections: mappedDetections });
    }
    rowAnalyses.push({ isHeader: false, cells: cellEntries });
  }

  return { original: csvContent, parsedRows, rowAnalyses };
}

/**
 * Applies filtering, redaction, and CSV serialization to a pre-analyzed CSV result.
 * @param {{ original: string, parsedRows: Array, rowAnalyses: Array }} analysis
 * @param {object} [options]
 * @returns {{
 *   original: string,
 *   sanitized: string,
 *   detections: Array<{type: string, value: string, start: number, end: number, row: number, col: number}>,
 *   counts: Record<string, number>,
 *   totalEntities: number,
 *   mode: string
 * }}
 */
export function redactCSVAnalysis(analysis, options = {}) {
  const {
    mode = SANITIZATION_MODES.FULL_MASK,
    enabledTypes = new Set(Object.values(ENTITY_TYPES)),
    pseudonymizer = new Pseudonymizer(),
  } = options;

  const { original, rowAnalyses } = analysis;
  const counts = emptyCountsMap();

  if (!original || rowAnalyses.length === 0) {
    return {
      original: original || '',
      sanitized: '',
      detections: [],
      counts,
      totalEntities: 0,
      mode,
    };
  }

  const allDetections = [];
  const sanitizedRows = [];
  const allTypesEnabled = enabledTypes.size === Object.keys(ENTITY_TYPES).length;

  for (const rowEntry of rowAnalyses) {
    if (rowEntry.isHeader) {
      sanitizedRows.push(rowEntry.cells);
      continue;
    }

    const sanitizedRow = [];
    for (const cellEntry of rowEntry.cells) {
      const activePairs = allTypesEnabled
        ? cellEntry.detections
        : cellEntry.detections.filter((pair) => enabledTypes.has(pair.cellDetection.type));

      if (activePairs.length === 0) {
        sanitizedRow.push(cellEntry.value);
        continue;
      }

      const cellDetections = [];
      for (const pair of activePairs) {
        counts[pair.cellDetection.type] = (counts[pair.cellDetection.type] || 0) + 1;
        cellDetections.push(pair.cellDetection);
        allDetections.push(pair.absDetection);
      }

      sanitizedRow.push(buildSanitizedText(cellEntry.value, cellDetections, mode, pseudonymizer));
    }
    sanitizedRows.push(sanitizedRow);
  }

  // Ensure detections are sorted by absolute start offset for sequential highlight rendering
  allDetections.sort((a, b) => a.start - b.start);

  return {
    original,
    sanitized: serializeCSV(sanitizedRows),
    detections: allDetections,
    counts,
    totalEntities: allDetections.length,
    mode,
  };
}

/**
 * Sanitizes CSV data while strictly preserving tabular columns, commas, quotes, and newlines.
 * Accurately maps detection offsets to the raw CSV string and never detects PII in header rows.
 * @param {string} csvContent
 * @param {object} options
 * @returns {{
 *   original: string,
 *   sanitized: string,
 *   detections: Array<{type: string, value: string, start: number, end: number, row: number, col: number}>,
 *   counts: Record<string, number>,
 *   totalEntities: number,
 *   mode: string
 * }}
 */
export function sanitizeCSV(csvContent, options = {}) {
  const { hasHeader = true } = options;
  return redactCSVAnalysis(analyzeCSV(csvContent, hasHeader), options);
}

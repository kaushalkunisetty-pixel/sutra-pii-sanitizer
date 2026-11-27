import { ENTITY_TYPES, SANITIZATION_MODES } from './constants.js';
import { detectAllEntities } from './detectors/index.js';
import { applyFullMask } from './sanitizers/fullMask.js';
import { applyPartialMask } from './sanitizers/partialMask.js';
import { Pseudonymizer } from './sanitizers/pseudonymizer.js';
import { parseCSVWithPositions, serializeCSV } from './parsers/csvParser.js';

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
  const {
    mode = SANITIZATION_MODES.FULL_MASK,
    enabledTypes = new Set(Object.values(ENTITY_TYPES)),
    pseudonymizer = new Pseudonymizer(),
  } = options;

  if (!text || typeof text !== 'string') {
    return {
      original: '',
      sanitized: '',
      detections: [],
      counts: Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {}),
      totalEntities: 0,
      mode,
    };
  }

  // 1) Detect all entities
  const allDetections = detectAllEntities(text);

  // 2) Filter by enabled types
  const activeDetections = allDetections.filter((d) => enabledTypes.has(d.type));

  // 3) Calculate real entity counts
  const counts = Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {});
  for (const detection of activeDetections) {
    counts[detection.type] = (counts[detection.type] || 0) + 1;
  }

  // 4) Construct sanitized string by replacing entity spans
  let sanitized = '';
  let cursor = 0;

  for (const entity of activeDetections) {
    sanitized += text.slice(cursor, entity.start);

    let replacement = '';
    if (mode === SANITIZATION_MODES.FULL_MASK) {
      replacement = applyFullMask(entity);
    } else if (mode === SANITIZATION_MODES.PARTIAL_MASK) {
      replacement = applyPartialMask(entity);
    } else if (mode === SANITIZATION_MODES.PSEUDONYMIZE) {
      replacement = pseudonymizer.getPseudonym(entity);
    } else {
      replacement = applyFullMask(entity);
    }

    sanitized += replacement;
    cursor = entity.end;
  }

  // Append remaining text
  sanitized += text.slice(cursor);

  return {
    original: text,
    sanitized,
    detections: activeDetections,
    counts,
    totalEntities: activeDetections.length,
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
  const {
    mode = SANITIZATION_MODES.FULL_MASK,
    enabledTypes = new Set(Object.values(ENTITY_TYPES)),
    pseudonymizer = new Pseudonymizer(),
    hasHeader = true,
  } = options;

  if (!csvContent || typeof csvContent !== 'string') {
    return {
      original: '',
      sanitized: '',
      detections: [],
      counts: Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {}),
      totalEntities: 0,
      mode,
    };
  }

  const parsedRows = parseCSVWithPositions(csvContent);
  if (parsedRows.length === 0) {
    return {
      original: csvContent,
      sanitized: '',
      detections: [],
      counts: Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {}),
      totalEntities: 0,
      mode,
    };
  }

  const counts = Object.values(ENTITY_TYPES).reduce((acc, t) => ({ ...acc, [t]: 0 }), {});
  const allDetections = [];
  const sanitizedRows = [];

  for (let r = 0; r < parsedRows.length; r++) {
    const row = parsedRows[r];

    // If first row is header and hasHeader is true, keep header untouched and NEVER highlight headers
    if (r === 0 && hasHeader) {
      sanitizedRows.push(row.map((cell) => cell.value));
      continue;
    }

    const sanitizedRow = [];
    for (let c = 0; c < row.length; c++) {
      const cell = row[c];
      const cellText = cell.value;
      const result = sanitizeText(cellText, { mode, enabledTypes, pseudonymizer });

      for (const d of result.detections) {
        counts[d.type] = (counts[d.type] || 0) + 1;

        // Map character offset in cellText to absolute character offset in raw csvContent
        const quotesBefore = (cellText.slice(0, d.start).match(/"/g) || []).length;
        const absStart = cell.contentStart + d.start + quotesBefore;
        const quotesInside = (cellText.slice(d.start, d.end).match(/"/g) || []).length;
        const absEnd = absStart + (d.end - d.start) + quotesInside;

        allDetections.push({
          ...d,
          start: absStart,
          end: absEnd,
          row: r,
          col: c,
        });
      }

      sanitizedRow.push(result.sanitized);
    }
    sanitizedRows.push(sanitizedRow);
  }

  // Ensure detections are sorted by absolute start offset for sequential highlight rendering
  allDetections.sort((a, b) => a.start - b.start);

  const sanitized = serializeCSV(sanitizedRows);

  return {
    original: csvContent,
    sanitized,
    detections: allDetections,
    counts,
    totalEntities: allDetections.length,
    mode,
  };
}

/**
 * In-browser RFC 4180 compliant CSV Parser & Serializer.
 * Operates purely locally with zero external network or library dependencies.
 */

/**
 * Internal CSV parser that handles both value-only and position-tracking modes.
 * Correctly handles quotes, escaped quotes (""), commas within quotes, and CRLF/LF/CR line endings.
 * @param {string} csvText
 * @param {boolean} trackPositions - When true, returns cells as position-metadata objects
 * @returns {Array}
 */
function parseCSVInternal(csvText, trackPositions) {
  if (!csvText || typeof csvText !== 'string') return [];

  const rows = [];
  let currentRow = [];
  let currentCell = '';
  let insideQuotes = false;
  let cellRawStart = 0;
  const len = csvText.length;
  let i = 0;

  /** Pushes the current cell onto the row (with or without position metadata). */
  function pushCell(rawEnd) {
    if (trackPositions) {
      const isQuoted = csvText[cellRawStart] === '"';
      const contentStart = isQuoted ? cellRawStart + 1 : cellRawStart;
      const contentEnd = isQuoted && rawEnd > cellRawStart && csvText[rawEnd - 1] === '"' ? rawEnd - 1 : rawEnd;
      currentRow.push({
        value: currentCell,
        rawStart: cellRawStart,
        rawEnd,
        contentStart,
        contentEnd,
        isQuoted,
      });
    } else {
      currentRow.push(currentCell);
    }
  }

  while (i < len) {
    const char = csvText[i];
    const nextChar = i + 1 < len ? csvText[i + 1] : '';

    if (insideQuotes) {
      if (char === '"') {
        if (nextChar === '"') {
          currentCell += '"';
          i += 2;
        } else {
          insideQuotes = false;
          i++;
        }
      } else {
        currentCell += char;
        i++;
      }
    } else if (char === '"') {
      insideQuotes = true;
      i++;
    } else if (char === ',') {
      pushCell(i);
      currentCell = '';
      i++;
      cellRawStart = i;
    } else if (char === '\r' || char === '\n') {
      pushCell(i);
      rows.push(currentRow);
      currentRow = [];
      currentCell = '';
      i += (char === '\r' && nextChar === '\n') ? 2 : 1;
      cellRawStart = i;
    } else {
      currentCell += char;
      i++;
    }
  }

  // Push final cell and row if content remains
  if (currentCell !== '' || currentRow.length > 0) {
    pushCell(i);
    rows.push(currentRow);
  }

  return rows;
}

/**
 * Parses raw CSV text into a 2D array of string values.
 * @param {string} csvText
 * @returns {string[][]}
 */
export function parseCSV(csvText) {
  return parseCSVInternal(csvText, false);
}

/**
 * Parses raw CSV text into a 2D array of cells with character offset metadata.
 * Enables exact mapping between cell-relative PII detections and overall CSV string coordinates.
 * @param {string} csvText
 * @returns {Array<Array<{value: string, rawStart: number, rawEnd: number, contentStart: number, contentEnd: number, isQuoted: boolean}>>}
 */
export function parseCSVWithPositions(csvText) {
  return parseCSVInternal(csvText, true);
}

/**
 * Serializes a 2D array of rows and cells back into standard CSV text.
 * Escapes cells containing commas, quotes, or newlines.
 * @param {string[][]} rows
 * @returns {string}
 */
export function serializeCSV(rows) {
  if (!Array.isArray(rows) || rows.length === 0) return '';

  return rows
    .map((row) =>
      row
        .map((cell) => {
          const str = String(cell ?? '');
          if (str.includes(',') || str.includes('"') || str.includes('\n') || str.includes('\r')) {
            return `"${str.replace(/"/g, '""')}"`;
          }
          return str;
        })
        .join(',')
    )
    .join('\n');
}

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
  let cellParts = null; // Used only when a cell contains escaped quotes ("")
  let chunkStart = 0;
  let cellRawStart = 0;
  let insideQuotes = false;
  const len = csvText.length;
  let i = 0;

  /** Extracts the current cell string using slice (or joined parts if escaped quotes occurred). */
  function finishCellValue(endIdx) {
    // Exclude opening/closing quotes when cell was quoted
    const isQuoted = csvText[cellRawStart] === '"';
    if (cellParts !== null) {
      if (endIdx > chunkStart) {
        const tail = isQuoted && endIdx > cellRawStart && csvText[endIdx - 1] === '"'
          ? csvText.slice(chunkStart, endIdx - 1)
          : csvText.slice(chunkStart, endIdx);
        cellParts.push(tail);
      } else if (isQuoted && endIdx > cellRawStart && csvText[endIdx - 1] === '"') {
        // Closing quote immediately followed escaped quote: tail is empty, nothing extra needed
      }
      const val = cellParts.join('');
      cellParts = null;
      return val;
    }
    if (isQuoted) {
      const contentStart = cellRawStart + 1;
      const contentEnd = endIdx > contentStart && csvText[endIdx - 1] === '"' ? endIdx - 1 : endIdx;
      return csvText.slice(contentStart, contentEnd);
    }
    return csvText.slice(cellRawStart, endIdx);
  }

  /** Pushes the current cell onto the row (with or without position metadata). */
  function pushCell(rawEnd) {
    const value = finishCellValue(rawEnd);
    if (trackPositions) {
      const isQuoted = csvText[cellRawStart] === '"';
      const contentStart = isQuoted ? cellRawStart + 1 : cellRawStart;
      const contentEnd = isQuoted && rawEnd > cellRawStart && csvText[rawEnd - 1] === '"' ? rawEnd - 1 : rawEnd;
      currentRow.push({
        value,
        rawStart: cellRawStart,
        rawEnd,
        contentStart,
        contentEnd,
        isQuoted,
      });
    } else {
      currentRow.push(value);
    }
  }

  while (i < len) {
    const char = csvText[i];

    if (insideQuotes) {
      if (char === '"') {
        if (i + 1 < len && csvText[i + 1] === '"') {
          // Escaped quote (""): flush slice up to and including first quote, skip second
          if (cellParts === null) cellParts = [];
          cellParts.push(csvText.slice(chunkStart, i + 1));
          i += 2;
          chunkStart = i;
        } else {
          insideQuotes = false;
          i++;
        }
      } else {
        i++;
      }
    } else if (char === '"') {
      insideQuotes = true;
      i++;
      chunkStart = i;
    } else if (char === ',') {
      pushCell(i);
      i++;
      cellRawStart = i;
      chunkStart = i;
    } else if (char === '\r' || char === '\n') {
      pushCell(i);
      rows.push(currentRow);
      currentRow = [];
      i += (char === '\r' && i + 1 < len && csvText[i + 1] === '\n') ? 2 : 1;
      cellRawStart = i;
      chunkStart = i;
    } else {
      i++;
    }
  }

  // Push final cell and row if content remains
  if (i > cellRawStart || currentRow.length > 0) {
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

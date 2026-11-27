/**
 * In-browser RFC 4180 compliant CSV Parser & Serializer.
 * Operates purely locally with zero external network or library dependencies.
 */

/**
 * Parses raw CSV text into a 2D array of rows and cells.
 * Correctly handles quotes, escaped quotes (""), and commas within quotes.
 * @param {string} csvText
 * @returns {string[][]}
 */
export function parseCSV(csvText) {
  if (!csvText || typeof csvText !== 'string') return [];

  const rows = [];
  let currentRow = [];
  let currentCell = '';
  let insideQuotes = false;
  let i = 0;
  const len = csvText.length;

  while (i < len) {
    const char = csvText[i];
    const nextChar = i + 1 < len ? csvText[i + 1] : '';

    if (insideQuotes) {
      if (char === '"') {
        if (nextChar === '"') {
          // Escaped quote: ""
          currentCell += '"';
          i += 2;
          continue;
        } else {
          // Closing quote
          insideQuotes = false;
          i++;
          continue;
        }
      } else {
        currentCell += char;
        i++;
        continue;
      }
    } else {
      if (char === '"') {
        insideQuotes = true;
        i++;
        continue;
      } else if (char === ',') {
        currentRow.push(currentCell);
        currentCell = '';
        i++;
        continue;
      } else if (char === '\r') {
        if (nextChar === '\n') {
          currentRow.push(currentCell);
          rows.push(currentRow);
          currentRow = [];
          currentCell = '';
          i += 2;
          continue;
        } else {
          currentRow.push(currentCell);
          rows.push(currentRow);
          currentRow = [];
          currentCell = '';
          i++;
          continue;
        }
      } else if (char === '\n') {
        currentRow.push(currentCell);
        rows.push(currentRow);
        currentRow = [];
        currentCell = '';
        i++;
        continue;
      } else {
        currentCell += char;
        i++;
        continue;
      }
    }
  }

  // Push final cell and row if not empty
  if (currentCell !== '' || currentRow.length > 0) {
    currentRow.push(currentCell);
    rows.push(currentRow);
  }

  return rows;
}

/**
 * Parses raw CSV text into a 2D array of cells with character offset metadata.
 * Enables exact mapping between cell-relative PII detections and overall CSV string coordinates.
 * @param {string} csvText
 * @returns {Array<Array<{value: string, rawStart: number, rawEnd: number, contentStart: number, contentEnd: number, isQuoted: boolean}>>}
 */
export function parseCSVWithPositions(csvText) {
  if (!csvText || typeof csvText !== 'string') return [];

  const rows = [];
  let currentRow = [];
  let currentCell = '';
  let insideQuotes = false;
  let cellRawStart = 0;
  let len = csvText.length;
  let i = 0;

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
    } else {
      if (char === '"') {
        insideQuotes = true;
        i++;
      } else if (char === ',') {
        const rawEnd = i;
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
        currentCell = '';
        i++;
        cellRawStart = i;
      } else if (char === '\r' || char === '\n') {
        const rawEnd = i;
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
        rows.push(currentRow);
        currentRow = [];
        currentCell = '';
        if (char === '\r' && nextChar === '\n') {
          i += 2;
        } else {
          i++;
        }
        cellRawStart = i;
      } else {
        currentCell += char;
        i++;
      }
    }
  }

  if (currentCell !== '' || currentRow.length > 0) {
    const rawEnd = i;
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
    rows.push(currentRow);
  }

  return rows;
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

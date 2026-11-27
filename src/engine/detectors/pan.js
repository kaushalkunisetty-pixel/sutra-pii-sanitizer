import { ENTITY_TYPES } from '../constants.js';

/**
 * Valid entity status characters in the 4th position of an Indian PAN:
 * P - Individual (Person)
 * C - Company
 * H - Hindu Undivided Family (HUF)
 * F - Firm / Limited Liability Partnership
 * A - Association of Persons (AOP)
 * T - Trust
 * B - Body of Individuals (BOI)
 * L - Local Authority
 * J - Artificial Juridical Person
 * G - Government Agency
 */
const VALID_PAN_4TH_CHAR = new Set(['P', 'C', 'H', 'F', 'A', 'T', 'B', 'L', 'J', 'G']);

/**
 * Validates whether a 10-character string matches the Indian PAN specification.
 * @param {string} str
 * @returns {boolean}
 */
export function validatePAN(str) {
  if (!str || typeof str !== 'string') return false;
  const upper = str.toUpperCase();
  if (!/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(upper)) return false;
  return VALID_PAN_4TH_CHAR.has(upper[3]);
}

/**
 * Detects Indian PAN (Permanent Account Number) occurrences in text.
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectPAN(text) {
  if (!text || typeof text !== 'string') return [];

  // Match 5 letters, 4 digits, 1 letter with word boundaries
  const pattern = /\b([a-zA-Z]{5}[0-9]{4}[a-zA-Z])\b/g;
  const results = [];
  let match;

  while ((match = pattern.exec(text)) !== null) {
    const rawValue = match[1];
    const upper = rawValue.toUpperCase();

    if (validatePAN(upper)) {
      results.push({
        type: ENTITY_TYPES.PAN,
        value: rawValue,
        start: match.index,
        end: match.index + rawValue.length,
        normalized: upper,
      });
    }
  }

  return results;
}

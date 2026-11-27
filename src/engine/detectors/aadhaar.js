import { ENTITY_TYPES } from '../constants.js';

/**
 * Aadhaar Format & Mathematical Checksum Verification
 *
 * NOTE: This module implements syntactic format verification and the mathematical
 * Verhoeff checksum algorithm used in 12-digit UIDAI structural standards.
 * It does NOT perform, imply, or claim identity verification or validation
 * against government or UIDAI databases.
 */

// Verhoeff multiplication table (d)
const VERHOEFF_D = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
  [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
  [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
  [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
  [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
  [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
  [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
  [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
  [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

// Verhoeff permutation table (p)
const VERHOEFF_P = [
  [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
  [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
  [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
  [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
  [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
  [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
  [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
  [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

// Verhoeff inverse table (inv)
const VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

/**
 * Validates a number string using the Verhoeff checksum algorithm.
 * @param {string} digits
 * @returns {boolean}
 */
export function validateVerhoeff(digits) {
  if (!digits || typeof digits !== 'string') return false;
  const clean = digits.replace(/\D/g, '');
  if (clean.length !== 12) return false;

  let c = 0;
  // Process right-to-left
  const reversed = clean.split('').reverse().map(Number);
  for (let i = 0; i < reversed.length; i++) {
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][reversed[i]]];
  }

  return c === 0;
}

/**
 * Generates a valid Verhoeff check digit for an 11-digit prefix.
 * Useful for synthesizing test identifiers.
 * @param {string} elevenDigits
 * @returns {string} The complete 12-digit number
 */
export function generateVerhoeff(elevenDigits) {
  const clean = elevenDigits.replace(/\D/g, '');
  if (clean.length !== 11) throw new Error('Input must be exactly 11 digits');

  let c = 0;
  const reversed = clean.split('').reverse().map(Number);
  for (let i = 0; i < reversed.length; i++) {
    c = VERHOEFF_D[c][VERHOEFF_P[(i + 1) % 8][reversed[i]]];
  }
  const checkDigit = VERHOEFF_INV[c];
  return clean + checkDigit;
}

/**
 * Detects Indian Aadhaar format candidates (12 digits, starting 2-9)
 * and validates via Verhoeff checksum algorithm.
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectAadhaar(text) {
  if (!text || typeof text !== 'string') return [];

  // 12 digits, starting with 2-9, formatted as 4-4-4 with space/hyphen or contiguous
  const pattern = /(?<!\d)\b([2-9]\d{3}[ -]\d{4}[ -]\d{4}|[2-9]\d{11})\b(?!\d)(?!\.\d)/g;
  const results = [];
  let match;

  while ((match = pattern.exec(text)) !== null) {
    const rawValue = match[0];
    const cleanDigits = rawValue.replace(/[\s-]/g, '');

    if (cleanDigits.length === 12 && validateVerhoeff(cleanDigits)) {
      results.push({
        type: ENTITY_TYPES.AADHAAR,
        value: rawValue,
        start: match.index,
        end: match.index + rawValue.length,
        normalized: cleanDigits,
      });
    }
  }

  return results;
}

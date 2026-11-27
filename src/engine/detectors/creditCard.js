import { ENTITY_TYPES } from '../constants.js';

/**
 * Validates a number string using the standard Luhn mod-10 algorithm.
 * @param {string} digits - Clean numeric string
 * @returns {boolean}
 */
export function validateLuhn(digits) {
  if (!digits || typeof digits !== 'string') return false;
  const clean = digits.replace(/\D/g, '');
  if (clean.length < 13 || clean.length > 19) return false;

  let sum = 0;
  let alternate = false;

  for (let i = clean.length - 1; i >= 0; i--) {
    let n = parseInt(clean.charAt(i), 10);
    if (isNaN(n)) return false;

    if (alternate) {
      n *= 2;
      if (n > 9) {
        n -= 9;
      }
    }

    sum += n;
    alternate = !alternate;
  }

  return sum % 10 === 0;
}

/**
 * Detects credit card candidates and verifies them strictly via Luhn algorithm.
 * Supports formats:
 * - 4-4-4-4 (16 digits)
 * - 4-6-5 (15 digits, Amex)
 * - 4-4-4-4-3 (19 digits)
 * - Continuous 13-19 digits
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectCreditCards(text) {
  if (!text || typeof text !== 'string') return [];

  // Match digit sequences grouped by hyphens, spaces, or contiguous digits
  // Bounds check: should not be preceded or followed by another digit or decimal dot
  const pattern = /(?<!\d)(?:\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}\b|\b\d{4}[ -]\d{6}[ -]\d{5}\b|\b\d{13,19}\b)(?!\d)(?!\.\d)/g;
  const results = [];
  let match;

  while ((match = pattern.exec(text)) !== null) {
    const rawValue = match[0];
    const cleanDigits = rawValue.replace(/[\s-]/g, '');

    // Validate using the Luhn algorithm
    if (validateLuhn(cleanDigits)) {
      results.push({
        type: ENTITY_TYPES.CREDIT_CARD,
        value: rawValue,
        start: match.index,
        end: match.index + rawValue.length,
        normalized: cleanDigits,
      });
    }
  }

  return results;
}

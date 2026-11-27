import { ENTITY_TYPES } from '../constants.js';

/**
 * Validates whether a detected candidate is a plausible phone number.
 * Ensures it is not:
 * - A date (e.g. 2026-11-27)
 * - An alphanumeric reference/incident ID (e.g. #IR-2026-8841, TICKET-1234-5678)
 * - An Aadhaar number candidate (12 digits, often 4-4-4)
 * - A credit card candidate (13-19 digits)
 * - Repeating uniform digits
 * @param {string} raw - The matched phone candidate string
 * @param {string} [fullText=''] - Full text context for boundary analysis
 * @param {number} [startIndex=0] - Start position of match in fullText
 * @param {number} [endIndex=0] - End position of match in fullText
 * @returns {boolean}
 */
export function validatePhone(raw, fullText = '', startIndex = 0, endIndex = 0) {
  if (!raw || typeof raw !== 'string') return false;

  const trimmed = raw.trim();

  // Reject ISO and common date formats (YYYY-MM-DD, YYYY/MM/DD, DD-MM-YYYY)
  if (/^\d{4}[-/]\d{2}[-/]\d{2}$/.test(trimmed)) return false;
  if (/^\d{2}[-/]\d{2}[-/]\d{4}$/.test(trimmed)) return false;

  // Context boundary check: reject if part of an alphanumeric incident, ticket, or reference ID
  if (fullText && typeof fullText === 'string') {
    const before = fullText.slice(Math.max(0, startIndex - 20), startIndex);
    const after = fullText.slice(endIndex, Math.min(fullText.length, endIndex + 20));

    // Preceded by alphanumeric hyphen/underscore (e.g. "IR-", "INC-", "REF-", "BUILD-", "CUST-")
    if (/[a-zA-Z0-9][-_]$/.test(before)) return false;

    // Preceded by hashtag or reference symbol (e.g. "#", "#IR-", "#CASE-")
    if (/[#@]\w*[-_]?$/.test(before)) return false;

    // Followed by hyphen/underscore with letters (e.g. "-PROD", "-DEV", "-alpha")
    if (/^[-_][a-zA-Z]/.test(after)) return false;
  }

  const digits = trimmed.replace(/\D/g, '');

  // ITU-T E.164 recommends max 15 digits; domestic local numbers min 7 digits
  if (digits.length < 7 || digits.length > 15) return false;

  // Reject repeating uniform digits like 0000000 or 9999999
  if (/^(\d)\1+$/.test(digits)) return false;

  // Reject 12-digit numbers without '+' (these are Aadhaar format, not phone format)
  if (!trimmed.startsWith('+')) {
    if (digits.length === 12) {
      return false;
    }
  }

  // Reject 13 to 19 digit numbers without '+' (these are Credit Card format, not phone format)
  if (!trimmed.startsWith('+')) {
    if (digits.length >= 13 && digits.length <= 19) {
      return false;
    }
  }

  return true;
}

/**
 * Normalizes phone number to digits or standard international format.
 * @param {string} raw
 * @returns {string}
 */
export function normalizePhone(raw) {
  const hasPlus = raw.trim().startsWith('+');
  const digits = raw.replace(/\D/g, '');
  return hasPlus ? `+${digits}` : digits;
}

/**
 * Detects phone numbers in text.
 * Covers:
 * - International: +1-555-0199, +44 20 7946 0958, +91 98765 43210
 * - Domestic formats: (555) 123-4567, 555-123-4567
 * - Indian formats: +91 98765-43210, 09876543210, 9876543210, 022-28475900
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectPhones(text) {
  if (!text || typeof text !== 'string') return [];

  // Match phone-like candidates: international prefixes, bracketed area codes, hyphen/space separated digits
  const pattern = /(?<![\w])(?:\+\d{1,4}[-.\s]?)?(?:\(\d{2,5}\)[-.\s]?|\d{2,5}[-.\s])?\d{3,5}[-.\s]?\d{3,5}(?!\w)/g;

  const results = [];
  let match;

  while ((match = pattern.exec(text)) !== null) {
    let rawValue = match[0].trim();
    let endOffset = 0;

    // Strip trailing punctuation often caught at sentence boundaries
    while (rawValue.length > 0 && /[.,;:!?)\]}>]$/.test(rawValue)) {
      rawValue = rawValue.slice(0, -1);
      endOffset++;
    }

    const matchStart = match.index;
    const matchEnd = match.index + match[0].length - endOffset;

    if (validatePhone(rawValue, text, matchStart, matchEnd)) {
      results.push({
        type: ENTITY_TYPES.PHONE,
        value: rawValue,
        start: matchStart,
        end: matchEnd,
        normalized: normalizePhone(rawValue),
      });
    }
  }

  return results;
}

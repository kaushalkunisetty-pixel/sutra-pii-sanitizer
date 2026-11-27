import { ENTITY_TYPES } from '../constants.js';

/**
 * Validates basic email syntax.
 * @param {string} email
 * @returns {boolean}
 */
export function validateEmail(email) {
  if (!email || typeof email !== 'string') return false;
  // RFC 5322 compliant regex for practical sanitization
  const pattern = /^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
  return pattern.test(email);
}

/**
 * Detects email addresses in text.
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectEmails(text) {
  if (!text || typeof text !== 'string') return [];

  // Match email pattern within text boundaries
  const pattern = /[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+/g;
  const results = [];
  let match;

  while ((match = pattern.exec(text)) !== null) {
    const rawValue = match[0];

    // Exclude trailing punctuation often caught in sentences (e.g. "email me at user@test.com.")
    let endOffset = 0;
    while (endOffset < rawValue.length && /[.,;:!?)\]}>]/.test(rawValue[rawValue.length - 1 - endOffset])) {
      endOffset++;
    }
    const clean = endOffset > 0 ? rawValue.slice(0, rawValue.length - endOffset) : rawValue;

    if (validateEmail(clean)) {
      results.push({
        type: ENTITY_TYPES.EMAIL,
        value: clean,
        start: match.index,
        end: match.index + rawValue.length - endOffset,
        normalized: clean.toLowerCase(),
      });
    }
  }

  return results;
}

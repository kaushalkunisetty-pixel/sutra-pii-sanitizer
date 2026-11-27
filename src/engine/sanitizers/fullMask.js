import { ENTITY_TYPES } from '../constants.js';

/**
 * Maps entity types to their standardized full redaction token.
 */
const REDACTION_TOKENS = {
  [ENTITY_TYPES.CREDIT_CARD]: '[REDACTED: CREDIT_CARD]',
  [ENTITY_TYPES.AADHAAR]: '[REDACTED: AADHAAR]',
  [ENTITY_TYPES.PAN]: '[REDACTED: PAN]',
  [ENTITY_TYPES.EMAIL]: '[REDACTED: EMAIL]',
  [ENTITY_TYPES.PHONE]: '[REDACTED: PHONE]',
  [ENTITY_TYPES.IP_ADDRESS]: '[REDACTED: IP_ADDRESS]',
};

/**
 * Returns a full mask token for the given entity.
 * @param {{type: string, value: string}} entity
 * @returns {string}
 */
export function applyFullMask(entity) {
  return REDACTION_TOKENS[entity.type] || '[REDACTED: PII]';
}

/**
 * SUTRA PII Sanitizer - Constants & Types
 * Client-Side Local Engine
 */

export const ENTITY_TYPES = {
  CREDIT_CARD: 'CREDIT_CARD',
  AADHAAR: 'AADHAAR',
  PAN: 'PAN',
  EMAIL: 'EMAIL',
  PHONE: 'PHONE',
  IP_ADDRESS: 'IP_ADDRESS',
};

export const ENTITY_LABELS = {
  [ENTITY_TYPES.CREDIT_CARD]: 'Credit Card',
  [ENTITY_TYPES.AADHAAR]: 'Aadhaar (ID)',
  [ENTITY_TYPES.PAN]: 'PAN (Tax ID)',
  [ENTITY_TYPES.EMAIL]: 'Email Address',
  [ENTITY_TYPES.PHONE]: 'Phone Number',
  [ENTITY_TYPES.IP_ADDRESS]: 'IP Address',
};

export const SANITIZATION_MODES = {
  FULL_MASK: 'FULL_MASK',
  PARTIAL_MASK: 'PARTIAL_MASK',
  PSEUDONYMIZE: 'PSEUDONYMIZE',
};

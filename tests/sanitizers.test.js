import { describe, it, expect } from 'vitest';
import { ENTITY_TYPES } from '../src/engine/constants.js';
import { applyFullMask } from '../src/engine/sanitizers/fullMask.js';
import { applyPartialMask, maskEmail, maskCreditCard, maskAadhaar, maskPAN, maskPhone, maskIPAddress } from '../src/engine/sanitizers/partialMask.js';
import { Pseudonymizer } from '../src/engine/sanitizers/pseudonymizer.js';

describe('Full Mask Sanitizer', () => {
  it('replaces entities with clean standardized tokens', () => {
    expect(applyFullMask({ type: ENTITY_TYPES.EMAIL, value: 'test@example.com' })).toBe('[REDACTED: EMAIL]');
    expect(applyFullMask({ type: ENTITY_TYPES.CREDIT_CARD, value: '4532015112830366' })).toBe('[REDACTED: CREDIT_CARD]');
    expect(applyFullMask({ type: ENTITY_TYPES.AADHAAR, value: '9876 5432 1098' })).toBe('[REDACTED: AADHAAR]');
    expect(applyFullMask({ type: ENTITY_TYPES.PAN, value: 'ABCPD1234F' })).toBe('[REDACTED: PAN]');
    expect(applyFullMask({ type: ENTITY_TYPES.PHONE, value: '+91 98765 43210' })).toBe('[REDACTED: PHONE]');
    expect(applyFullMask({ type: ENTITY_TYPES.IP_ADDRESS, value: '192.168.1.1' })).toBe('[REDACTED: IP_ADDRESS]');
  });
});

describe('Partial Mask Sanitizer', () => {
  it('masks emails preserving mailbox boundaries and domain', () => {
    expect(maskEmail('alex.turner@cyber-defense.io')).toBe('a***r@cyber-defense.io');
    expect(maskEmail('jo@test.com')).toBe('j*@test.com');
  });

  it('masks credit cards preserving last 4 digits (PCI-DSS style)', () => {
    expect(maskCreditCard('4532-0151-1283-0366')).toBe('****-****-****-0366');
    expect(maskCreditCard('4532 0151 1283 0366')).toBe('**** **** **** 0366');
    expect(maskCreditCard('4532015112830366')).toBe('************0366');
  });

  it('masks Aadhaar preserving last 4 digits (UIDAI style)', () => {
    expect(maskAadhaar('9876 5432 1098')).toBe('XXXX XXXX 1098');
    expect(maskAadhaar('9876-5432-1098')).toBe('XXXX-XXXX-1098');
  });

  it('masks PAN preserving prefix and suffix', () => {
    expect(maskPAN('ABCPD1234F')).toBe('AB****34F');
  });

  it('masks phone preserving country code and last 4 digits', () => {
    expect(maskPhone('+91 98765 43210')).toBe('+91-XXXXX-43210');
    expect(maskPhone('(555) 123-4567')).toBe('***-***-4567');
  });

  it('masks IP preserving network subnet', () => {
    expect(maskIPAddress('192.168.1.100')).toBe('192.168.***.***');
  });
});

describe('Consistent Pseudonymizer', () => {
  it('ensures repeated identifiers receive the exact same synthetic placeholder', () => {
    const pseudo = new Pseudonymizer();

    const entity1 = { type: ENTITY_TYPES.EMAIL, value: 'target@corp.internal', normalized: 'target@corp.internal' };
    const entity2 = { type: ENTITY_TYPES.EMAIL, value: 'target@corp.internal', normalized: 'target@corp.internal' };
    const entityOther = { type: ENTITY_TYPES.EMAIL, value: 'different@corp.internal', normalized: 'different@corp.internal' };

    const result1 = pseudo.getPseudonym(entity1);
    const result2 = pseudo.getPseudonym(entity2);
    const resultOther = pseudo.getPseudonym(entityOther);

    // Repeated identifier must be identical
    expect(result1).toBe(result2);
    // Distinct identifier must be different
    expect(result1).not.toBe(resultOther);
  });

  it('maintains consistency across multiple entity types', () => {
    const pseudo = new Pseudonymizer();

    const cardA = { type: ENTITY_TYPES.CREDIT_CARD, value: '4532-0151-1283-0366', normalized: '4532015112830366' };
    const cardB = { type: ENTITY_TYPES.CREDIT_CARD, value: '4532 0151 1283 0366', normalized: '4532015112830366' };

    // Delimiter normalization ensures both map to the same card pseudonym
    expect(pseudo.getPseudonym(cardA)).toBe(pseudo.getPseudonym(cardB));

    const panA = { type: ENTITY_TYPES.PAN, value: 'ABCPD1234F', normalized: 'ABCPD1234F' };
    const panB = { type: ENTITY_TYPES.PAN, value: 'abcpd1234f', normalized: 'ABCPD1234F' };

    // Case normalization ensures both map to same PAN pseudonym
    expect(pseudo.getPseudonym(panA)).toBe(pseudo.getPseudonym(panB));
  });
});

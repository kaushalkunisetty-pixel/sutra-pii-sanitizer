import { describe, it, expect } from 'vitest';
import { sanitizeText } from '../src/engine/pipeline.js';
import { SANITIZATION_MODES, ENTITY_TYPES } from '../src/engine/constants.js';
import { generateVerhoeff } from '../src/engine/detectors/aadhaar.js';
import { Pseudonymizer } from '../src/engine/sanitizers/pseudonymizer.js';

describe('Sanitization Pipeline (End-to-End)', () => {
  const validAadhaar12 = generateVerhoeff('91234567890');
  const formattedAadhaar = `${validAadhaar12.slice(0, 4)} ${validAadhaar12.slice(4, 8)} ${validAadhaar12.slice(8, 12)}`;

  const incidentDoc = `
    [SEC-INCIDENT #9021]
    Security alert triggered by user alex.turner@cyber-defense.io from host 192.168.1.105.
    Affected PAN record: ABCPD1234F.
    Card on file: 4532-0151-1283-0366.
    Customer KYC Aadhaar: ${formattedAadhaar}.
    Emergency contact phone: +91 98765 43210.
    Escalation sent back to alex.turner@cyber-defense.io and secondary card 4532-0151-1283-0366.
  `;

  it('correctly detects all 6 entity types and tallies real counts', () => {
    const result = sanitizeText(incidentDoc, { mode: SANITIZATION_MODES.FULL_MASK });

    // alex.turner appears twice
    expect(result.counts[ENTITY_TYPES.EMAIL]).toBe(2);
    // 192.168.1.105
    expect(result.counts[ENTITY_TYPES.IP_ADDRESS]).toBe(1);
    // ABCPD1234F
    expect(result.counts[ENTITY_TYPES.PAN]).toBe(1);
    // 4532-0151-1283-0366 appears twice
    expect(result.counts[ENTITY_TYPES.CREDIT_CARD]).toBe(2);
    // Aadhaar
    expect(result.counts[ENTITY_TYPES.AADHAAR]).toBe(1);
    // Phone
    expect(result.counts[ENTITY_TYPES.PHONE]).toBe(1);

    expect(result.totalEntities).toBe(8);

    // Ensure sanitized output contains full mask tokens
    expect(result.sanitized).toContain('[REDACTED: EMAIL]');
    expect(result.sanitized).toContain('[REDACTED: IP_ADDRESS]');
    expect(result.sanitized).toContain('[REDACTED: PAN]');
    expect(result.sanitized).toContain('[REDACTED: CREDIT_CARD]');
    expect(result.sanitized).toContain('[REDACTED: AADHAAR]');
    expect(result.sanitized).toContain('[REDACTED: PHONE]');
    expect(result.sanitized).not.toContain('alex.turner@cyber-defense.io');
  });

  it('applies partial masking preserving contextual format', () => {
    const result = sanitizeText(incidentDoc, { mode: SANITIZATION_MODES.PARTIAL_MASK });

    expect(result.sanitized).toContain('a***r@cyber-defense.io');
    expect(result.sanitized).toContain('192.168.***.***');
    expect(result.sanitized).toContain('AB****34F');
    expect(result.sanitized).toContain('****-****-****-0366');
    expect(result.sanitized).toContain(`XXXX XXXX ${validAadhaar12.slice(-4)}`);
    expect(result.sanitized).toContain('+91-XXXXX-43210');
  });

  it('guarantees identical repeated placeholders under pseudonymization', () => {
    const pseudo = new Pseudonymizer();
    const result = sanitizeText(incidentDoc, {
      mode: SANITIZATION_MODES.PSEUDONYMIZE,
      pseudonymizer: pseudo,
    });

    // alex.turner@cyber-defense.io appeared twice in input.
    // Both occurrences must have been replaced by the EXACT SAME pseudonym.
    const emailMatches = result.sanitized.match(/EMAIL_\d{2}/g);
    expect(emailMatches).toHaveLength(2);
    expect(emailMatches[0]).toBe('EMAIL_01');
    expect(emailMatches[1]).toBe('EMAIL_01');

    // 4532-0151-1283-0366 appeared twice in input.
    // Both occurrences must have been replaced by the EXACT SAME credit card pseudonym.
    const cardMatches = result.sanitized.match(/CARD_\d{2}/g);
    expect(cardMatches).toHaveLength(2);
    expect(cardMatches[0]).toBe('CARD_01');
    expect(cardMatches[1]).toBe('CARD_01');
  });
});

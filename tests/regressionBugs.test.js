import { describe, it, expect } from 'vitest';
import { detectPhones } from '../src/engine/detectors/phone.js';
import { detectAadhaar, validateVerhoeff } from '../src/engine/detectors/aadhaar.js';
import { sanitizeText } from '../src/engine/pipeline.js';
import { ENTITY_TYPES, SANITIZATION_MODES } from '../src/engine/constants.js';
import { SYNTHETIC_INCIDENT_SAMPLE } from '../src/samples/cyberIncident.js';

describe('Regression Bug Fixes: Phone Boundaries & Aadhaar Classification', () => {
  it('prevents phone detection inside alphanumeric incident IDs, reference tags, and case numbers', () => {
    const text = `
      Incident logged as #IR-2026-8841 in ticketing system.
      Other tickets: TICKET-1234-5678, CASE_9876-5432, REF#2026-0012, BUILD-9901-2233.
      Real emergency mobile: +91 98765 43210.
    `;

    const phones = detectPhones(text);
    // Only the real mobile number should be detected
    expect(phones).toHaveLength(1);
    expect(phones[0].value).toBe('+91 98765 43210');

    // Ensure none of the references were matched
    const phoneValues = phones.map((p) => p.value);
    expect(phoneValues).not.toContain('2026-8841');
    expect(phoneValues).not.toContain('1234-5678');
    expect(phoneValues).not.toContain('9876-5432');
  });

  it('verifies that 9000 1234 5675 is a valid Verhoeff Aadhaar and not detected as phone', () => {
    const validAadhaar = '9000 1234 5675';
    expect(validateVerhoeff(validAadhaar)).toBe(true);

    const aadhaarDetections = detectAadhaar(validAadhaar);
    expect(aadhaarDetections).toHaveLength(1);
    expect(aadhaarDetections[0].type).toBe(ENTITY_TYPES.AADHAAR);

    const phoneDetections = detectPhones(validAadhaar);
    expect(phoneDetections).toHaveLength(0);
  });

  it('ensures invalid Aadhaar candidate (e.g. 9000 1234 5678) is not falsely classified as a phone', () => {
    const invalidChecksum = '9000 1234 5678';
    expect(validateVerhoeff(invalidChecksum)).toBe(false);

    // Rejected by Aadhaar due to invalid Verhoeff checksum
    expect(detectAadhaar(invalidChecksum)).toHaveLength(0);

    // MUST NOT fall back to being classified as a phone
    expect(detectPhones(invalidChecksum)).toHaveLength(0);
  });

  it('accurately sanitizes the synthetic cyber incident sample without false classifications', () => {
    const result = sanitizeText(SYNTHETIC_INCIDENT_SAMPLE, { mode: SANITIZATION_MODES.FULL_MASK });

    // Verify exact expected entity distributions:
    expect(result.counts[ENTITY_TYPES.EMAIL]).toBe(4);
    expect(result.counts[ENTITY_TYPES.IP_ADDRESS]).toBe(5);
    expect(result.counts[ENTITY_TYPES.PAN]).toBe(3);
    expect(result.counts[ENTITY_TYPES.CREDIT_CARD]).toBe(3);
    expect(result.counts[ENTITY_TYPES.AADHAAR]).toBe(2);
    expect(result.counts[ENTITY_TYPES.PHONE]).toBe(3);

    expect(result.totalEntities).toBe(20);

    // Crucial check: Incident tag #IR-2026-8841 MUST remain intact and NOT be redacted as a phone
    expect(result.sanitized).toContain('#IR-2026-8841');
    expect(result.sanitized).not.toContain('#IR-[REDACTED: PHONE]');
    expect(result.sanitized).not.toContain('[REDACTED: PHONE]-8841');

    // Both Aadhaar numbers are redacted as Aadhaar, NOT phone
    expect(result.sanitized).not.toContain('9000 1234 5675');
    expect(result.sanitized).not.toContain('3675-9832-4012');
  });
});

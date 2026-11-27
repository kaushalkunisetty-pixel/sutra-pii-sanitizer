import { describe, it, expect } from 'vitest';
import { validatePAN, detectPAN } from '../src/engine/detectors/pan.js';

describe('Indian PAN Detector', () => {
  it('validates standard 10-character PAN syntax and entity status 4th character', () => {
    expect(validatePAN('ABCDE1234F')).toBe(false); // E is not a valid 4th char
    expect(validatePAN('ABCZE1234F')).toBe(false); // Z is not a valid 4th char
    expect(validatePAN('ABCPD1234F')).toBe(true);  // 4th char is P (Person)
    expect(validatePAN('AAACR5432K')).toBe(true);  // 4th char is C (Company)
    expect(validatePAN('BBNHF9012L')).toBe(true);  // 4th char is H (HUF)
    expect(validatePAN('ABCDE12345')).toBe(false); // Ends in digit
    expect(validatePAN('ABCD12345E')).toBe(false); // Only 4 letters at start
    expect(validatePAN('ABCDE1234')).toBe(false);  // Too short
  });

  it('detects PAN numbers within text with case-insensitivity', () => {
    const text = `
      Taxpayer account: ABCPD1234F, corporate entity: aaacr5432k.
      Reference code: ZZZEE9999Z should not match (invalid 4th char).
    `;

    const detections = detectPAN(text);
    expect(detections).toHaveLength(2);

    expect(detections[0].value).toBe('ABCPD1234F');
    expect(detections[0].normalized).toBe('ABCPD1234F');

    expect(detections[1].value).toBe('aaacr5432k');
    expect(detections[1].normalized).toBe('AAACR5432K');
  });
});

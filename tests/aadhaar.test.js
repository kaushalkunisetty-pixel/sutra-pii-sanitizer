import { describe, it, expect } from 'vitest';
import { validateVerhoeff, generateVerhoeff, detectAadhaar } from '../src/engine/detectors/aadhaar.js';

describe('Aadhaar Detector & Verhoeff Algorithm', () => {
  // Generate verifiable test vectors
  const base1 = '90001234567';
  const valid1 = generateVerhoeff(base1); // 12-digit valid

  const base2 = '36759832401';
  const valid2 = generateVerhoeff(base2);

  it('correctly calculates and validates Verhoeff checksum', () => {
    expect(validateVerhoeff(valid1)).toBe(true);
    expect(validateVerhoeff(valid2)).toBe(true);

    // Corrupt one digit
    const lastDigit = parseInt(valid1.slice(-1), 10);
    const corrupted = valid1.slice(0, -1) + String((lastDigit + 1) % 10);
    expect(validateVerhoeff(corrupted)).toBe(false);
  });

  it('detects Aadhaar candidates with valid format and checksum', () => {
    const formatted1 = `${valid1.slice(0, 4)} ${valid1.slice(4, 8)} ${valid1.slice(8, 12)}`;
    const formatted2 = `${valid2.slice(0, 4)}-${valid2.slice(4, 8)}-${valid2.slice(8, 12)}`;

    const text = `
      Verification document presented: Aadhaar ID ${formatted1}.
      Secondary holder: ${formatted2}.
      Invalid Aadhaar starting with 0: 0123 4567 8901 (rejected).
      Invalid Aadhaar starting with 1: 1234 5678 9012 (rejected).
    `;

    const detections = detectAadhaar(text);
    expect(detections).toHaveLength(2);

    expect(detections[0].value).toBe(formatted1);
    expect(detections[0].normalized).toBe(valid1);

    expect(detections[1].value).toBe(formatted2);
    expect(detections[1].normalized).toBe(valid2);
  });
});

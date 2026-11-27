import { describe, it, expect } from 'vitest';
import { validateLuhn, detectCreditCards } from '../src/engine/detectors/creditCard.js';

describe('Credit Card Detector & Luhn Algorithm', () => {
  // Known valid Luhn test numbers (synthetic test vectors)
  const validCards = [
    '4532015112830366', // 16-digit Visa synthetic
    '4532-0151-1283-0366', // Hyphenated
    '4532 0151 1283 0366', // Spaced
    '5425233430109903', // 16-digit MasterCard synthetic
    '378282246310005',  // 15-digit Amex synthetic
    '3782-822463-10005', // Amex formatted
    '6011111111111117', // 16-digit Discover synthetic
  ];

  const invalidCards = [
    '4532015112830367', // Last digit corrupted (fails Luhn)
    '1234567890123456', // Random 16 digits (fails Luhn)
    '9999-9999-9999-9999', // Fails Luhn
    '12345',            // Too short
    '123456789012345678901', // Too long
  ];

  it('correctly validates numbers via Luhn mod-10 algorithm', () => {
    for (const card of validCards) {
      expect(validateLuhn(card)).toBe(true);
    }

    for (const badCard of invalidCards) {
      expect(validateLuhn(badCard)).toBe(false);
    }
  });

  it('detects valid credit cards in incident text and ignores invalid ones', () => {
    const text = `
      Customer reported transaction on card 4532-0151-1283-0366 at terminal 1234567890123456.
      Alternate backup card: 5425 2334 3010 9903.
      Serial tracking number 9999-9999-9999-9999 should NOT be flagged as credit card.
    `;

    const detections = detectCreditCards(text);
    expect(detections).toHaveLength(2);

    expect(detections[0].value).toBe('4532-0151-1283-0366');
    expect(detections[0].normalized).toBe('4532015112830366');

    expect(detections[1].value).toBe('5425 2334 3010 9903');
    expect(detections[1].normalized).toBe('5425233430109903');
  });
});

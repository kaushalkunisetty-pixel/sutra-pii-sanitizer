import { describe, it, expect } from 'vitest';
import { sanitizeCSV } from '../src/engine/pipeline.js';
import { parseCSV } from '../src/engine/parsers/csvParser.js';
import { detectAllEntities } from '../src/engine/detectors/index.js';
import { SANITIZATION_MODES, ENTITY_TYPES } from '../src/engine/constants.js';
import { Pseudonymizer } from '../src/engine/sanitizers/pseudonymizer.js';
import { SYNTHETIC_CSV_SAMPLE } from '../src/samples/cyberIncident.js';

describe('CSV Highlighting & Header Boundary Integrity', () => {
  it('never detects or highlights column headers such as Email_Address, PAN_Number, Contact_Phone', () => {
    const csv = `Email_Address,Contact_Phone,PAN_Number,Aadhaar_ID,Billing_IP,Credit_Card
alex.turner@cyber-defense.io,+91 98765 43210,ABCPD1234F,9000 1234 5675,192.168.1.105,4532-0151-1283-0366`;

    const headerLength = 'Email_Address,Contact_Phone,PAN_Number,Aadhaar_ID,Billing_IP,Credit_Card'.length;
    const result = sanitizeCSV(csv, { mode: SANITIZATION_MODES.FULL_MASK, hasHeader: true });

    // Detections should strictly be from the data row (row 1), never row 0
    expect(result.detections).toHaveLength(6);

    for (const d of result.detections) {
      expect(d.row).toBe(1);
      // Absolute start offset MUST be greater than header length
      expect(d.start).toBeGreaterThan(headerLength);
      // Absolute slice of the raw CSV string at [d.start, d.end] MUST match the exact cell PII value
      const sliced = csv.slice(d.start, d.end);
      expect(sliced).toBe(d.value);
    }

    // Ensure headers in sanitized output are unchanged
    const parsedSanitized = parseCSV(result.sanitized);
    expect(parsedSanitized[0]).toEqual([
      'Email_Address',
      'Contact_Phone',
      'PAN_Number',
      'Aadhaar_ID',
      'Billing_IP',
      'Credit_Card',
    ]);
  });

  it('correctly maps character offsets for quoted cells with internal commas', () => {
    const csv = `ID,Requester_Info,IP_Address
1,"Name: John Doe, Email: john.doe@cyber-defense.io",192.168.1.10`;

    const result = sanitizeCSV(csv, { mode: SANITIZATION_MODES.FULL_MASK });
    expect(result.detections).toHaveLength(2);

    const emailDetection = result.detections.find((d) => d.type === ENTITY_TYPES.EMAIL);
    expect(emailDetection).toBeDefined();
    expect(emailDetection.value).toBe('john.doe@cyber-defense.io');

    // Slicing raw CSV at mapped offsets must extract the exact email
    expect(csv.slice(emailDetection.start, emailDetection.end)).toBe('john.doe@cyber-defense.io');
  });
});

describe('Safe Synthetic Pseudonyms & Zero Detector Collision', () => {
  it('generates clearly synthetic category-specific placeholders (EMAIL_01, PHONE_01, etc.)', () => {
    const pseudo = new Pseudonymizer();

    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.EMAIL, value: 'user1@test.com' })).toBe('EMAIL_01');
    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.EMAIL, value: 'user2@test.com' })).toBe('EMAIL_02');

    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.PHONE, value: '+91 98765 43210' })).toBe('PHONE_01');
    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.PAN, value: 'ABCPD1234F' })).toBe('PAN_01');
    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.AADHAAR, value: '9000 1234 5675' })).toBe('AADHAAR_01');
    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.CREDIT_CARD, value: '4532-0151-1283-0366' })).toBe('CARD_01');
    expect(pseudo.getPseudonym({ type: ENTITY_TYPES.IP_ADDRESS, value: '192.168.1.105' })).toBe('IP_01');
  });

  it('guarantees identical placeholders for repeated identifiers across CSV rows', () => {
    const pseudo = new Pseudonymizer();
    const result = sanitizeCSV(SYNTHETIC_CSV_SAMPLE, {
      mode: SANITIZATION_MODES.PSEUDONYMIZE,
      pseudonymizer: pseudo,
    });

    const parsed = parseCSV(result.sanitized);
    // Row 0 is header
    expect(parsed[0][2]).toBe('Email_Address');

    // Row 1 (Rajesh Sharma)
    const row1Email = parsed[1][2];
    const row1Phone = parsed[1][3];
    const row1Pan = parsed[1][4];
    const row1Aadhaar = parsed[1][5];
    const row1IP = parsed[1][6];
    const row1Card = parsed[1][7];

    expect(row1Email).toBe('EMAIL_01');
    expect(row1Phone).toBe('PHONE_01');
    expect(row1Pan).toBe('PAN_01');
    expect(row1Aadhaar).toBe('AADHAAR_01');
    expect(row1IP).toBe('IP_01');
    expect(row1Card).toBe('CARD_01');

    // Row 2 (Priya Nair) has distinct values
    expect(parsed[2][2]).toBe('EMAIL_02');
    expect(parsed[2][3]).toBe('PHONE_02');
    expect(parsed[2][4]).toBe('PAN_02');
    expect(parsed[2][5]).toBe('AADHAAR_02');
    expect(parsed[2][6]).toBe('IP_02');
    expect(parsed[2][7]).toBe('CARD_02');

    // Row 3 (Rajesh Sharma Repeat) MUST have identical placeholders to Row 1
    expect(parsed[3][2]).toBe(row1Email);
    expect(parsed[3][3]).toBe(row1Phone);
    expect(parsed[3][4]).toBe(row1Pan);
    expect(parsed[3][5]).toBe(row1Aadhaar);
    expect(parsed[3][6]).toBe(row1IP);
    expect(parsed[3][7]).toBe(row1Card);
  });

  it('ensures synthetic placeholders do not trigger any PII detectors', () => {
    const placeholderText = `
      Audit summary:
      Assigned identities: EMAIL_01, EMAIL_02, EMAIL_99.
      Telephone aliases: PHONE_01, PHONE_02, PHONE_99.
      Tax tokens: PAN_01, PAN_02, PAN_99.
      National tokens: AADHAAR_01, AADHAAR_02, AADHAAR_99.
      Card tokens: CARD_01, CARD_02, CARD_99.
      Network tokens: IP_01, IP_02, IP_99.
    `;

    const detections = detectAllEntities(placeholderText);
    expect(detections).toHaveLength(0);
  });
});

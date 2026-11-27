import { describe, it, expect } from 'vitest';
import { sanitizeText, sanitizeCSV } from '../src/engine/pipeline.js';
import { SANITIZATION_MODES, ENTITY_TYPES } from '../src/engine/constants.js';
import { Pseudonymizer } from '../src/engine/sanitizers/pseudonymizer.js';
import { generateVerhoeff } from '../src/engine/detectors/aadhaar.js';

describe('Edge Cases & Stress Tests', () => {
  it('handles empty, whitespace-only, and malformed inputs gracefully without throwing', () => {
    expect(sanitizeText('').totalEntities).toBe(0);
    expect(sanitizeText(null).totalEntities).toBe(0);
    expect(sanitizeText(undefined).totalEntities).toBe(0);
    expect(sanitizeText('    \n\t   ').sanitized).toBe('    \n\t   ');
    expect(sanitizeCSV('').totalEntities).toBe(0);
  });

  it('guarantees identical pseudonyms across 50 repeated occurrences with mixed casing', () => {
    const pseudo = new Pseudonymizer();
    const emails = [];
    for (let i = 0; i < 50; i++) {
      // Alternate casing
      emails.push(i % 2 === 0 ? 'security.lead@acme-corp.io' : 'SECURITY.LEAD@ACME-CORP.IO');
    }
    const text = emails.join(' and ');
    const result = sanitizeText(text, {
      mode: SANITIZATION_MODES.PSEUDONYMIZE,
      pseudonymizer: pseudo,
    });

    expect(result.counts[ENTITY_TYPES.EMAIL]).toBe(50);
    const assignedTokens = result.sanitized.split(' and ');
    expect(assignedTokens).toHaveLength(50);

    // Every single occurrence must have the exact same synthetic placeholder
    const firstToken = assignedTokens[0];
    expect(firstToken).toBe('EMAIL_01');
    for (const token of assignedTokens) {
      expect(token).toBe('EMAIL_01');
    }
  });

  it('correctly handles Aadhaar formatted as 12 continuous digits, spaced, or hyphenated', () => {
    const raw12 = generateVerhoeff('98765012345');
    const spaced = `${raw12.slice(0, 4)} ${raw12.slice(4, 8)} ${raw12.slice(8, 12)}`;
    const hyphenated = `${raw12.slice(0, 4)}-${raw12.slice(4, 8)}-${raw12.slice(8, 12)}`;

    const text = `Record A: ${raw12}, Record B: ${spaced}, Record C: ${hyphenated}.`;
    const result = sanitizeText(text, { mode: SANITIZATION_MODES.FULL_MASK });

    expect(result.counts[ENTITY_TYPES.AADHAAR]).toBe(3);
    expect(result.sanitized).toBe(
      'Record A: [REDACTED: AADHAAR], Record B: [REDACTED: AADHAAR], Record C: [REDACTED: AADHAAR].'
    );
  });

  it('handles multi-line CSV with embedded commas, quotes, and newlines containing PII in cells', () => {
    const rawCSV = `TicketID,Requester,Incident_Details,Assigned_Engineer
T-9901,alex.turner@cyber-defense.io,"Server 192.168.1.100 crashed after receiving payload from IP 10.0.0.15.
Contact +1-555-0199 for log dumps.",dev-oncall@cyber-defense.io`;

    const result = sanitizeCSV(rawCSV, { mode: SANITIZATION_MODES.FULL_MASK });
    expect(result.counts[ENTITY_TYPES.EMAIL]).toBe(2);
    expect(result.counts[ENTITY_TYPES.IP_ADDRESS]).toBe(2);
    expect(result.counts[ENTITY_TYPES.PHONE]).toBe(1);
    expect(result.totalEntities).toBe(5);

    expect(result.sanitized).toContain('[REDACTED: EMAIL]');
    expect(result.sanitized).toContain('[REDACTED: IP_ADDRESS]');
    expect(result.sanitized).toContain('[REDACTED: PHONE]');
    // Headers must remain intact
    expect(result.sanitized).toContain('TicketID,Requester,Incident_Details,Assigned_Engineer');
  });
});

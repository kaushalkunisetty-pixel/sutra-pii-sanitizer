import { describe, it, expect, vi } from 'vitest';
import {
  sanitizeText,
  sanitizeCSV,
  analyzeText,
  redactTextAnalysis,
  analyzeCSV,
  redactCSVAnalysis,
} from '../src/engine/pipeline.js';
import { parseCSV } from '../src/engine/parsers/csvParser.js';
import { Pseudonymizer } from '../src/engine/sanitizers/pseudonymizer.js';
import { ENTITY_TYPES, SANITIZATION_MODES } from '../src/engine/constants.js';
import { SYNTHETIC_INCIDENT_SAMPLE, SYNTHETIC_CSV_SAMPLE } from '../src/samples/cyberIncident.js';

describe('Analysis Cache Reuse & State Transitions', () => {
  it('redactTextAnalysis produces identical output to sanitizeText across all modes and filters', () => {
    const analysis = analyzeText(SYNTHETIC_INCIDENT_SAMPLE);

    for (const mode of Object.values(SANITIZATION_MODES)) {
      const p1 = new Pseudonymizer();
      const p2 = new Pseudonymizer();
      const direct = sanitizeText(SYNTHETIC_INCIDENT_SAMPLE, { mode, pseudonymizer: p1 });
      const cached = redactTextAnalysis(analysis, { mode, pseudonymizer: p2 });

      expect(cached.sanitized).toBe(direct.sanitized);
      expect(cached.totalEntities).toBe(direct.totalEntities);
      expect(cached.counts).toEqual(direct.counts);
      expect(cached.detections).toEqual(direct.detections);
    }

    const emailOnly = new Set([ENTITY_TYPES.EMAIL]);
    const directFiltered = sanitizeText(SYNTHETIC_INCIDENT_SAMPLE, { enabledTypes: emailOnly });
    const cachedFiltered = redactTextAnalysis(analysis, { enabledTypes: emailOnly });
    expect(cachedFiltered.sanitized).toBe(directFiltered.sanitized);
    expect(cachedFiltered.totalEntities).toBe(directFiltered.counts[ENTITY_TYPES.EMAIL]);
  });

  it('redactCSVAnalysis produces identical output to sanitizeCSV across modes and filters', () => {
    const analysis = analyzeCSV(SYNTHETIC_CSV_SAMPLE);

    for (const mode of Object.values(SANITIZATION_MODES)) {
      const p1 = new Pseudonymizer();
      const p2 = new Pseudonymizer();
      const direct = sanitizeCSV(SYNTHETIC_CSV_SAMPLE, { mode, pseudonymizer: p1 });
      const cached = redactCSVAnalysis(analysis, { mode, pseudonymizer: p2 });

      expect(cached.sanitized).toBe(direct.sanitized);
      expect(cached.totalEntities).toBe(direct.totalEntities);
      expect(cached.counts).toEqual(direct.counts);
    }

    const panOnly = new Set([ENTITY_TYPES.PAN]);
    const directFiltered = sanitizeCSV(SYNTHETIC_CSV_SAMPLE, { enabledTypes: panOnly });
    const cachedFiltered = redactCSVAnalysis(analysis, { enabledTypes: panOnly });
    expect(cachedFiltered.sanitized).toBe(directFiltered.sanitized);
    expect(cachedFiltered.totalEntities).toBe(3);
  });

  it('Pseudonymizer.reset() resets counters so new documents restart at _01', () => {
    const p = new Pseudonymizer();
    const first = sanitizeText('alice@example.com', { mode: SANITIZATION_MODES.PSEUDONYMIZE, pseudonymizer: p });
    expect(first.sanitized).toBe('EMAIL_01');

    const second = sanitizeText('bob@example.com', { mode: SANITIZATION_MODES.PSEUDONYMIZE, pseudonymizer: p });
    expect(second.sanitized).toBe('EMAIL_02');

    p.reset();
    const afterReset = sanitizeText('carol@example.com', { mode: SANITIZATION_MODES.PSEUDONYMIZE, pseudonymizer: p });
    expect(afterReset.sanitized).toBe('EMAIL_01');
  });

  it('handles empty and non-string inputs safely across analyze and sanitize APIs', () => {
    for (const bad of ['', null, undefined]) {
      const txtRes = sanitizeText(bad);
      expect(txtRes.sanitized).toBe('');
      expect(txtRes.totalEntities).toBe(0);
      expect(txtRes.detections).toEqual([]);

      const csvRes = sanitizeCSV(bad);
      expect(csvRes.sanitized).toBe('');
      expect(csvRes.totalEntities).toBe(0);
      expect(csvRes.detections).toEqual([]);
    }
  });
});

describe('Large Document & CSV Integrity', () => {
  it('processes a 100 KB synthetic document accurately', () => {
    const repeats = Math.ceil((100 * 1024) / SYNTHETIC_INCIDENT_SAMPLE.length);
    const largeText = Array(repeats).fill(SYNTHETIC_INCIDENT_SAMPLE).join('\n');
    const single = sanitizeText(SYNTHETIC_INCIDENT_SAMPLE);
    const large = sanitizeText(largeText);

    expect(large.totalEntities).toBe(single.totalEntities * repeats);
    expect(large.sanitized).not.toContain('r.sharma@cyber-defense.io');
    expect(large.sanitized).not.toContain('ABCPD1234F');
  });

  it('preserves CSV structure with escaped quotes, embedded commas, and multiline cells', () => {
    const complexCSV = [
      'Email_Address,Notes,PAN_Number',
      '"user@example.com","Line 1, ""quoted""\nLine 2 with 192.168.1.10",ABCPD1234F',
      '"second@example.com","Plain, comma",AAACR5432K',
    ].join('\n');

    const result = sanitizeCSV(complexCSV, { mode: SANITIZATION_MODES.FULL_MASK });
    const origRows = parseCSV(complexCSV);
    const outRows = parseCSV(result.sanitized);

    expect(outRows.length).toBe(origRows.length);
    expect(outRows[0]).toEqual(['Email_Address', 'Notes', 'PAN_Number']);
    expect(outRows[1][0]).toBe('[REDACTED: EMAIL]');
    expect(outRows[1][1]).toBe('Line 1, "quoted"\nLine 2 with [REDACTED: IP_ADDRESS]');
    expect(outRows[1][2]).toBe('[REDACTED: PAN]');
    expect(outRows[2][0]).toBe('[REDACTED: EMAIL]');
    expect(outRows[2][1]).toBe('Plain, comma');
  });
});

describe('Security & Malformed Input Resilience', () => {
  it('handles HTML/script-like content without executing or corrupting adjacent PII redaction', () => {
    const xssPayload = '<script>alert("xss")</script> Contact: r.sharma@cyber-defense.io <img src=x onerror=alert(1)>';
    const result = sanitizeText(xssPayload, { mode: SANITIZATION_MODES.FULL_MASK });

    expect(result.sanitized).toBe('<script>alert("xss")</script> Contact: [REDACTED: EMAIL] <img src=x onerror=alert(1)>');
    expect(result.totalEntities).toBe(1);
  });

  it('handles malformed CSV with unclosed quotes and jagged rows without throwing', () => {
    const malformed = 'Header1,Header2\n"unclosed quote r.sharma@cyber-defense.io,col2\nonly_one_col';
    expect(() => sanitizeCSV(malformed)).not.toThrow();
    const res = sanitizeCSV(malformed);
    expect(res.totalEntities).toBe(1);
    expect(res.sanitized).toContain('[REDACTED: EMAIL]');
  });

  it('performs zero external network calls during text and CSV sanitization', () => {
    const fetchSpy = vi.fn();
    const originalFetch = globalThis.fetch;
    globalThis.fetch = fetchSpy;

    try {
      sanitizeText(SYNTHETIC_INCIDENT_SAMPLE, { mode: SANITIZATION_MODES.PSEUDONYMIZE });
      sanitizeCSV(SYNTHETIC_CSV_SAMPLE, { mode: SANITIZATION_MODES.PARTIAL_MASK });
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

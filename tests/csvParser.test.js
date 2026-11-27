import { describe, it, expect } from 'vitest';
import { parseCSV, serializeCSV } from '../src/engine/parsers/csvParser.js';
import { sanitizeCSV } from '../src/engine/pipeline.js';
import { SANITIZATION_MODES } from '../src/engine/constants.js';

describe('CSV Parser & Serializer', () => {
  it('parses basic and quoted CSV text with commas and escaped quotes', () => {
    const csv = 'id,name,notes\n1,"Doe, John","Called ""urgent"" regarding leak"\n2,Jane,Normal';
    const rows = parseCSV(csv);

    expect(rows).toHaveLength(3);
    expect(rows[0]).toEqual(['id', 'name', 'notes']);
    expect(rows[1]).toEqual(['1', 'Doe, John', 'Called "urgent" regarding leak']);
    expect(rows[2]).toEqual(['2', 'Jane', 'Normal']);
  });

  it('serializes rows back to CSV with proper quote escaping', () => {
    const rows = [
      ['user_id', 'contact', 'comment'],
      ['101', 'admin@corp.io', 'User, primary'],
      ['102', 'dev@corp.io', 'Say "hello"'],
    ];

    const serialized = serializeCSV(rows);
    expect(serialized).toBe('user_id,contact,comment\n101,admin@corp.io,"User, primary"\n102,dev@corp.io,"Say ""hello"""');
  });

  it('sanitizes CSV cells preserving column integrity and headers', () => {
    const csvInput = `EmployeeID,Email,IP_Address,PAN
E-101,john.doe@enterprise.com,192.168.1.55,ABCPD1234F
E-102,sarah.smith@enterprise.com,10.0.0.12,AAACR5432K`;

    const result = sanitizeCSV(csvInput, { mode: SANITIZATION_MODES.FULL_MASK });
    expect(result.counts.EMAIL).toBe(2);
    expect(result.counts.IP_ADDRESS).toBe(2);
    expect(result.counts.PAN).toBe(2);
    expect(result.totalEntities).toBe(6);

    const parsedSanitized = parseCSV(result.sanitized);
    // Header should be preserved
    expect(parsedSanitized[0]).toEqual(['EmployeeID', 'Email', 'IP_Address', 'PAN']);
    // Rows sanitized
    expect(parsedSanitized[1][1]).toBe('[REDACTED: EMAIL]');
    expect(parsedSanitized[1][2]).toBe('[REDACTED: IP_ADDRESS]');
    expect(parsedSanitized[1][3]).toBe('[REDACTED: PAN]');
  });
});

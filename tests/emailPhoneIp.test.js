import { describe, it, expect } from 'vitest';
import { detectEmails, validateEmail } from '../src/engine/detectors/email.js';
import { detectPhones, validatePhone } from '../src/engine/detectors/phone.js';
import { detectIPAddresses, validateIPv4, validateIPv6 } from '../src/engine/detectors/ipAddress.js';

describe('Email Detector', () => {
  it('validates emails including subdomains and plus addressing', () => {
    expect(validateEmail('alex.turner@cyber-defense.io')).toBe(true);
    expect(validateEmail('user+alerts@sub.domain.co.in')).toBe(true);
    expect(validateEmail('plainaddress')).toBe(false);
    expect(validateEmail('@missinguser.com')).toBe(false);
  });

  it('detects emails and trims trailing punctuation correctly', () => {
    const text = 'Contact lead dev at alex.turner@cyber-defense.io, or support@sutra.gov.in.';
    const results = detectEmails(text);
    expect(results).toHaveLength(2);
    expect(results[0].value).toBe('alex.turner@cyber-defense.io');
    expect(results[1].value).toBe('support@sutra.gov.in');
  });
});

describe('Phone Number Detector', () => {
  it('validates international and domestic phone numbers', () => {
    expect(validatePhone('+1-555-0199')).toBe(true);
    expect(validatePhone('+91 98765 43210')).toBe(true);
    expect(validatePhone('022-28475900')).toBe(true);
    // Reject dates
    expect(validatePhone('2026-11-27')).toBe(false);
  });

  it('detects phones without falsely catching isolated dates', () => {
    const text = `
      Incident logged on 2026-11-27. Dispatch caller: +91 98765 43210.
      US office: (555) 123-4567.
    `;
    const results = detectPhones(text);
    expect(results).toHaveLength(2);
    expect(results[0].value).toBe('+91 98765 43210');
    expect(results[1].value).toBe('(555) 123-4567');
  });
});

describe('IP Address Detector', () => {
  it('strictly validates IPv4 octet bounds (0-255)', () => {
    expect(validateIPv4('192.168.1.1')).toBe(true);
    expect(validateIPv4('10.0.0.254')).toBe(true);
    expect(validateIPv4('300.1.2.3')).toBe(false); // Out of bounds
    expect(validateIPv4('192.168.1.256')).toBe(false);
    expect(validateIPv4('192.168.01.1')).toBe(false); // Leading zero
  });

  it('validates standard and loopback IPv6 addresses', () => {
    expect(validateIPv6('::1')).toBe(true);
    expect(validateIPv6('fe80::1')).toBe(true);
    expect(validateIPv6('2001:0db8:85a3:0000:0000:8a2e:0370:7334')).toBe(true);
  });

  it('detects IPv4 and IPv6 in network trace text', () => {
    const text = `
      Ingress connection from 192.168.1.45 forwarded to internal gateway 10.0.4.1.
      IPv6 peer endpoint: fe80::1 established.
      Invalid IP 999.999.999.999 ignored.
    `;
    const results = detectIPAddresses(text);
    expect(results).toHaveLength(3);
    expect(results[0].value).toBe('192.168.1.45');
    expect(results[1].value).toBe('10.0.4.1');
    expect(results[2].value).toBe('fe80::1');
  });
});

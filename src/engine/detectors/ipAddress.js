import { ENTITY_TYPES } from '../constants.js';

/**
 * Validates an IPv4 address. Each of the 4 octets must be in 0..255.
 * @param {string} ip
 * @returns {boolean}
 */
export function validateIPv4(ip) {
  if (!ip || typeof ip !== 'string') return false;
  const parts = ip.split('.');
  if (parts.length !== 4) return false;

  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const num = parseInt(part, 10);
    if (num < 0 || num > 255) return false;
    // Disallow leading zeros for multi-digit octets (e.g. 01)
    if (part.length > 1 && part.startsWith('0')) return false;
  }
  return true;
}

/**
 * Validates an IPv6 address (standard, compressed, or loopback).
 * @param {string} ip
 * @returns {boolean}
 */
export function validateIPv6(ip) {
  if (!ip || typeof ip !== 'string') return false;
  const ipv6Pattern = /^(([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,7}:|([0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}|([0-9a-fA-F]{1,4}:){1,5}(:[0-9a-fA-F]{1,4}){1,2}|([0-9a-fA-F]{1,4}:){1,4}(:[0-9a-fA-F]{1,4}){1,3}|([0-9a-fA-F]{1,4}:){1,3}(:[0-9a-fA-F]{1,4}){1,4}|([0-9a-fA-F]{1,4}:){1,2}(:[0-9a-fA-F]{1,4}){1,5}|[0-9a-fA-F]{1,4}:((:[0-9a-fA-F]{1,4}){1,6})|:((:[0-9a-fA-F]{1,4}){1,7}|:)|fe80:(:[0-9a-fA-F]{0,4}){0,4}%[0-9a-zA-Z]{1,}|::(ffff(:0{1,4}){0,1}:){0,1}((25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9])\.){3,3}(25[0-5]|(2[0-4]|1{0,1}[0-9]){0,1}[0-9]))$/;
  return ipv6Pattern.test(ip.trim());
}

/**
 * Detects IPv4 and IPv6 addresses in text.
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectIPAddresses(text) {
  if (!text || typeof text !== 'string') return [];

  const results = [];

  // 1) IPv4 pattern: 4 dot-separated decimal numbers
  // Allowed to be followed by sentence punctuation (. , ; etc) but not by another digit or .digit
  const ipv4Regex = /(?<![\d.])\b((?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9]))\b(?!\d)(?!\.\d)/g;

  let match;
  while ((match = ipv4Regex.exec(text)) !== null) {
    const rawValue = match[1];
    if (validateIPv4(rawValue)) {
      results.push({
        type: ENTITY_TYPES.IP_ADDRESS,
        value: rawValue,
        start: match.index,
        end: match.index + rawValue.length,
        normalized: rawValue,
      });
    }
  }

  // 2) IPv6 pattern
  const ipv6Regex = /(?<![\w:])\b([0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){7}|(?:[0-9a-fA-F]{1,4}:){1,7}:|:(?::[0-9a-fA-F]{1,4}){1,7}|::1|fe80::[0-9a-fA-F]{1,4})\b(?!\w)(?!:\w)/g;

  while ((match = ipv6Regex.exec(text)) !== null) {
    const rawValue = match[0];
    if (validateIPv6(rawValue)) {
      results.push({
        type: ENTITY_TYPES.IP_ADDRESS,
        value: rawValue,
        start: match.index,
        end: match.index + rawValue.length,
        normalized: rawValue.toLowerCase(),
      });
    }
  }

  return results;
}

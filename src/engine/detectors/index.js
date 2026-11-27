import { detectCreditCards } from './creditCard.js';
import { detectAadhaar } from './aadhaar.js';
import { detectPAN } from './pan.js';
import { detectEmails } from './email.js';
import { detectPhones } from './phone.js';
import { detectIPAddresses } from './ipAddress.js';

export {
  detectCreditCards,
  detectAadhaar,
  detectPAN,
  detectEmails,
  detectPhones,
  detectIPAddresses,
};

// Priority weight for overlap resolution (higher index = higher priority)
const PRIORITY_MAP = {
  CREDIT_CARD: 60,
  AADHAAR: 50,
  PAN: 40,
  EMAIL: 30,
  IP_ADDRESS: 20,
  PHONE: 10,
};

/**
 * Runs all detectors on input text and resolves overlaps based on priority and span length.
 * @param {string} text
 * @returns {Array<{type: string, value: string, start: number, end: number, normalized: string}>}
 */
export function detectAllEntities(text) {
  if (!text || typeof text !== 'string') return [];

  // 1) Collect all raw candidate detections without intermediate spread arrays
  const rawDetections = detectCreditCards(text);
  const aadhaar = detectAadhaar(text);
  if (aadhaar.length > 0) rawDetections.push(...aadhaar);
  const pan = detectPAN(text);
  if (pan.length > 0) rawDetections.push(...pan);
  const emails = detectEmails(text);
  if (emails.length > 0) rawDetections.push(...emails);
  const ips = detectIPAddresses(text);
  if (ips.length > 0) rawDetections.push(...ips);
  const phones = detectPhones(text);
  if (phones.length > 0) rawDetections.push(...phones);

  if (rawDetections.length <= 1) return rawDetections;

  // 2) Sort candidates primarily by start index, then by priority descending, then by length descending
  rawDetections.sort((a, b) => {
    if (a.start !== b.start) {
      return a.start - b.start;
    }
    const prioA = PRIORITY_MAP[a.type] || 0;
    const prioB = PRIORITY_MAP[b.type] || 0;
    if (prioB !== prioA) {
      return prioB - prioA;
    }
    return (b.end - b.start) - (a.end - a.start);
  });

  // 3) Filter out overlaps using greedy non-conflicting interval scheduling
  const resolved = [];
  let lastEnd = -1;

  for (const candidate of rawDetections) {
    if (candidate.start >= lastEnd) {
      resolved.push(candidate);
      lastEnd = candidate.end;
    } else {
      // Overlap detected: compare with existing last entity
      const lastEntity = resolved[resolved.length - 1];
      const prioCurrent = PRIORITY_MAP[candidate.type] || 0;
      const prioLast = PRIORITY_MAP[lastEntity.type] || 0;

      // If current has strictly higher priority, replace
      if (prioCurrent > prioLast) {
        resolved.pop();
        resolved.push(candidate);
        lastEnd = candidate.end;
      }
      // Otherwise, the existing higher priority / earlier match takes precedence
    }
  }

  return resolved;
}

import { ENTITY_TYPES } from '../constants.js';

/**
 * Partially masks an email address while preserving the domain and first/last mailbox chars.
 * Example: 'alex.turner@cyber-defense.io' -> 'a***r@cyber-defense.io'
 * @param {string} email
 * @returns {string}
 */
export function maskEmail(email) {
  const atIndex = email.indexOf('@');
  if (atIndex <= 0) return '***@***.***';

  const user = email.slice(0, atIndex);
  const domain = email.slice(atIndex);

  if (user.length <= 1) {
    return `*${domain}`;
  } else if (user.length === 2) {
    return `${user[0]}*${domain}`;
  } else {
    return `${user[0]}***${user[user.length - 1]}${domain}`;
  }
}

/**
 * Partially masks a credit card number, preserving the last 4 digits (PCI-DSS style).
 * Example: '4532-0151-1283-0366' -> '****-****-****-0366'
 * @param {string} raw
 * @returns {string}
 */
export function maskCreditCard(raw) {
  const digitsOnly = raw.replace(/\D/g, '');
  if (digitsOnly.length < 4) return '****';

  const last4 = digitsOnly.slice(-4);

  // If formatted with spaces or hyphens, preserve group structure
  if (raw.includes('-')) {
    const parts = raw.split('-');
    const maskedParts = parts.map((part, idx) => {
      if (idx === parts.length - 1) {
        return part.length > 4 ? '*'.repeat(part.length - 4) + last4 : last4;
      }
      return '*'.repeat(part.length);
    });
    return maskedParts.join('-');
  } else if (raw.includes(' ')) {
    const parts = raw.split(' ');
    const maskedParts = parts.map((part, idx) => {
      if (idx === parts.length - 1) {
        return part.length > 4 ? '*'.repeat(part.length - 4) + last4 : last4;
      }
      return '*'.repeat(part.length);
    });
    return maskedParts.join(' ');
  }

  // Continuous digits
  return '*'.repeat(digitsOnly.length - 4) + last4;
}

/**
 * Partially masks an Indian Aadhaar number, preserving the last 4 digits (UIDAI style).
 * Example: '9876 5432 1098' -> 'XXXX XXXX 1098'
 * @param {string} raw
 * @returns {string}
 */
export function maskAadhaar(raw) {
  const digitsOnly = raw.replace(/\D/g, '');
  if (digitsOnly.length !== 12) return 'XXXX-XXXX-XXXX';

  const last4 = digitsOnly.slice(-4);
  if (raw.includes('-')) {
    return `XXXX-XXXX-${last4}`;
  } else if (raw.includes(' ')) {
    return `XXXX XXXX ${last4}`;
  }
  return `XXXXXXXX${last4}`;
}

/**
 * Partially masks an Indian PAN number.
 * Standard format: ABCPD1234F -> AB****34F
 * @param {string} pan
 * @returns {string}
 */
export function maskPAN(pan) {
  const clean = pan.trim().toUpperCase();
  if (clean.length !== 10) return '**********';
  return `${clean.slice(0, 2)}****${clean.slice(7)}`;
}

/**
 * Partially masks phone numbers, preserving the prefix and last digits.
 * Example: '+91 98765 43210' -> '+91-XXXXX-43210'
 * Example: '(555) 123-4567' -> '***-***-4567'
 * @param {string} phone
 * @returns {string}
 */
export function maskPhone(phone) {
  const digits = phone.replace(/\D/g, '');
  if (digits.length <= 4) return '***-****';

  if (phone.trim().startsWith('+')) {
    const plusIndex = phone.indexOf('+');
    const firstSpaceOrHyphen = phone.search(/[\s-]/);
    const countryCode = firstSpaceOrHyphen > plusIndex ? phone.slice(plusIndex, firstSpaceOrHyphen) : '+XX';

    // If Indian 10-digit mobile (+91), preserve 5-digit block
    if (countryCode === '+91' && digits.length >= 12) {
      const last5 = digits.slice(-5);
      return `${countryCode}-XXXXX-${last5}`;
    }

    const last4 = digits.slice(-4);
    return `${countryCode}-XXXXX-${last4}`;
  }

  const last4 = digits.slice(-4);
  return `***-***-${last4}`;
}

/**
 * Partially masks an IP address, hiding host octets while keeping network prefix.
 * Example: '192.168.1.100' -> '192.168.***.***'
 * @param {string} ip
 * @returns {string}
 */
export function maskIPAddress(ip) {
  if (ip.includes('.')) {
    const octets = ip.split('.');
    if (octets.length === 4) {
      return `${octets[0]}.${octets[1]}.***.***`;
    }
  } else if (ip.includes(':')) {
    const parts = ip.split(':');
    return `${parts[0]}:${parts[1] || '***'}:****:****:****`;
  }
  return '***.***.***.***';
}

/**
 * Applies partial mask based on entity type.
 * @param {{type: string, value: string}} entity
 * @returns {string}
 */
export function applyPartialMask(entity) {
  switch (entity.type) {
    case ENTITY_TYPES.CREDIT_CARD:
      return maskCreditCard(entity.value);
    case ENTITY_TYPES.AADHAAR:
      return maskAadhaar(entity.value);
    case ENTITY_TYPES.PAN:
      return maskPAN(entity.value);
    case ENTITY_TYPES.EMAIL:
      return maskEmail(entity.value);
    case ENTITY_TYPES.PHONE:
      return maskPhone(entity.value);
    case ENTITY_TYPES.IP_ADDRESS:
      return maskIPAddress(entity.value);
    default:
      return '********';
  }
}

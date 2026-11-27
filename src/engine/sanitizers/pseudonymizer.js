import { ENTITY_TYPES } from '../constants.js';

/**
 * Pseudonymizer class providing deterministic and consistent token replacement.
 * Generates clearly synthetic category-specific identifiers:
 * - EMAIL_01, EMAIL_02, ...
 * - PHONE_01, PHONE_02, ...
 * - PAN_01, PAN_02, ...
 * - AADHAAR_01, AADHAAR_02, ...
 * - CARD_01, CARD_02, ...
 * - IP_01, IP_02, ...
 *
 * All occurrences of an identical identifier receive the exact same synthetic pseudonym.
 * These placeholders do not trigger any PII detectors.
 */
export class Pseudonymizer {
  constructor() {
    this.cache = new Map();
    this.counters = {
      [ENTITY_TYPES.CREDIT_CARD]: 1,
      [ENTITY_TYPES.AADHAAR]: 1,
      [ENTITY_TYPES.PAN]: 1,
      [ENTITY_TYPES.EMAIL]: 1,
      [ENTITY_TYPES.PHONE]: 1,
      [ENTITY_TYPES.IP_ADDRESS]: 1,
    };
  }

  /**
   * Clears the current pseudonymization mapping state.
   */
  reset() {
    this.cache.clear();
    for (const key of Object.keys(this.counters)) {
      this.counters[key] = 1;
    }
  }

  /**
   * Generates a new synthetic value for an entity type.
   * Format: <CATEGORY>_<01..99>
   * @param {string} type
   * @param {number} index
   * @returns {string}
   */
  _generatePseudonym(type, index) {
    const padded = String(index).padStart(2, '0');
    switch (type) {
      case ENTITY_TYPES.CREDIT_CARD:
        return `CARD_${padded}`;
      case ENTITY_TYPES.AADHAAR:
        return `AADHAAR_${padded}`;
      case ENTITY_TYPES.PAN:
        return `PAN_${padded}`;
      case ENTITY_TYPES.EMAIL:
        return `EMAIL_${padded}`;
      case ENTITY_TYPES.PHONE:
        return `PHONE_${padded}`;
      case ENTITY_TYPES.IP_ADDRESS:
        return `IP_${padded}`;
      default:
        return `PII_${padded}`;
    }
  }

  /**
   * Obtains a consistent pseudonym for a detected entity.
   * If the entity has been seen before, returns the previously assigned pseudonym.
   * @param {{type: string, value: string, normalized?: string}} entity
   * @returns {string}
   */
  getPseudonym(entity) {
    const key = `${entity.type}:${entity.normalized || entity.value}`;

    if (this.cache.has(key)) {
      return this.cache.get(key);
    }

    const index = this.counters[entity.type] || 1;
    this.counters[entity.type] = index + 1;

    const pseudo = this._generatePseudonym(entity.type, index);
    this.cache.set(key, pseudo);
    return pseudo;
  }
}

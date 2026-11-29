import { utf8ToBytes } from '@sauth/crypto';
import type { Sap1PresentationPayload } from './schemas';

const SAP1_SIGNING_DOMAIN_PREFIX = 'SAP-1|presentation|v1\n';

function sortCanonicalValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortCanonicalValue);
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(record).sort()) {
      const entry = record[key];
      if (entry !== undefined) {
        sorted[key] = sortCanonicalValue(entry);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Produces deterministic, domain-separated bytes for SAP-1 presentation signing and verification.
 */
export function canonicalizeSap1Payload(payload: Sap1PresentationPayload): Uint8Array {
  const canonicalJson = JSON.stringify(sortCanonicalValue(payload));
  return utf8ToBytes(`${SAP1_SIGNING_DOMAIN_PREFIX}${canonicalJson}`);
}

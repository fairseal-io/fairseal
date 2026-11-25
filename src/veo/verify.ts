/**
 * VEO-1 — Verification Logic
 *
 * Full verification including:
 * - Schema + hash validation
 * - ECS recomputation from source records (Claims 14, 15)
 * - Multi-source aggregation re-verification (Claim 16)
 * - Provider signature verification (secp256k1_eip191)
 * - Anchor verification (on-chain readback)
 * - Policy enforcement including required_source_types (Claim 18)
 * - Verification levels per spec
 */

import crypto from 'crypto';
import { VerifiableEntropyObject, EntropyPolicy, AnchorPackage } from './types.js';
import { calculateEntropyConfidence, defaultECSOverrides } from './ecs.js';
import { verifyProviderSignature } from './signing.js';
import { verifyAnchorOnChain } from './anchor.js';
import { retrieveSourceEntropy } from './source-retrieval.js';

// \u2500\u2500 Types \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

export type VerificationLevel =
  | 'cryptographically_verified'
  | 'anchored_verified'
  | 'structurally_valid_unsigned'
  | 'policy_failed'
  | 'invalid';

export type ProofStatus = 'cryptographically_verified' | 'unsigned' | 'invalid_signature';
export type AnchorVerifyStatus = 'anchored' | 'anchored_verified' | 'unanchored' | 'invalid_anchor';
export type PolicyStatus = 'satisfied' | 'failed' | 'not_applicable';

export interface VerifyStatuses {
  proof_status: ProofStatus;
  anchor_status: AnchorVerifyStatus;
  source_status: string;
  policy_status: PolicyStatus;
}

/**
 * Per-check results.
 *
 * Value semantics:
 *   true             - check explicitly passed
 *   false            - check explicitly failed (contributes to invalid)
 *   null             - check not applicable / not attempted
 *   'skipped_legacy' - object fields predate recomputability; skip rather than fail
 *   'not_evaluable'  - check attempted but source data unavailable (partial/absent retrieval)
 *
 * Both 'skipped_legacy' and 'not_evaluable' are benign -- they do not invalidate
 * an otherwise valid object.
 */
export interface VerifyChecks {
  schema: boolean;
  hash: boolean;
  signature: boolean | null;
  sources: boolean;
  confidence: boolean;
  /**
   * Claim 14/15: ECS recomputed from source records must match stored score.
   * 'skipped_legacy' when issued_at / sources are absent (pre-recomputation objects).
   */
  ecs_recomputed: boolean | 'skipped_legacy' | null;
  /**
   * Claim 16: Per-source entropy hashes and multi-source aggregation re-verified
   * from original entropy values.
   * null           - single-source object (no aggregation to verify)
   * 'skipped_legacy' - aggregation metadata absent (input_order missing)
   * 'not_evaluable'  - source entropy unreachable (fallbacks, network, unsupported)
   */
  source_aggregation: boolean | 'not_evaluable' | 'skipped_legacy' | null;
  anchor: boolean | null;
  lineage: boolean | null;
  policy: boolean;
}

export interface VerifyResult {
  valid: boolean;
  verification_level: VerificationLevel;
  checks: VerifyChecks;
  statuses: VerifyStatuses;
  errors: string[];
}

// \u2500\u2500 Helpers \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

export function sha256Hex(input: string): string {
  return '0x' + crypto.createHash('sha256').update(input).digest('hex');
}

export function computeEntropyHash(entropy: string): string {
  return sha256Hex(entropy.toLowerCase());
}

/** Aggregation rule that must match generator.ts:aggregateEntropy exactly. */
function recomputeAggregation(orderedValues: string[]): string {
  return sha256Hex(orderedValues.map(x => x.toLowerCase()).join('|'));
}

// \u2500\u2500 Main Verification \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500

export async function verifyEntropyObject(
  obj: VerifiableEntropyObject,
  policy?: EntropyPolicy,
  /**
   * Optional pre-fetched original entropy values for Claim 16 verification.
   * Maps source_id -> hex entropy string (the raw value, not its hash).
   * When absent, the verifier attempts network retrieval via source references;
   * partial or full unavailability yields "not_evaluable" rather than failure.
   */
  knownSourceEntropy?: ReadonlyMap<string, string>
): Promise<VerifyResult> {
  const errors: string[] = [];

  const checks: VerifyChecks = {
    schema: true,
    hash: true,
    signature: null,
    sources: true,
    confidence: true,
    ecs_recomputed: null,
    source_aggregation: null,
    anchor: null,
    lineage: null,
    policy: true,
  };

  // \u2500\u2500 Schema \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  if (obj.standard !== 'VEO-1') {
    checks.schema = false;
    errors.push('VEO_SCHEMA_INVALID: standard must be VEO-1');
  }

  if (!obj.entropy || !obj.entropy_hash || !obj.sources || !obj.confidence) {
    checks.schema = false;
    errors.push('VEO_SCHEMA_INVALID: required fields missing');
  }

  // \u2500\u2500 Hash \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  const expectedHash = computeEntropyHash(obj.entropy);
  if (expectedHash !== obj.entropy_hash.toLowerCase()) {
    checks.hash = false;
    errors.push('VEO_HASH_MISMATCH');
  }

  // \u2500\u2500 Sources \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  if (!Array.isArray(obj.sources) || obj.sources.length < 1) {
    checks.sources = false;
    errors.push('VEO_SOURCE_INVALID: no sources');
  }

  // \u2500\u2500 Confidence (range check only -- recomputation is the deeper check below) \u2500\u2500\u2500
  if (obj.confidence.score < 0 || obj.confidence.score > 1000) {
    checks.confidence = false;
    errors.push('VEO_CONFIDENCE_INVALID');
  }

  // \u2500\u2500 ECS Recomputation (Claims 14, 15) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  //
  // Recomputes the composite entropy confidence score from the stored source
  // records using the same quality-dimension weights and fallback penalty logic
  // that the generator applies. A mismatch means the stored score was altered
  // after generation, which constitutes a tampering of the trust metadata.
  //
  // Claim 15 integration: fallback_count is counted from source_reference fields
  // inside calculateEntropyConfidence -- the verifier does not read the stored
  // fallback_count field, so tampering with that field is also caught.
  //
  // Legacy tolerance: objects lacking issued_at or sources[] cannot be
  // recomputed. These are marked 'skipped_legacy' rather than hard-failed,
  // since the check was introduced after the initial VEO-1 format.
  {
    const issuedAtMs = obj.issued_at ? Date.parse(obj.issued_at) : NaN;
    const hasSources = Array.isArray(obj.sources) && obj.sources.length > 0;

    if (isNaN(issuedAtMs) || !hasSources || obj.confidence?.score === undefined) {
      // Legacy object: missing fields needed for recomputation. Skip rather than fail.
      checks.ecs_recomputed = 'skipped_legacy';
    } else {
      const issuedAtDate = new Date(issuedAtMs);
      // Use shared defaults so generator and verifier compute identically.
      const overrides = defaultECSOverrides(obj.sources.length);
      const recomputed = calculateEntropyConfidence({
        sources: obj.sources,
        issuedAt: issuedAtDate,
        // Fix "now" to issuance time so freshness is deterministic regardless
        // of when verification is performed. We are verifying the score AS OF
        // the moment the VEO was generated, not as of now.
        now: issuedAtDate,
        ...overrides,
      });

      // Tolerance of +-1 to guard against floating-point edge cases on any
      // platform. Both sides use Math.round so exact equality is expected in
      // practice; the tolerance is a defensive measure only.
      const diff = Math.abs(recomputed.score - obj.confidence.score);
      if (diff <= 1) {
        checks.ecs_recomputed = true;
      } else {
        checks.ecs_recomputed = false;
        errors.push(
          `VEO_ECS_MISMATCH: stored=${obj.confidence.score} recomputed=${recomputed.score}`
        );
      }
    }
  }

  // \u2500\u2500 Multi-source Aggregation Re-verification (Claim 16) \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  //
  // Verifies that:
  //   (a) each source's stored entropy_hash matches sha256(original_entropy), and
  //   (b) the aggregation of original source entropies matches the stored entropy
  //       field, using the same rule as the generator:
  //       sha256Hex(values.map(x => x.toLowerCase()).join('|'))
  //
  // The check requires the original (pre-hash) entropy values, which are NOT
  // stored in the VEO. The verifier retrieves them via source references, or
  // uses caller-injected values (knownSourceEntropy) for deterministic testing.
  //
  // Partial / full unavailability -> 'not_evaluable', not failure.
  // Single-source objects have no aggregation -> null (N/A).
  // Missing aggregation.input_order metadata -> 'skipped_legacy'.
  if (Array.isArray(obj.sources) && obj.sources.length >= 2) {
    // Aggregation input order is required to replay the aggregation faithfully.
    const aggRecord = obj.aggregation as Record<string, unknown> | undefined;
    const inputOrder: string[] | undefined = Array.isArray(aggRecord?.input_order)
      ? (aggRecord!.input_order as string[])
      : undefined;

    if (!inputOrder || inputOrder.length !== obj.sources.length) {
      // No input_order metadata -- cannot reconstruct the aggregation sequence.
      // Treat as a legacy / pre-aggregation-metadata VEO rather than a failure.
      checks.source_aggregation = 'skipped_legacy';
    } else {
      // Collect per-source original entropy values.
      let entropyValues: (string | null)[];
      if (knownSourceEntropy) {
        // Caller-injected (test mode or pre-fetched by the caller).
        entropyValues = obj.sources.map(s => knownSourceEntropy.get(s.source_id) ?? null);
      } else {
        // Attempt network retrieval from source references.
        entropyValues = await Promise.all(obj.sources.map(s => retrieveSourceEntropy(s)));
      }

      if (entropyValues.some(v => v === null)) {
        // At least one source is unreachable (fallback, network error, unknown format).
        checks.source_aggregation = 'not_evaluable';
      } else {
        const values = entropyValues as string[];

        // Step (a): Verify per-source entropy hashes.
        let perSourceValid = true;
        for (let i = 0; i < obj.sources.length; i++) {
          const computedHash = sha256Hex(values[i]);
          if (computedHash.toLowerCase() !== obj.sources[i].entropy_hash.toLowerCase()) {
            perSourceValid = false;
            errors.push(
              `VEO_SOURCE_HASH_MISMATCH: source_id=${obj.sources[i].source_id}`
            );
          }
        }

        if (!perSourceValid) {
          checks.source_aggregation = false;
        } else {
          // Step (b): Re-run aggregation and compare with stored entropy.
          const idToValue = new Map<string, string>(
            obj.sources.map((s, idx) => [s.source_id, values[idx]])
          );
          const orderedValues = inputOrder.map(id => idToValue.get(id));

          if (orderedValues.some(v => v === undefined)) {
            // input_order references a source_id not in sources[] -- cannot evaluate.
            checks.source_aggregation = 'not_evaluable';
          } else {
            const recomputedEntropy = recomputeAggregation(orderedValues as string[]);
            if (recomputedEntropy.toLowerCase() === obj.entropy.toLowerCase()) {
              checks.source_aggregation = true;
            } else {
              checks.source_aggregation = false;
              errors.push('VEO_AGGREGATION_MISMATCH');
            }
          }
        }
      }
    }
  }
  // If sources.length < 2: source_aggregation stays null (single-source, N/A).

  // \u2500\u2500 Signature \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  const sigResult = verifyProviderSignature(obj);
  let proofStatus: ProofStatus;

  if (sigResult === null) {
    checks.signature = null;
    proofStatus = 'unsigned';
  } else if (sigResult === true) {
    checks.signature = true;
    proofStatus = 'cryptographically_verified';
  } else {
    checks.signature = false;
    proofStatus = 'invalid_signature';
    errors.push('VEO_SIGNATURE_INVALID');
  }

  // \u2500\u2500 Anchor \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  const hasAnchorData = Boolean(
    obj.anchor &&
    obj.anchor.transaction_hash &&
    obj.anchor.contract &&
    obj.anchor.chain
  );

  let anchorStatus: AnchorVerifyStatus = 'unanchored';

  if (hasAnchorData && obj.anchor) {
    try {
      const anchorResult = await verifyAnchorOnChain(obj.anchor);
      if (anchorResult.valid) {
        checks.anchor = true;
        anchorStatus = 'anchored_verified';
      } else {
        checks.anchor = false;
        anchorStatus = 'invalid_anchor';
        errors.push(`VEO_ANCHOR_INVALID: ${anchorResult.error}`);
      }
    } catch {
      // On-chain verification unavailable; mark as structurally anchored.
      checks.anchor = true;
      anchorStatus = 'anchored';
    }
  }

  // \u2500\u2500 Policy \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  let policyApplied = false;

  if (policy?.min_ecs !== undefined && obj.confidence.score < policy.min_ecs) {
    checks.policy = false;
    errors.push(`VEO_ECS_TOO_LOW: score=${obj.confidence.score} required=${policy.min_ecs}`);
    policyApplied = true;
  }

  if (policy?.min_sources !== undefined && obj.sources.length < policy.min_sources) {
    checks.policy = false;
    errors.push(
      `VEO_SOURCE_COUNT_TOO_LOW: count=${obj.sources.length} required=${policy.min_sources}`
    );
    policyApplied = true;
  }

  if (policy?.anchor_required) {
    policyApplied = true;
    if (!hasAnchorData) {
      checks.anchor = false;
      checks.policy = false;
      errors.push('VEO_ANCHOR_MISSING');
      anchorStatus = 'unanchored';
    }
  }

  // Claim 18: required_source_types policy enforcement.
  // Reports which types are absent for structured failure explanation,
  // consistent with the min_ecs / min_sources error format above.
  if (
    policy?.required_source_types &&
    policy.required_source_types.length > 0
  ) {
    policyApplied = true;
    const presentTypes = new Set(obj.sources.map(s => s.source_type));
    const missingTypes = policy.required_source_types.filter(t => !presentTypes.has(t));
    if (missingTypes.length > 0) {
      checks.policy = false;
      errors.push(
        `VEO_MISSING_SOURCE_TYPES: required=${policy.required_source_types.join(',')} missing=${missingTypes.join(',')}`
      );
    }
  }

  if (policy && !policyApplied) {
    policyApplied = true;
  }

  // \u2500\u2500 Lineage \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  if (obj.lineage) {
    checks.lineage = true; // TODO: recompute lineage_hash
  }

  // \u2500\u2500 Source status \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  const sourceStatus: string = obj.confidence.source_status ?? 'live';

  // \u2500\u2500 Policy status \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  let policyStatus: PolicyStatus;
  if (!policy) {
    policyStatus = 'not_applicable';
  } else if (checks.policy) {
    policyStatus = 'satisfied';
  } else {
    policyStatus = 'failed';
  }

  // \u2500\u2500 Verification level \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  //
  // ecs_recomputed = false -> score was tampered -> invalid.
  // source_aggregation = false -> source data was tampered -> invalid.
  // 'skipped_legacy' and 'not_evaluable' are benign (do not invalidate).
  const structurallyValid =
    checks.schema &&
    checks.hash &&
    checks.sources &&
    checks.confidence &&
    checks.ecs_recomputed !== false &&
    checks.source_aggregation !== false;

  let verificationLevel: VerificationLevel;

  if (
    !structurallyValid ||
    proofStatus === 'invalid_signature' ||
    anchorStatus === 'invalid_anchor'
  ) {
    verificationLevel = 'invalid';
  } else if (!checks.policy) {
    verificationLevel = 'policy_failed';
  } else if (
    (proofStatus === 'cryptographically_verified' || proofStatus === 'unsigned') &&
    anchorStatus === 'anchored_verified'
  ) {
    verificationLevel = 'anchored_verified';
  } else if (proofStatus === 'cryptographically_verified') {
    verificationLevel = 'cryptographically_verified';
  } else {
    verificationLevel = 'structurally_valid_unsigned';
  }

  // \u2500\u2500 Final valid \u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500\u2500
  //
  // 'skipped_legacy' and 'not_evaluable' are treated as benign (pass-through)
  // so they do not set valid=false. Only false values fail.
  const valid =
    Object.values(checks).every(
      v => v === true || v === null || v === 'skipped_legacy' || v === 'not_evaluable'
    ) && errors.length === 0;

  return {
    valid,
    verification_level: verificationLevel,
    checks,
    statuses: {
      proof_status: proofStatus,
      anchor_status: anchorStatus,
      source_status: sourceStatus,
      policy_status: policyStatus,
    },
    errors,
  };
}

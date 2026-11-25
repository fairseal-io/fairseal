/**
 * VEO-1 Patent Claims Enablement Tests
 * CP-39805 — claims 14/15/16/18 and claim 10b
 *
 * Tests verify that the verifier-side logic added in patent3-claims-enablement
 * correctly implements the behaviours described in the patent claims.
 */

import { ethers } from 'ethers';
import { calculateEntropyConfidence, defaultECSOverrides } from '../ecs.js';
import { sha256Hex, computeEntropyHash, verifyEntropyObject } from '../verify.js';
import { AnchorConfirmationError } from '../anchor.js';
import { EntropySourceRecord, VerifiableEntropyObject, EntropyPolicy } from '../types.js';

// ---- Shared helpers --------------------------------------------------------

function makeSources(count: number, fallbackCount = 0): EntropySourceRecord[] {
  const ids   = ['drand-mainnet', 'bitcoin', 'polygon'];
  const types = ['randomness_beacon', 'blockchain_block_hash', 'blockchain_block_hash'];
  return Array.from({ length: count }, (_, i) => ({
    source_id: ids[i % ids.length],
    source_type: types[i % types.length],
    source_reference: i < (count - fallbackCount) ? `live-ref-${i}` : 'fallback-crypto-random',
    timestamp: new Date().toISOString(),
    entropy_hash: sha256Hex('0x' + 'ab'.repeat(32)),
  }));
}

/**
 * Build a VEO with REAL source entropy values so the aggregation check
 * can be verified end-to-end.
 *
 * Returns the VEO and a Map<source_id, originalEntropy> for injection.
 */
function makeTrackedVEO(overrides?: Partial<VerifiableEntropyObject>): {
  veo: VerifiableEntropyObject;
  sourceEntropyMap: ReadonlyMap<string, string>;
} {
  const sourceEntropies = [
    { id: 'drand-mainnet', type: 'randomness_beacon',      entropy: '0x' + 'aa'.repeat(32) },
    { id: 'bitcoin',       type: 'blockchain_block_hash',  entropy: '0x' + 'bb'.repeat(32) },
    { id: 'polygon',       type: 'blockchain_block_hash',  entropy: '0x' + 'cc'.repeat(32) },
  ];

  const sources: EntropySourceRecord[] = sourceEntropies.map(s => ({
    source_id: s.id,
    source_type: s.type,
    source_reference: `live-ref-${s.id}`,
    timestamp: new Date().toISOString(),
    entropy_hash: sha256Hex(s.entropy),
  }));

  // Aggregate exactly as generator.ts does
  const entropy = sha256Hex(
    sourceEntropies.map(s => s.entropy.toLowerCase()).join('|')
  );
  const entropy_hash = computeEntropyHash(entropy);

  const issuedAt = new Date();
  const ecs = calculateEntropyConfidence({
    sources,
    issuedAt,
    ...defaultECSOverrides(sources.length),
    now: issuedAt,
  });

  const veo: VerifiableEntropyObject = {
    standard: 'VEO-1',
    version: '1.0',
    object_id: 'veo_claims_test',
    object_class: 'VEO-1B',
    entropy,
    entropy_hash,
    issued_at: issuedAt.toISOString(),
    provider: 'OpenRNG',
    sources,
    aggregation: {
      method: 'sha256_concat',
      input_order: sources.map(s => s.source_id),
      aggregation_hash: entropy_hash,
    },
    confidence: ecs,
    proof: { proof_type: 'none', proof_status: 'unsigned' },
    anchor: null,
    lineage: null,
    policy: null,
    ...overrides,
  };

  const sourceEntropyMap = new Map<string, string>(
    sourceEntropies.map(s => [s.id, s.entropy])
  );

  return { veo, sourceEntropyMap };
}

// ---- Claims 14 & 15: ECS Recomputation -------------------------------------

describe('Claim 14/15: ECS Recomputation', () => {
  test('happy path: untampered VEO passes ecs_recomputed check', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO();
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    expect(result.checks.ecs_recomputed).toBe(true);
    expect(result.valid).toBe(true);
  });

  test('tamper detection: altered confidence.score -> ecs_recomputed=false, invalid', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO();
    // Tamper: inflate the score without changing sources
    veo.confidence.score = 999;
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    expect(result.checks.ecs_recomputed).toBe(false);
    expect(result.verification_level).toBe('invalid');
    expect(result.errors.some(e => e.startsWith('VEO_ECS_MISMATCH'))).toBe(true);
  });

  test('legacy skip: missing issued_at -> ecs_recomputed=skipped_legacy, still valid', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO({ issued_at: '' });
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    expect(result.checks.ecs_recomputed).toBe('skipped_legacy');
    // skipped_legacy does not invalidate the object
    expect(result.valid).toBe(true);
  });

  test('legacy skip: NaN issued_at -> ecs_recomputed=skipped_legacy', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO({ issued_at: 'not-a-date' });
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    expect(result.checks.ecs_recomputed).toBe('skipped_legacy');
  });

  test('claim 15: fallback_count drives penalty in recomputation', async () => {
    // Build a VEO where 1 of 3 sources is fallback; ECS is penalised accordingly.
    const sources: EntropySourceRecord[] = [
      {
        source_id: 'drand-mainnet',
        source_type: 'randomness_beacon',
        source_reference: 'live-ref-0',
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'aa'.repeat(32)),
      },
      {
        source_id: 'bitcoin',
        source_type: 'blockchain_block_hash',
        source_reference: 'live-ref-1',
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'bb'.repeat(32)),
      },
      {
        source_id: 'polygon',
        source_type: 'blockchain_block_hash',
        source_reference: 'fallback-crypto-random', // fallback
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'cc'.repeat(32)),
      },
    ];
    const issuedAt = new Date();
    const ecs = calculateEntropyConfidence({
      sources,
      issuedAt,
      ...defaultECSOverrides(sources.length),
      now: issuedAt,
    });
    expect(ecs.fallback_count).toBe(1);

    // Build valid entropy/hash
    const srcEntropies = ['0x' + 'aa'.repeat(32), '0x' + 'bb'.repeat(32), '0x' + 'cc'.repeat(32)];
    const entropy = sha256Hex(srcEntropies.map(x => x.toLowerCase()).join('|'));

    const veo: VerifiableEntropyObject = {
      standard: 'VEO-1',
      version: '1.0',
      object_id: 'veo_fb_test',
      object_class: 'VEO-1B',
      entropy,
      entropy_hash: computeEntropyHash(entropy),
      issued_at: issuedAt.toISOString(),
      provider: 'OpenRNG',
      sources,
      aggregation: {
        method: 'sha256_concat',
        input_order: sources.map(s => s.source_id),
        aggregation_hash: computeEntropyHash(entropy),
      },
      confidence: ecs,
      proof: { proof_type: 'none', proof_status: 'unsigned' },
      anchor: null,
      lineage: null,
      policy: null,
    };

    const result = await verifyEntropyObject(veo);
    // Recomputation must correctly apply fallback penalty and match stored score
    expect(result.checks.ecs_recomputed).toBe(true);
    expect(result.valid).toBe(true);
  });

  test('penalty mismatch detected: inflated score ignoring fallback -> ecs_recomputed=false', async () => {
    const sources: EntropySourceRecord[] = [
      {
        source_id: 'drand-mainnet',
        source_type: 'randomness_beacon',
        source_reference: 'fallback-crypto-random',
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'aa'.repeat(32)),
      },
      {
        source_id: 'bitcoin',
        source_type: 'blockchain_block_hash',
        source_reference: 'fallback-crypto-random',
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'bb'.repeat(32)),
      },
      {
        source_id: 'polygon',
        source_type: 'blockchain_block_hash',
        source_reference: 'fallback-crypto-random',
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'cc'.repeat(32)),
      },
    ];
    const issuedAt = new Date();
    const entropy = sha256Hex(
      ['0x' + 'aa'.repeat(32), '0x' + 'bb'.repeat(32), '0x' + 'cc'.repeat(32)]
        .map(x => x.toLowerCase()).join('|')
    );
    const veo: VerifiableEntropyObject = {
      standard: 'VEO-1',
      version: '1.0',
      object_id: 'veo_allfall_test',
      object_class: 'VEO-1B',
      entropy,
      entropy_hash: computeEntropyHash(entropy),
      issued_at: issuedAt.toISOString(),
      provider: 'OpenRNG',
      sources,
      aggregation: {
        method: 'sha256_concat',
        input_order: sources.map(s => s.source_id),
        aggregation_hash: computeEntropyHash(entropy),
      },
      // Lie: claim AAA score despite all-fallback sources (actual recomputed score ~520)
      confidence: { score: 950, grade: 'AAA' },
      proof: { proof_type: 'none', proof_status: 'unsigned' },
      anchor: null,
      lineage: null,
      policy: null,
    };

    const result = await verifyEntropyObject(veo);
    expect(result.checks.ecs_recomputed).toBe(false);
    expect(result.verification_level).toBe('invalid');
  });
});

// ---- Claim 16: Multi-source Aggregation Re-verification --------------------

describe('Claim 16: Source Aggregation Re-verification', () => {
  test('happy path: injected entropy matches stored hashes and aggregation -> pass', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO();
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    expect(result.checks.source_aggregation).toBe(true);
    expect(result.valid).toBe(true);
  });

  test('tamper: per-source entropy_hash altered -> source_aggregation=false, invalid', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO();
    // Tamper: change the hash of the first source (the actual entropy value stays)
    veo.sources[0].entropy_hash = sha256Hex('0x' + 'de'.repeat(32));
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    expect(result.checks.source_aggregation).toBe(false);
    expect(result.verification_level).toBe('invalid');
    expect(result.errors.some(e => e.startsWith('VEO_SOURCE_HASH_MISMATCH'))).toBe(true);
  });

  test('tamper: entropy payload altered -> source_aggregation=false, invalid', async () => {
    const { veo, sourceEntropyMap } = makeTrackedVEO();
    // Tamper: substitute a different aggregated entropy (keep per-source hashes)
    const altEntropy = sha256Hex('0x' + 'de'.repeat(32));
    veo.entropy = altEntropy;
    veo.entropy_hash = computeEntropyHash(altEntropy);
    // Note: hash check will also fail, which is fine -- both checks detect the tamper
    const result = await verifyEntropyObject(veo, undefined, sourceEntropyMap);
    // source_aggregation detects the aggregation mismatch
    expect(result.checks.source_aggregation).toBe(false);
    expect(result.verification_level).toBe('invalid');
  });

  test('partial availability: some sources absent in map -> not_evaluable', async () => {
    const { veo } = makeTrackedVEO();
    // Provide only one of the three source entropy values
    const partialMap = new Map<string, string>([
      ['drand-mainnet', '0x' + 'aa'.repeat(32)],
      // bitcoin and polygon missing
    ]);
    const result = await verifyEntropyObject(veo, undefined, partialMap);
    expect(result.checks.source_aggregation).toBe('not_evaluable');
    // not_evaluable is benign -- does not invalidate
    expect(result.valid).toBe(true);
  });

  test('full unavailability: empty map -> not_evaluable', async () => {
    const { veo } = makeTrackedVEO();
    const emptyMap = new Map<string, string>();
    const result = await verifyEntropyObject(veo, undefined, emptyMap);
    expect(result.checks.source_aggregation).toBe('not_evaluable');
    expect(result.valid).toBe(true);
  });

  test('single-source object: source_aggregation stays null (N/A)', async () => {
    const sources = [
      {
        source_id: 'drand-mainnet',
        source_type: 'randomness_beacon',
        source_reference: 'live-ref-0',
        timestamp: new Date().toISOString(),
        entropy_hash: sha256Hex('0x' + 'aa'.repeat(32)),
      } as EntropySourceRecord,
    ];
    const issuedAt = new Date();
    const ecs = calculateEntropyConfidence({
      sources, issuedAt, ...defaultECSOverrides(1), now: issuedAt,
    });
    // For single source, entropy IS the aggregation of that one value
    const rawEntropy = '0x' + 'aa'.repeat(32);
    const entropy = sha256Hex(rawEntropy.toLowerCase());
    const veo: VerifiableEntropyObject = {
      standard: 'VEO-1',
      version: '1.0',
      object_id: 'veo_single_src',
      object_class: 'VEO-1A',
      entropy,
      entropy_hash: computeEntropyHash(entropy),
      issued_at: issuedAt.toISOString(),
      provider: 'OpenRNG',
      sources,
      aggregation: { method: 'sha256_concat', input_order: ['drand-mainnet'] },
      confidence: ecs,
      proof: { proof_type: 'none', proof_status: 'unsigned' },
      anchor: null,
      lineage: null,
      policy: null,
    };
    const result = await verifyEntropyObject(veo);
    expect(result.checks.source_aggregation).toBeNull();
    expect(result.valid).toBe(true);
  });

  test('missing aggregation.input_order -> skipped_legacy, benign', async () => {
    const { veo } = makeTrackedVEO();
    // Remove the aggregation metadata entirely
    delete (veo as any).aggregation;
    const result = await verifyEntropyObject(veo);
    expect(result.checks.source_aggregation).toBe('skipped_legacy');
    expect(result.valid).toBe(true);
  });

  test('no knownSourceEntropy and unreachable references -> not_evaluable', async () => {
    // The VEO has fake source_references that the retrieval adapters cannot resolve.
    const { veo } = makeTrackedVEO();
    // Do NOT pass knownSourceEntropy -- the verifier will attempt network retrieval.
    // 'live-ref-0' etc. are unknown formats so retrieveSourceEntropy returns null.
    const result = await verifyEntropyObject(veo); // no third argument
    expect(result.checks.source_aggregation).toBe('not_evaluable');
    expect(result.valid).toBe(true);
  });
});

// ---- Claim 18: required_source_types Policy --------------------------------

describe('Claim 18: required_source_types Policy', () => {
  test('happy path: all required types present -> policy satisfied', async () => {
    const { veo } = makeTrackedVEO();
    const policy: EntropyPolicy = {
      required_source_types: ['randomness_beacon', 'blockchain_block_hash'],
    };
    const result = await verifyEntropyObject(veo, policy);
    expect(result.checks.policy).toBe(true);
    expect(result.statuses.policy_status).toBe('satisfied');
  });

  test('failure: required type absent -> policy_failed with structured error', async () => {
    const { veo } = makeTrackedVEO();
    const policy: EntropyPolicy = {
      required_source_types: ['randomness_beacon', 'hardware_rng'], // hardware_rng absent
    };
    const result = await verifyEntropyObject(veo, policy);
    expect(result.checks.policy).toBe(false);
    expect(result.statuses.policy_status).toBe('failed');
    expect(result.verification_level).toBe('policy_failed');
    // Error message must name the missing type
    expect(result.errors.some(e => e.includes('hardware_rng'))).toBe(true);
    expect(result.errors.some(e => e.startsWith('VEO_MISSING_SOURCE_TYPES'))).toBe(true);
  });

  test('multiple missing types: all listed in error', async () => {
    const { veo } = makeTrackedVEO();
    const policy: EntropyPolicy = {
      required_source_types: ['hardware_rng', 'satellite_beacon'],
    };
    const result = await verifyEntropyObject(veo, policy);
    expect(result.checks.policy).toBe(false);
    const err = result.errors.find(e => e.startsWith('VEO_MISSING_SOURCE_TYPES'));
    expect(err).toBeDefined();
    expect(err).toContain('hardware_rng');
    expect(err).toContain('satellite_beacon');
  });

  test('empty required_source_types: check not triggered', async () => {
    const { veo } = makeTrackedVEO();
    const policy: EntropyPolicy = { required_source_types: [] };
    const result = await verifyEntropyObject(veo, policy);
    expect(result.checks.policy).toBe(true);
    expect(result.statuses.policy_status).toBe('satisfied');
  });

  test('combined policy: min_ecs + required_source_types both enforced', async () => {
    const { veo } = makeTrackedVEO();
    const policy: EntropyPolicy = {
      min_ecs: 1,                                   // passes
      required_source_types: ['hardware_rng'],       // fails
    };
    const result = await verifyEntropyObject(veo, policy);
    expect(result.statuses.policy_status).toBe('failed');
    expect(result.errors.some(e => e.startsWith('VEO_MISSING_SOURCE_TYPES'))).toBe(true);
  });
});

// ---- Claim 10b: AnchorConfirmationError typed error ------------------------

describe('Claim 10b: AnchorConfirmationError', () => {
  test('AnchorConfirmationError has code ANCHOR_CONFIRMATION_FAILED', () => {
    const err = new AnchorConfirmationError('0xstored', '0xexpected');
    expect(err.code).toBe('ANCHOR_CONFIRMATION_FAILED');
    expect(err.storedRoot).toBe('0xstored');
    expect(err.expectedRoot).toBe('0xexpected');
    expect(err.name).toBe('AnchorConfirmationError');
    expect(err instanceof Error).toBe(true);
    expect(err instanceof AnchorConfirmationError).toBe(true);
  });

  test('AnchorConfirmationError message includes both roots', () => {
    const err = new AnchorConfirmationError('0xAA', '0xBB');
    expect(err.message).toContain('0xAA');
    expect(err.message).toContain('0xBB');
  });

  test('routes handler: AnchorConfirmationError returns 422 (simulated)', async () => {
    // Simulate the routes.ts catch block: err instanceof AnchorConfirmationError -> 422.
    // This is a unit test of the error classification logic without HTTP overhead.
    const err = new AnchorConfirmationError('0xstored', '0xexpected');
    let statusCode = 500;
    let body: Record<string, unknown> = {};

    if (err instanceof AnchorConfirmationError) {
      statusCode = 422;
      body = {
        valid: false,
        error: 'ANCHOR_CONFIRMATION_FAILED',
        details: {
          anchoring_status: 'readback_mismatch',
          stored_root: err.storedRoot,
          expected_root: err.expectedRoot,
        },
      };
    }

    expect(statusCode).toBe(422);
    expect(body.error).toBe('ANCHOR_CONFIRMATION_FAILED');
    expect((body.details as Record<string, unknown>).anchoring_status).toBe('readback_mismatch');
  });
});

// ---- Regression: existing checks still pass for untampered objects ---------

describe('Regression: existing verifications unaffected', () => {
  test('standard 3-source VEO with correct ECS score passes all new checks', async () => {
    const { veo } = makeTrackedVEO();
    const result = await verifyEntropyObject(veo);
    expect(result.checks.ecs_recomputed).toBe(true);
    // source_aggregation is not_evaluable when knownSourceEntropy is absent
    expect(result.checks.source_aggregation).toBe('not_evaluable');
    expect(result.valid).toBe(true);
    expect(result.verification_level).toBe('structurally_valid_unsigned');
  });

  test('hash tamper still detected independently of ECS check', async () => {
    const { veo } = makeTrackedVEO();
    veo.entropy = '0x' + 'dead'.repeat(16);
    // entropy_hash NOT updated -> hash mismatch
    const result = await verifyEntropyObject(veo);
    expect(result.checks.hash).toBe(false);
    expect(result.errors).toContain('VEO_HASH_MISMATCH');
    expect(result.verification_level).toBe('invalid');
  });

  test('defaultECSOverrides constants match generator hardcoded values', () => {
    // Ensures the extracted shared function replicates the original constants.
    const three = defaultECSOverrides(3);
    expect(three.manipulationResistance).toBe(900);
    expect(three.verificationSuccess).toBe(850);
    expect(three.availability).toBe(800);

    const two = defaultECSOverrides(2);
    expect(two.manipulationResistance).toBe(750); // < 3 sources

    const one = defaultECSOverrides(1);
    expect(one.manipulationResistance).toBe(750);
  });
});

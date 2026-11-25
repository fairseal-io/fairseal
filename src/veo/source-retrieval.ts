/**
 * VEO-1 — Source Entropy Retrieval (Claim 16 enablement)
 *
 * Attempts to retrieve the original entropy value for a VEO source record
 * using its source_reference field. Used during multi-source aggregation
 * re-verification to confirm per-source entropy hashes and re-run the
 * aggregation rule exactly as the generator did.
 *
 * Returns null when a source is not retrievable (fallback, network error,
 * unknown format, missing configuration). Callers treat null as "not evaluable"
 * per spec -- partial or absent availability does NOT constitute a verification
 * failure (Claim 16: source_aggregation -> "not_evaluable", not "fail").
 */

import { EntropySourceRecord } from './types.js';
import { DrandClient } from '../rng/drand.js';
import { logger } from '../utils/logger.js';

/**
 * Retrieve the original entropy hex string for a source record.
 *
 * Returns:
 *   string -- the original entropy value (hex, may start with 0x)
 *   null   -- not retrievable (fallback, network failure, unknown format)
 */
export async function retrieveSourceEntropy(
  record: EntropySourceRecord
): Promise<string | null> {
  const { source_id, source_type, source_reference } = record;

  // Fallback sources are definitionally not retrievable: the original value
  // was ephemeral crypto.randomBytes() with no external reference.
  if (!source_reference || source_reference === 'fallback-crypto-random') {
    return null;
  }

  try {
    if (
      source_type === 'randomness_beacon' &&
      source_reference.startsWith('drand-round-')
    ) {
      return await retrieveDrandEntropy(source_reference);
    }

    if (source_type === 'blockchain_block_hash') {
      if (source_id === 'bitcoin' && source_reference.startsWith('block-')) {
        return await retrieveBitcoinBlockEntropy(source_reference);
      }
      if (source_id === 'polygon' && source_reference.startsWith('block-')) {
        return await retrievePolygonBlockEntropy(source_reference);
      }
    }

    // Unknown source_type or source_reference format -- cannot retrieve.
    return null;
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    logger.debug(`source-retrieval: ${source_id}/${source_reference}: ${msg}`);
    return null;
  }
}

// ── Per-source retrieval adapters ───────────────────────────

async function retrieveDrandEntropy(reference: string): Promise<string | null> {
  const roundStr = reference.replace('drand-round-', '');
  const round = parseInt(roundStr, 10);
  if (isNaN(round) || round <= 0) return null;

  try {
    const client = new DrandClient();
    const beacon = await client.getBeacon(round);
    if (!beacon?.randomness) return null;
    return '0x' + beacon.randomness;
  } catch {
    return null;
  }
}

async function retrieveBitcoinBlockEntropy(reference: string): Promise<string | null> {
  const heightStr = reference.replace('block-', '');
  const height = parseInt(heightStr, 10);
  if (isNaN(height) || height < 0) return null;

  const controller = new AbortController();
  const tid = setTimeout(() => controller.abort(), 5000);
  try {
    // blockstream.info returns the block hash for a given height
    const resp = await fetch(
      `https://blockstream.info/api/block-height/${height}`,
      { signal: controller.signal }
    );
    clearTimeout(tid);
    if (!resp.ok) return null;
    const blockHash = (await resp.text()).trim();
    return blockHash.startsWith('0x') ? blockHash : '0x' + blockHash;
  } catch {
    clearTimeout(tid);
    return null;
  }
}

async function retrievePolygonBlockEntropy(reference: string): Promise<string | null> {
  const heightStr = reference.replace('block-', '');
  const blockNumber = parseInt(heightStr, 10);
  if (isNaN(blockNumber) || blockNumber < 0) return null;

  const rpcUrl = process.env.POLYGON_RPC_URL;
  if (!rpcUrl) return null;

  try {
    const { ethers } = await import('ethers');
    const provider = new ethers.JsonRpcProvider(rpcUrl);
    const block = await provider.getBlock(blockNumber);
    if (!block?.hash) return null;
    return block.hash;
  } catch {
    return null;
  }
}

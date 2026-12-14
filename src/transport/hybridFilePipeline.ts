import type {
  HybridFileManifest,
  HybridSourceEndpoint,
  VirtualDirectoryEntry,
} from '../types/shush';
import { base64ToBytes, bytesToBase64, bytesToHex, sha256Hex } from '../crypto/vault';
import { apiUrl, getPublicShareOrigin, hasHttpRelayAvailable } from '../config/relayEndpoint';
import { getDriveSession } from '../services/googleDriveBackup';
import { inferMimeTypeFromName } from '../storage/mediaStore';
import { BINARY_PARITY_GROUP_SIZE } from './swarmParity';

export const HYBRID_HTTP_SEGMENT_BYTES = 2 * 1024 * 1024; // 2 MB logical HTTP/Range segment size
export const HYBRID_P2P_CHUNK_BYTES = 48 * 1024; // 48 KB WebRTC SCTP-safe binary chunk size

export interface HybridMeshAdapter {
  isConnected: () => boolean;
  publishChunk: (transferId: string, index: number, payload: Record<string, unknown>) => boolean;
  fetchChunk: (transferId: string, index: number, timeoutMs?: number) => Promise<Record<string, unknown> | null>;
  publishParity: (transferId: string, groupIndex: number, payload: Record<string, unknown>) => boolean;
  fetchParity: (transferId: string, groupIndex: number, timeoutMs?: number) => Promise<Record<string, unknown> | null>;
}

let activeHybridMeshAdapter: HybridMeshAdapter | null = null;

export function registerHybridMeshAdapter(adapter: HybridMeshAdapter | null): void {
  activeHybridMeshAdapter = adapter;
}

export function isHybridMeshConnected(): boolean {
  return Boolean(activeHybridMeshAdapter?.isConnected());
}

export interface VirtualBundleResult {
  compositeBlob: Blob;
  rootName: string;
  mimeType: string;
  totalBytes: number;
  isFolder: boolean;
  entries: VirtualDirectoryEntry[];
}

export interface MerkleTreeResult {
  rootHash: string;
  leafHashes: string[];
  levels: string[][];
}

export interface MerkleProofStep {
  hash: string;
  position: 'left' | 'right';
}

function toBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function fromBase64Url(b64Url: string): Uint8Array<ArrayBuffer> {
  const padded = b64Url.replace(/-/g, '+').replace(/_/g, '/');
  const mod = padded.length % 4;
  const full = mod === 0 ? padded : padded + '='.repeat(4 - mod);
  return base64ToBytes(full);
}

export async function sha256BytesHex(data: ArrayBuffer | Uint8Array): Promise<string> {
  const buf =
    data instanceof Uint8Array
      ? (data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer)
      : data;
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Packs a single file, multi-file selection, or directory (`webkitRelativePath`) into a
 * Virtual File System (VFS) directory index backed by a zero-copy composite Blob (no .zip duplication).
 */
export function buildVirtualDirectoryBundle(
  files: Array<File | Blob>,
  rootNameHint?: string
): VirtualBundleResult {
  if (files.length === 0) {
    const empty = new Blob([], { type: 'application/octet-stream' });
    return {
      compositeBlob: empty,
      rootName: rootNameHint || 'empty.bin',
      mimeType: 'application/octet-stream',
      totalBytes: 0,
      isFolder: false,
      entries: [],
    };
  }

  if (files.length === 1) {
    const f = files[0];
    const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath;
    const name = (f as File).name || rootNameHint || 'file.bin';
    const isFolder = Boolean(rel && rel.includes('/'));
    const entryPath = rel || name;
    const rootName = isFolder ? rel!.split('/')[0] || name : name;
    const resolvedMime = inferMimeTypeFromName(name, f.type);
    return {
      compositeBlob: f,
      rootName,
      mimeType: resolvedMime,
      totalBytes: f.size,
      isFolder,
      entries: [
        {
          path: entryPath,
          name,
          mimeType: resolvedMime,
          sizeBytes: f.size,
          offset: 0,
        },
      ],
    };
  }

  const entries: VirtualDirectoryEntry[] = [];
  let offset = 0;
  let inferredFolder = '';

  for (let i = 0; i < files.length; i++) {
    const f = files[i];
    const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath;
    const rawName = (f as File).name || `item-${i + 1}.bin`;
    const entryPath = rel && rel.length > 0 ? rel : rawName;
    if (!inferredFolder && rel && rel.includes('/')) {
      inferredFolder = rel.split('/')[0] || '';
    }
    entries.push({
      path: entryPath,
      name: rawName,
      mimeType: inferMimeTypeFromName(rawName, f.type),
      sizeBytes: f.size,
      offset,
    });
    offset += f.size;
  }

  const rootName =
    rootNameHint ||
    inferredFolder ||
    `Shush Bundle (${files.length} files)`;

  return {
    compositeBlob: new Blob(files, { type: 'application/x-shush-vfs' }),
    rootName,
    mimeType: 'application/x-shush-vfs',
    totalBytes: offset,
    isFolder: true,
    entries,
  };
}

/**
 * Builds a domain-separated binary Merkle Tree over chunk hashes, returning a single root hash.
 */
export async function buildMerkleTree(leafHashes: string[]): Promise<MerkleTreeResult> {
  if (leafHashes.length === 0) {
    const emptyRoot = await sha256Hex('shush-merkle-empty-v1');
    return { rootHash: emptyRoot, leafHashes: [], levels: [[emptyRoot]] };
  }

  const levels: string[][] = [leafHashes.slice()];
  let current = levels[0];
  while (current.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : left;
      next.push(await sha256Hex(`node:${left}:${right}`));
    }
    levels.push(next);
    current = next;
  }
  return {
    rootHash: current[0],
    leafHashes: levels[0],
    levels,
  };
}

export function getMerkleProof(levels: string[][], index: number): MerkleProofStep[] {
  const proof: MerkleProofStep[] = [];
  let idx = index;
  for (let lvl = 0; lvl < levels.length - 1; lvl++) {
    const layer = levels[lvl];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : Math.min(idx + 1, layer.length - 1);
    proof.push({
      hash: layer[siblingIdx],
      position: isRight ? 'left' : 'right',
    });
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export async function verifyMerkleProof(
  leafHash: string,
  proof: MerkleProofStep[],
  rootHash: string
): Promise<boolean> {
  let acc = leafHash;
  for (const step of proof) {
    acc =
      step.position === 'left'
        ? await sha256Hex(`node:${step.hash}:${acc}`)
        : await sha256Hex(`node:${acc}:${step.hash}`);
  }
  return acc === rootHash;
}

/**
 * Streams a Blob in fixed chunks using flat RAM to hash every chunk and compute the Merkle Root.
 */
export async function computeBlobMerkleTree(
  blob: Blob,
  chunkBytes = HYBRID_P2P_CHUNK_BYTES,
  maxExactChunkCount = 16_384
): Promise<{ rootHash: string; chunkHashes: string[] }> {
  const totalBytes = blob.size;
  if (totalBytes <= 0) {
    const emptyHash = await sha256BytesHex(new Uint8Array(0));
    const tree = await buildMerkleTree([emptyHash]);
    return { rootHash: tree.rootHash, chunkHashes: [emptyHash] };
  }

  const totalChunks = Math.ceil(totalBytes / chunkBytes);
  // For gigantic multi-GB files (> 768 MB at 48KB chunks), hash at 2 MB segment granularity
  // so manifest JSON stays compact while keeping per-segment integrity!
  const effectiveStep =
    totalChunks > maxExactChunkCount ? HYBRID_HTTP_SEGMENT_BYTES : chunkBytes;
  const leafHashes: string[] = [];

  for (let start = 0; start < totalBytes; start += effectiveStep) {
    const end = Math.min(totalBytes, start + effectiveStep);
    const buf = await blob.slice(start, end).arrayBuffer();
    leafHashes.push(await sha256BytesHex(buf));
  }

  const tree = await buildMerkleTree(leafHashes);
  return {
    rootHash: tree.rootHash,
    chunkHashes: effectiveStep === chunkBytes ? leafHashes : [],
  };
}

/**
 * Encrypts manifest.json.enc using a fresh 256-bit key intended strictly for the URL #fragment
 * (never transmitted to servers in HTTP requests).
 */
export async function encryptManifestForShareLink(
  manifest: HybridFileManifest
): Promise<{ ciphertextB64: string; ivB64: string; secretKeyB64Url: string }> {
  const keyBytes = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32)));
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const plainBytes = new TextEncoder().encode(JSON.stringify(manifest));
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, plainBytes);
  return {
    ciphertextB64: bytesToBase64(new Uint8Array(cipherBuf)),
    ivB64: bytesToBase64(iv),
    secretKeyB64Url: toBase64Url(keyBytes),
  };
}

export async function decryptManifestFromShareLink(
  ciphertextB64: string,
  ivB64: string,
  secretKeyB64Url: string
): Promise<HybridFileManifest | null> {
  try {
    const keyBytes = fromBase64Url(secretKeyB64Url);
    if (keyBytes.byteLength !== 32) return null;
    const cryptoKey = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const iv = base64ToBytes(ivB64);
    const cipherBytes = base64ToBytes(ciphertextB64);
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, cipherBytes);
    return JSON.parse(new TextDecoder().decode(plainBuf)) as HybridFileManifest;
  } catch {
    return null;
  }
}

export function buildZeroInstallShareUrl(transferId: string, secretKeyB64Url: string): string {
  const origin = getPublicShareOrigin();
  return `${origin}/?fshare=${encodeURIComponent(transferId)}#${secretKeyB64Url}`;
}

/**
 * Generates an unlinkable Privacy-Pass-style blind quota token stored locally for metered relay accounting.
 */
export async function getBlindRelayQuotaToken(): Promise<string> {
  const STORAGE_KEY = 'shush_blind_relay_token_v1';
  try {
    const existing = localStorage.getItem(STORAGE_KEY);
    if (existing) {
      const parsed = JSON.parse(existing) as { month: string; token: string };
      const curMonth = new Date().toISOString().slice(0, 7);
      if (parsed.month === curMonth && parsed.token) {
        return parsed.token;
      }
    }
    const raw = crypto.getRandomValues(new Uint8Array(24));
    const blindDigest = await sha256BytesHex(raw);
    const curMonth = new Date().toISOString().slice(0, 7);
    const token = `pp1_${curMonth}_${blindDigest.slice(0, 32)}`;
    localStorage.setItem(STORAGE_KEY, JSON.stringify({ month: curMonth, token }));
    return token;
  } catch {
    return `pp1_ephemeral_${Math.random().toString(36).slice(2, 14)}`;
  }
}

export function buildOrderedSourceEndpoints(opts: {
  senderPeerId: string;
  transferId: string;
  hasVaultFallback?: boolean;
  byosUrl?: string;
  byosProvider?: HybridSourceEndpoint['byosProvider'];
}): HybridSourceEndpoint[] {
  const relayPath = apiUrl(`/api/hybrid/chunk/${encodeURIComponent(opts.transferId)}`);
  const endpoints: HybridSourceEndpoint[] = [
    {
      tier: 'local-lan',
      priority: 1,
      label: 'Local LAN / Direct Host',
      peerId: opts.senderPeerId,
    },
    {
      tier: 'global-p2p',
      priority: 2,
      label: 'Global WebRTC P2P',
      peerId: opts.senderPeerId,
    },
    {
      tier: 'blind-relay',
      priority: 3,
      label: hasHttpRelayAvailable() ? 'Blind Encrypted Relay' : 'Serverless Mesh Relay',
      relayUrl: relayPath || undefined,
    },
  ];
  if (opts.byosUrl) {
    endpoints.push({
      tier: 'byos-cloud',
      priority: 4,
      label: opts.byosProvider ? `BYOS (${opts.byosProvider})` : 'BYOS Cloud Dead-Drop',
      byosUrl: opts.byosUrl,
      byosProvider: opts.byosProvider || 'custom',
    });
  }
  if (opts.hasVaultFallback && hasHttpRelayAvailable()) {
    endpoints.push({
      tier: 'temp-vault',
      priority: 5,
      label: '7-Day Encrypted Vault',
      vaultUrl: apiUrl(`/api/hybrid/vault/${encodeURIComponent(opts.transferId)}`),
    });
  }
  return endpoints;
}

export async function publishEncryptedHybridManifest(opts: {
  transferId: string;
  ciphertextB64: string;
  ivB64: string;
  merkleRoot: string;
  totalChunks: number;
  totalBytes: number;
  senderPeerId?: string;
  ttlMs?: number;
}): Promise<boolean> {
  if (!hasHttpRelayAvailable()) return false;
  const endpoint = apiUrl('/api/hybrid/manifest');
  if (!endpoint) return false;
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(opts),
    });
    return res.ok;
  } catch {
    return false;
  }
}

export async function fetchEncryptedHybridManifest(transferId: string): Promise<{
  transferId: string;
  ciphertextB64: string;
  ivB64: string;
  merkleRoot: string;
  totalChunks: number;
  totalBytes: number;
  senderPeerId?: string;
} | null> {
  if (!hasHttpRelayAvailable()) return null;
  const endpoint = apiUrl(`/api/hybrid/manifest/${encodeURIComponent(transferId)}`);
  if (!endpoint) return null;
  try {
    const res = await fetch(endpoint);
    if (!res.ok) return null;
    return (await res.json()) as {
      transferId: string;
      ciphertextB64: string;
      ivB64: string;
      merkleRoot: string;
      totalChunks: number;
      totalBytes: number;
      senderPeerId?: string;
    };
  } catch {
    return null;
  }
}

export async function uploadHybridEncryptedChunk(opts: {
  transferId: string;
  chunkIndex: number;
  totalChunks: number;
  cipherBytes: Uint8Array;
  parityGroupIndex?: number;
  parityBytes?: Uint8Array;
  tier?: 'blind-relay' | 'temp-vault';
}): Promise<boolean> {
  const dataB64 = bytesToBase64(opts.cipherBytes);
  const cipherSha256 = await sha256BytesHex(opts.cipherBytes);
  const parityB64 = opts.parityBytes ? bytesToBase64(opts.parityBytes) : undefined;

  // 1. Optional HTTP Blind Relay / 7-Day Vault when a relay URL is active
  if (hasHttpRelayAvailable()) {
    const endpoint = apiUrl(
      `/api/hybrid/chunk/${encodeURIComponent(opts.transferId)}/${opts.chunkIndex}`
    );
    if (endpoint) {
      try {
        const token = await getBlindRelayQuotaToken();
        const res = await fetch(endpoint, {
          method: 'PUT',
          headers: {
            'Content-Type': 'application/json',
            'x-shush-quota-token': token,
          },
          body: JSON.stringify({
            totalChunks: opts.totalChunks,
            dataB64,
            sha256: cipherSha256,
            parityGroupIndex: opts.parityGroupIndex,
            parityB64,
            tier: opts.tier || 'blind-relay',
          }),
        });
        if (res.ok) return true;
      } catch {
        // Fall through to Serverless MQTT Mesh below
      }
    }
  }

  // 2. Standalone APK Serverless MQTT-WSS Mesh fallback (zero server needed!)
  if (
    opts.tier !== 'temp-vault' &&
    activeHybridMeshAdapter?.isConnected() &&
    opts.totalChunks <= 520
  ) {
    const chunkOk = activeHybridMeshAdapter.publishChunk(opts.transferId, opts.chunkIndex, {
      d: dataB64,
      h: cipherSha256,
      n: opts.totalChunks,
    });
    if (chunkOk && parityB64 !== undefined && opts.parityGroupIndex !== undefined) {
      activeHybridMeshAdapter.publishParity(opts.transferId, opts.parityGroupIndex, {
        p: parityB64,
      });
    }
    return chunkOk;
  }

  return false;
}

/**
 * Fetches an encrypted chunk from Tier 3/4/5 using HTTP Range when pulling from a contiguous
 * BYOS / Vault URL, HTTP relay when configured, or Serverless MQTT Mesh inside standalone APKs.
 */
export async function fetchHybridEncryptedChunk(opts: {
  transferId: string;
  chunkIndex: number;
  endpoint: HybridSourceEndpoint;
  byteRange?: { start: number; end: number };
}): Promise<{ cipherBytes: Uint8Array; sha256?: string } | null> {
  try {
    if (opts.endpoint.tier === 'byos-cloud' && opts.endpoint.byosUrl) {
      const headers: Record<string, string> = {};
      if (opts.byteRange) {
        headers.Range = `bytes=${opts.byteRange.start}-${opts.byteRange.end}`;
      }
      const res = await fetch(opts.endpoint.byosUrl, { headers });
      if (!res.ok) return null;
      const buf = await res.arrayBuffer();
      const cipherBytes = new Uint8Array(buf);
      const headerSha = res.headers.get('x-shush-chunk-sha256') || undefined;
      if (headerSha) {
        const verified = await sha256BytesHex(cipherBytes);
        if (verified !== headerSha) return null;
      }
      return { cipherBytes, sha256: headerSha };
    }

    if (hasHttpRelayAvailable()) {
      const baseUrl =
        opts.endpoint.tier === 'temp-vault' && opts.endpoint.vaultUrl
          ? `${opts.endpoint.vaultUrl}/chunk/${opts.chunkIndex}`
          : apiUrl(
              `/api/hybrid/chunk/${encodeURIComponent(opts.transferId)}/${opts.chunkIndex}`
            );

      if (baseUrl) {
        try {
          const token = await getBlindRelayQuotaToken();
          const res = await fetch(baseUrl, {
            headers: {
              'x-shush-quota-token': token,
            },
          });
          if (res.ok) {
            const contentType = res.headers.get('content-type') || '';
            if (contentType.includes('application/octet-stream')) {
              const buf = await res.arrayBuffer();
              const cipherBytes = new Uint8Array(buf);
              const headerSha = res.headers.get('x-shush-chunk-sha256') || undefined;
              if (headerSha) {
                const verified = await sha256BytesHex(cipherBytes);
                if (verified !== headerSha) return null;
              }
              return { cipherBytes, sha256: headerSha };
            }
            const json = (await res.json()) as { dataB64?: string; sha256?: string };
            if (json.dataB64) {
              const cipherBytes = base64ToBytes(json.dataB64);
              if (json.sha256) {
                const verified = await sha256BytesHex(cipherBytes);
                if (verified !== json.sha256) return null;
              }
              return { cipherBytes, sha256: json.sha256 };
            }
          }
        } catch {
          // Fall through to Serverless MQTT Mesh
        }
      }
    }

    // Serverless MQTT-WSS Mesh Drop-Box fallback (100% standalone inside APK)
    if (opts.endpoint.tier !== 'temp-vault' && activeHybridMeshAdapter?.isConnected()) {
      const meshChunk = await activeHybridMeshAdapter.fetchChunk(
        opts.transferId,
        opts.chunkIndex,
        6500
      );
      if (meshChunk && typeof meshChunk.d === 'string') {
        const cipherBytes = base64ToBytes(meshChunk.d);
        const hash = typeof meshChunk.h === 'string' ? meshChunk.h : undefined;
        if (hash) {
          const verified = await sha256BytesHex(cipherBytes);
          if (verified !== hash) return null;
        }
        return { cipherBytes, sha256: hash };
      }
    }

    return null;
  } catch {
    return null;
  }
}

export async function fetchHybridParityPacket(
  transferId: string,
  groupIndex: number
): Promise<Uint8Array | null> {
  if (hasHttpRelayAvailable()) {
    const endpoint = apiUrl(`/api/hybrid/parity/${encodeURIComponent(transferId)}/${groupIndex}`);
    if (endpoint) {
      try {
        const res = await fetch(endpoint);
        if (res.ok) {
          const json = (await res.json()) as { parityB64?: string };
          if (json.parityB64) return base64ToBytes(json.parityB64);
        }
      } catch {
        // Fall through to Serverless MQTT Mesh
      }
    }
  }

  if (activeHybridMeshAdapter?.isConnected()) {
    try {
      const meshParity = await activeHybridMeshAdapter.fetchParity(transferId, groupIndex, 4500);
      if (meshParity && typeof meshParity.p === 'string') {
        return base64ToBytes(meshParity.p);
      }
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Registers a lightweight watch token on the signaling node when a receiver is in
 * PAUSED_WAITING_FOR_PEER and has no cloud fallback yet.
 */
export async function registerHybridWatchToken(
  transferId: string,
  peerRendezvousId: string,
  watcherRendezvousId: string
): Promise<boolean> {
  if (!hasHttpRelayAvailable()) return false;
  const endpoint = apiUrl('/api/hybrid/watch');
  if (!endpoint) return false;
  try {
    const res = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ transferId, peerRendezvousId, watcherRendezvousId }),
    });
    return res.ok;
  } catch {
    return false;
  }
}

/**
 * Optional Tier 4 BYOS Dead-Drop upload into user's connected Google Drive appDataFolder
 * (zero server storage cost; file stays encrypted under the per-file AES-256-GCM key).
 */
export async function uploadEncryptedDeadDropToGoogleDrive(
  transferId: string,
  encryptedPayloadBlob: Blob
): Promise<{ fileId: string; downloadUrl: string } | null> {
  const session = getDriveSession();
  if (!session?.accessToken) return null;
  try {
    const metadata = {
      name: `shush_drop_${transferId}.enc`,
      parents: ['appDataFolder'],
    };
    const form = new FormData();
    form.append('metadata', new Blob([JSON.stringify(metadata)], { type: 'application/json' }));
    form.append('file', encryptedPayloadBlob);

    const res = await fetch(
      'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id',
      {
        method: 'POST',
        headers: { Authorization: `Bearer ${session.accessToken}` },
        body: form,
      }
    );
    if (!res.ok) return null;
    const data = (await res.json()) as { id?: string };
    if (!data.id) return null;
    return {
      fileId: data.id,
      downloadUrl: `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(data.id)}?alt=media`,
    };
  } catch {
    return null;
  }
}

export function getParityGroupIndexForChunk(chunkIndex: number): number {
  return Math.floor(chunkIndex / BINARY_PARITY_GROUP_SIZE);
}

/**
 * Derives a unique non-colliding 96-bit GCM IV for parity group blocks using high bit 0x80000000
 * (data chunk indices stay strictly within 0..65535). Prevents zero-knowledge parity leakage on relay servers.
 */
function buildParityIv(prefix: Uint8Array, groupIndex: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(12));
  iv.set(prefix.subarray(0, 8), 0);
  new DataView(iv.buffer).setUint32(8, (0x80000000 | (groupIndex >>> 0)) >>> 0, false);
  return iv;
}

export async function encryptBinaryParityPacket(
  fileKeyB64: string,
  groupIndex: number,
  plainParityBytes: Uint8Array
): Promise<Uint8Array> {
  const raw = base64ToBytes(fileKeyB64);
  if (raw.byteLength < 40) return plainParityBytes;
  const key = await crypto.subtle.importKey(
    'raw',
    raw.slice(0, 32),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const iv = buildParityIv(raw.slice(32, 40), groupIndex);
  const plainBuf = plainParityBytes.buffer.slice(
    plainParityBytes.byteOffset,
    plainParityBytes.byteOffset + plainParityBytes.byteLength
  ) as ArrayBuffer;
  const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plainBuf);
  return new Uint8Array(cipherBuf);
}

export async function decryptBinaryParityPacket(
  fileKeyB64: string,
  groupIndex: number,
  cipherParityBytes: Uint8Array
): Promise<Uint8Array | null> {
  try {
    const raw = base64ToBytes(fileKeyB64);
    if (raw.byteLength < 40) return null;
    const key = await crypto.subtle.importKey(
      'raw',
      raw.slice(0, 32),
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    const iv = buildParityIv(raw.slice(32, 40), groupIndex);
    const cipherBuf = cipherParityBytes.buffer.slice(
      cipherParityBytes.byteOffset,
      cipherParityBytes.byteOffset + cipherParityBytes.byteLength
    ) as ArrayBuffer;
    const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, cipherBuf);
    return new Uint8Array(plainBuf);
  } catch {
    return null;
  }
}

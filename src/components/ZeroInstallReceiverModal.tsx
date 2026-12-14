import React, { useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  CheckCircle2,
  Download,
  FileText,
  FolderOpen,
  Lock,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { HybridFileManifest } from '../types/shush';
import { base64ToBytes } from '../crypto/vault';
import { useBackHandler } from '../utils/backNavigation';
import {
  assembleBinaryP2PChunksToBlob,
  clearBinaryP2PChunks,
  formatBytes,
  getBinaryP2PChunk,
  inferMimeTypeFromName,
  putBinaryP2PChunk,
  saveBlobToDevice,
} from '../storage/mediaStore';
import {
  computeBlobMerkleTree,
  decryptBinaryParityPacket,
  decryptManifestFromShareLink,
  fetchEncryptedHybridManifest,
  fetchHybridEncryptedChunk,
  fetchHybridParityPacket,
  getParityGroupIndexForChunk,
  HYBRID_P2P_CHUNK_BYTES,
  sha256BytesHex,
} from '../transport/hybridFilePipeline';
import { BINARY_PARITY_GROUP_SIZE, recoverBinaryParityChunk } from '../transport/swarmParity';

interface ZeroInstallReceiverModalProps {
  transferId: string;
  secretKeyB64Url: string;
  onClose: () => void;
}

function buildChunkIv(prefix: Uint8Array, chunkIndex: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(12));
  iv.set(prefix.subarray(0, 8), 0);
  new DataView(iv.buffer).setUint32(8, chunkIndex >>> 0, false);
  return iv;
}

export const ZeroInstallReceiverModal: React.FC<ZeroInstallReceiverModalProps> = ({
  transferId,
  secretKeyB64Url,
  onClose,
}) => {
  const [manifest, setManifest] = useState<HybridFileManifest | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [downloading, setDownloading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [activeTierLabel, setActiveTierLabel] = useState('');
  const [completed, setCompleted] = useState(false);

  useBackHandler(true, 108, onClose);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    void (async () => {
      if (!secretKeyB64Url) {
        if (active) {
          setError('Missing URL fragment decryption key (#key).');
          setLoading(false);
        }
        return;
      }
      const enc = await fetchEncryptedHybridManifest(transferId);
      if (!enc) {
        if (active) {
          setError('This encrypted share link has expired or was removed.');
          setLoading(false);
        }
        return;
      }
      const dec = await decryptManifestFromShareLink(
        enc.ciphertextB64,
        enc.ivB64,
        secretKeyB64Url
      );
      if (!active) return;
      if (!dec) {
        setError('Decryption failed: invalid fragment key or corrupted manifest.');
      } else {
        setManifest(dec);
      }
      setLoading(false);
    })();
    return () => {
      active = false;
    };
  }, [transferId, secretKeyB64Url]);

  const mountedRef = React.useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const handleDownloadAndDecrypt = async () => {
    if (!manifest || downloading) return;
    setDownloading(true);
    setError('');
    setProgress(0);
    const chunkNs = `zshare_${manifest.transferId.slice(0, 36)}`;
    try {
      await clearBinaryP2PChunks(chunkNs);
      const rawKey = base64ToBytes(manifest.fileKeyB64);
      if (rawKey.byteLength < 40) throw new Error('Invalid file key bundle.');
      const key = await crypto.subtle.importKey(
        'raw',
        rawKey.slice(0, 32),
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
      const prefix = rawKey.slice(32, 40);

      const endpoints = manifest.endpoints
        .filter((e) => e.tier === 'blind-relay' || e.tier === 'byos-cloud' || e.tier === 'temp-vault')
        .sort((a, b) => a.priority - b.priority);

      const receivedSet = new Set<number>();
      const CONCURRENCY = 4;

      for (let start = 0; start < manifest.totalChunks; start += CONCURRENCY) {
        if (!mountedRef.current) throw new Error('Download canceled.');
        const batch = Array.from(
          { length: Math.min(CONCURRENCY, manifest.totalChunks - start) },
          (_, off) => start + off
        );
        await Promise.all(
          batch.map(async (chunkIndex) => {
            if (!mountedRef.current) return;
            for (const ep of endpoints) {
              const res = await fetchHybridEncryptedChunk({
                transferId: manifest.transferId,
                chunkIndex,
                endpoint: ep,
              });
              if (!res) continue;
              try {
                const iv = buildChunkIv(prefix, chunkIndex);
                const plainBuf = await crypto.subtle.decrypt(
                  { name: 'AES-GCM', iv },
                  key,
                  res.cipherBytes.buffer.slice(
                    res.cipherBytes.byteOffset,
                    res.cipherBytes.byteOffset + res.cipherBytes.byteLength
                  ) as ArrayBuffer
                );
                const plainBytes = new Uint8Array(plainBuf);
                if (manifest.chunkHashes?.[chunkIndex]) {
                  const hash = await sha256BytesHex(plainBytes);
                  if (hash !== manifest.chunkHashes[chunkIndex]) continue;
                }
                await putBinaryP2PChunk(chunkNs, chunkIndex, plainBytes);
                receivedSet.add(chunkIndex);
                if (mountedRef.current) {
                  setActiveTierLabel(ep.label);
                  setProgress((receivedSet.size / Math.max(1, manifest.totalChunks)) * 0.9);
                }
                break;
              } catch {
                // Try next source endpoint
              }
            }
          })
        );
      }

      // Parity erasure recovery pass if any single chunk in an 8-chunk group failed
      if (manifest.parityEnabled && receivedSet.size < manifest.totalChunks) {
        for (let gStart = 0; gStart < manifest.totalChunks; gStart += BINARY_PARITY_GROUP_SIZE) {
          if (!mountedRef.current) throw new Error('Download canceled.');
          const gEnd = Math.min(manifest.totalChunks, gStart + BINARY_PARITY_GROUP_SIZE);
          const missingInGroup: number[] = [];
          for (let idx = gStart; idx < gEnd; idx++) {
            if (!receivedSet.has(idx)) missingInGroup.push(idx);
          }
          if (missingInGroup.length === 1) {
            const absIdx = missingInGroup[0];
            const groupIndex = getParityGroupIndexForChunk(gStart);
            const parityRaw = await fetchHybridParityPacket(manifest.transferId, groupIndex);
            if (parityRaw) {
              const parityPacket =
                (await decryptBinaryParityPacket(manifest.fileKeyB64, groupIndex, parityRaw)) ||
                (manifest.chunkHashes?.[absIdx] ? parityRaw : null);
              if (parityPacket) {
                const groupSlice: Array<Uint8Array | null> = [];
                for (let idx = gStart; idx < gEnd; idx++) {
                  groupSlice.push(receivedSet.has(idx) ? await getBinaryP2PChunk(chunkNs, idx) : null);
                }
                const recovered = recoverBinaryParityChunk(groupSlice, parityPacket);
                if (recovered) {
                  let hashOk = true;
                  if (manifest.chunkHashes?.[absIdx]) {
                    const h = await sha256BytesHex(recovered);
                    hashOk = h === manifest.chunkHashes[absIdx];
                  }
                  if (hashOk) {
                    await putBinaryP2PChunk(chunkNs, absIdx, recovered);
                    receivedSet.add(absIdx);
                    if (mountedRef.current) {
                      setProgress((receivedSet.size / Math.max(1, manifest.totalChunks)) * 0.9);
                    }
                  }
                }
              }
            }
          }
        }
      }

      if (receivedSet.size < manifest.totalChunks) {
        throw new Error('Some encrypted chunks are still uploading or unavailable.');
      }

      const targetMime =
        manifest.isFolder && manifest.entries.length > 1
          ? 'application/x-shush-vfs'
          : inferMimeTypeFromName(manifest.rootName, manifest.entries[0]?.mimeType);

      const assembledBlob = await assembleBinaryP2PChunksToBlob(
        chunkNs,
        manifest.totalChunks,
        targetMime
      );
      if (!assembledBlob) {
        throw new Error('Could not assemble decrypted file chunks.');
      }
      if (manifest.totalBytes >= 0 && assembledBlob.size !== manifest.totalBytes) {
        throw new Error('File size integrity check failed — download may be truncated.');
      }

      if (manifest.merkleRoot) {
        const verifiedTree = await computeBlobMerkleTree(
          assembledBlob,
          manifest.chunkBytes || HYBRID_P2P_CHUNK_BYTES
        );
        if (verifiedTree.rootHash !== manifest.merkleRoot) {
          throw new Error('Cryptographic Merkle root check failed — file may be corrupted.');
        }
      }

      if (manifest.isFolder && manifest.entries.length > 1) {
        let savedCount = 0;
        for (let i = 0; i < manifest.entries.length; i++) {
          const entry = manifest.entries[i];
          const entryMime = inferMimeTypeFromName(entry.name, entry.mimeType);
          const entryBlob = assembledBlob.slice(
            entry.offset,
            entry.offset + entry.sizeBytes,
            entryMime
          );
          const ok = await saveBlobToDevice(entryBlob, entry.name);
          if (ok) savedCount++;
          if (mountedRef.current) {
            setProgress(0.9 + ((i + 1) / manifest.entries.length) * 0.1);
          }
          if (i < manifest.entries.length - 1) {
            await new Promise((r) => setTimeout(r, 180));
          }
        }
        if (savedCount === 0) throw new Error('Folder save was blocked or canceled by browser.');
      } else {
        const ok = await saveBlobToDevice(assembledBlob, manifest.rootName, (ratio) => {
          if (mountedRef.current) setProgress(0.9 + ratio * 0.1);
        });
        if (!ok) throw new Error('Save canceled or blocked by browser.');
      }
      if (mountedRef.current) setCompleted(true);
    } catch (err) {
      if (mountedRef.current) {
        setError(err instanceof Error ? err.message : 'Download failed.');
      }
    } finally {
      await clearBinaryP2PChunks(chunkNs);
      if (mountedRef.current) setDownloading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-md flex items-center justify-center p-4">
      <motion.div
        initial={{ opacity: 0, scale: 0.95 }}
        animate={{ opacity: 1, scale: 1 }}
        className="w-full max-w-md rounded-3xl bg-[var(--shush-surface)] border border-[var(--shush-border)] shadow-2xl overflow-hidden text-[var(--shush-fg)]"
      >
        <div className="px-5 py-4 border-b border-[var(--shush-border)] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="text-sm font-display font-bold">Zero-Install Encrypted Receiver</h2>
              <p className="text-[11px] text-[var(--shush-muted)]">
                Key stays strictly in URL #fragment · E2E Verified
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close receiver"
            className="w-9 h-9 rounded-full flex items-center justify-center text-[var(--shush-muted)] hover:bg-[var(--shush-elevated)]"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-5 space-y-4">
          {loading ? (
            <div className="py-10 text-center text-xs font-mono text-[var(--shush-muted)]">
              Decrypting manifest.json.enc…
            </div>
          ) : error && !manifest ? (
            <div className="py-8 text-center space-y-2">
              <Lock className="w-8 h-8 text-rose-400 mx-auto" />
              <p className="text-sm font-semibold">{error}</p>
            </div>
          ) : manifest ? (
            <>
              <div className="p-4 rounded-2xl bg-[var(--shush-bg)] border border-[var(--shush-border)] flex items-center gap-3">
                <div className="w-11 h-11 rounded-xl bg-[var(--shush-accent-soft)] text-[var(--shush-accent)] flex items-center justify-center shrink-0">
                  {manifest.isFolder ? (
                    <FolderOpen className="w-5 h-5" />
                  ) : (
                    <FileText className="w-5 h-5" />
                  )}
                </div>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-bold truncate">{manifest.rootName}</div>
                  <div className="text-xs font-mono text-[var(--shush-muted)] tabular-nums mt-0.5">
                    {formatBytes(manifest.totalBytes)} · {manifest.totalChunks} chunks
                    {manifest.isFolder ? ` · ${manifest.entries.length} files` : ''}
                  </div>
                </div>
              </div>

              <div className="rounded-2xl bg-[var(--shush-bg)] border border-[var(--shush-border)] p-3 space-y-1.5 text-[11px] font-mono">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--shush-muted)]">Merkle Root</span>
                  <span className="truncate max-w-[200px] text-[var(--shush-fg)]">
                    {manifest.merkleRoot.slice(0, 20)}…
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[var(--shush-muted)]">Source Tiers</span>
                  <span className="text-emerald-400">
                    {manifest.endpoints.map((e) => e.tier).join(' → ')}
                  </span>
                </div>
              </div>

              {manifest.isFolder && manifest.entries.length > 0 && (
                <div className="max-h-36 overflow-y-auto no-scrollbar rounded-2xl bg-[var(--shush-bg)] border border-[var(--shush-border)] divide-y divide-[var(--shush-border)]/50">
                  {manifest.entries.map((entry, idx) => (
                    <div
                      key={`${entry.path}-${idx}`}
                      className="px-3 py-2 flex items-center justify-between gap-2 text-xs"
                    >
                      <span className="truncate text-[var(--shush-fg)]">{entry.path}</span>
                      <span className="font-mono text-[11px] text-[var(--shush-muted)] shrink-0">
                        {formatBytes(entry.sizeBytes)}
                      </span>
                    </div>
                  ))}
                </div>
              )}

              {downloading && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between text-xs font-mono">
                    <span>{activeTierLabel || 'Decrypting chunks…'}</span>
                    <span>{Math.round(progress * 100)}%</span>
                  </div>
                  <div className="h-2 rounded-full bg-[var(--shush-bg)] overflow-hidden">
                    <div
                      style={{ width: `${Math.max(4, Math.round(progress * 100))}%` }}
                      className="h-full shush-brand-gradient transition-all"
                    />
                  </div>
                </div>
              )}

              {error && <p className="text-xs text-rose-400">{error}</p>}

              {completed ? (
                <div className="h-11 rounded-xl bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-xs font-semibold flex items-center justify-center gap-2">
                  <CheckCircle2 className="w-4 h-4" />
                  <span>Verified &amp; Decrypted to Device</span>
                </div>
              ) : (
                <button
                  type="button"
                  disabled={downloading}
                  onClick={() => void handleDownloadAndDecrypt()}
                  className="w-full h-11 rounded-xl shush-brand-gradient text-[var(--shush-accent-fg)] text-xs font-semibold flex items-center justify-center gap-2 disabled:opacity-60"
                >
                  <Download className="w-4 h-4" />
                  <span>
                    {downloading
                      ? 'Downloading & Verifying…'
                      : manifest.isFolder
                        ? `Decrypt & Save ${manifest.entries.length} Files`
                        : 'Decrypt & Save to Device'}
                  </span>
                </button>
              )}
            </>
          ) : null}
        </div>
      </motion.div>
    </div>
  );
};

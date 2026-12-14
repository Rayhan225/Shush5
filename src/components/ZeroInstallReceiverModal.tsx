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
import { formatBytes, saveBlobToDevice } from '../storage/mediaStore';
import {
  decryptManifestFromShareLink,
  fetchEncryptedHybridManifest,
  fetchHybridEncryptedChunk,
  fetchHybridParityPacket,
  getParityGroupIndexForChunk,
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

  const handleDownloadAndDecrypt = async () => {
    if (!manifest || downloading) return;
    setDownloading(true);
    setError('');
    setProgress(0);
    try {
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

      const decryptedChunks: Array<Uint8Array | null> = new Array(manifest.totalChunks).fill(null);
      let completedCount = 0;
      const CONCURRENCY = 4;

      for (let start = 0; start < manifest.totalChunks; start += CONCURRENCY) {
        const batch = Array.from(
          { length: Math.min(CONCURRENCY, manifest.totalChunks - start) },
          (_, off) => start + off
        );
        await Promise.all(
          batch.map(async (chunkIndex) => {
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
                decryptedChunks[chunkIndex] = plainBytes;
                completedCount++;
                setActiveTierLabel(ep.label);
                setProgress(completedCount / manifest.totalChunks);
                break;
              } catch {
                // Try next source endpoint
              }
            }
          })
        );
      }

      // Parity erasure recovery pass if any single chunk in an 8-chunk group failed
      if (manifest.parityEnabled && completedCount < manifest.totalChunks) {
        for (let gStart = 0; gStart < manifest.totalChunks; gStart += BINARY_PARITY_GROUP_SIZE) {
          const gEnd = Math.min(manifest.totalChunks, gStart + BINARY_PARITY_GROUP_SIZE);
          const groupSlice = decryptedChunks.slice(gStart, gEnd);
          const missingIdx = groupSlice.findIndex((c) => c === null);
          if (missingIdx >= 0 && groupSlice.filter((c) => c === null).length === 1) {
            const parityPacket = await fetchHybridParityPacket(
              manifest.transferId,
              getParityGroupIndexForChunk(gStart)
            );
            if (parityPacket) {
              const recovered = recoverBinaryParityChunk(groupSlice, parityPacket);
              if (recovered) {
                decryptedChunks[gStart + missingIdx] = recovered;
                completedCount++;
                setProgress(completedCount / manifest.totalChunks);
              }
            }
          }
        }
      }

      if (decryptedChunks.some((c) => c === null)) {
        throw new Error('Some encrypted chunks are still uploading or unavailable.');
      }

      const blobParts = decryptedChunks.map(
        (u) =>
          u!.buffer.slice(u!.byteOffset, u!.byteOffset + u!.byteLength) as ArrayBuffer
      );

      if (manifest.isFolder && manifest.entries.length > 1) {
        const composite = new Blob(blobParts, { type: 'application/x-shush-vfs' });
        for (const entry of manifest.entries) {
          const entryBlob = composite.slice(
            entry.offset,
            entry.offset + entry.sizeBytes,
            entry.mimeType || 'application/octet-stream'
          );
          await saveBlobToDevice(entryBlob, entry.name);
        }
      } else {
        const outMime = manifest.entries[0]?.mimeType || 'application/octet-stream';
        const finalBlob = new Blob(blobParts, { type: outMime });
        const ok = await saveBlobToDevice(finalBlob, manifest.rootName, (ratio) => {
          setProgress(Math.max(0.9, ratio));
        });
        if (!ok) throw new Error('Save canceled or blocked by browser.');
      }
      setCompleted(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed.');
    } finally {
      setDownloading(false);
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

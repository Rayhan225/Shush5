import React, { useEffect, useMemo, useState } from 'react';
import { motion } from 'motion/react';
import {
  X,
  Download,
  Trash2,
  FileText,
  Film,
  Music,
  Image as ImageIcon,
  FileArchive,
  FolderOpen,
  Link2,
  Copy,
  Check,
  ShieldCheck,
  ExternalLink,
} from 'lucide-react';
import type { AttachmentData } from '../types/shush';
import {
  classifyFileKind,
  extractVfsEntryBlob,
  getLocalMediaBlob,
  inferMimeTypeFromName,
  openBlobWithNativeViewer,
  saveBlobToDevice,
} from '../storage/mediaStore';
import {
  copyTextSafely,
  getShushAndroidBridge,
  hasHttpRelayAvailable,
  isNativeCapacitorRuntime,
} from '../config/relayEndpoint';
import { useBackHandler } from '../utils/backNavigation';
import { hapticTick } from '../transport/transportClient';

interface FilePreviewModalProps {
  attachment: AttachmentData;
  localMediaId: string;
  onClose: () => void;
  onSavedToDevice: () => void;
  onDeleteLocalCopy?: () => void;
  onCreateShareLink?: () => Promise<string | null>;
  onNotify: (msg: string) => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function isPreviewableText(mime: string, fileName: string): boolean {
  const m = mime.toLowerCase();
  if (m.startsWith('text/') || m === 'application/json' || m === 'application/xml') return true;
  return /\.(txt|md|json|csv|log|js|ts|tsx|jsx|py|java|kt|html|css|xml|yaml|yml|ini|env|sh)$/i.test(
    fileName
  );
}

export const FilePreviewModal: React.FC<FilePreviewModalProps> = ({
  attachment,
  localMediaId,
  onClose,
  onSavedToDevice,
  onDeleteLocalCopy,
  onCreateShareLink,
  onNotify,
}) => {
  const [blob, setBlob] = useState<Blob | null>(null);
  const [objectUrl, setObjectUrl] = useState<string | null>(null);
  const [textContent, setTextContent] = useState<string | null>(null);
  const [textTruncated, setTextTruncated] = useState(false);
  const [loading, setLoading] = useState(true);
  const [savingProgress, setSavingProgress] = useState<number | null>(null);
  const [copiedText, setCopiedText] = useState(false);
  const [sharingLink, setSharingLink] = useState(false);
  const [openingNative, setOpeningNative] = useState(false);
  const [shareUrl, setShareUrl] = useState(attachment.shareLinkUrl || '');

  const isVirtualFolder = Boolean(attachment.vfsEntries && attachment.vfsEntries.length > 1);
  const isAndroidRuntime = useMemo(
    () =>
      isNativeCapacitorRuntime() ||
      (typeof navigator !== 'undefined' && /Android/i.test(navigator.userAgent)),
    []
  );
  const hasNativeViewerBridge = Boolean(
    getShushAndroidBridge()?.beginNativeTempOpen &&
      getShushAndroidBridge()?.finishNativeTempOpen
  );

  useBackHandler(true, 100, onClose);

  const mime = inferMimeTypeFromName(
    attachment.fileName,
    attachment.mimeType || blob?.type
  ).toLowerCase();
  const kind = useMemo(() => {
    const k = classifyFileKind(attachment.fileName, mime);
    return k === 'archive' ? 'binary' : k;
  }, [mime, attachment.fileName]);

  useEffect(() => {
    let active = true;
    let createdUrl: string | null = null;
    setLoading(true);

    void getLocalMediaBlob(localMediaId).then(async (loaded) => {
      if (!active) return;
      if (!loaded) {
        setLoading(false);
        return;
      }
      setBlob(loaded);
      createdUrl = URL.createObjectURL(loaded);
      setObjectUrl(createdUrl);

      if (isPreviewableText(loaded.type || mime, attachment.fileName)) {
        try {
          const MAX_PREVIEW_BYTES = 256 * 1024;
          const slice = loaded.size > MAX_PREVIEW_BYTES ? loaded.slice(0, MAX_PREVIEW_BYTES) : loaded;
          const text = await slice.text();
          if (active) {
            setTextContent(text);
            setTextTruncated(loaded.size > MAX_PREVIEW_BYTES);
          }
        } catch {
          // Ignore text decode errors
        }
      }
      if (active) setLoading(false);
    });

    return () => {
      active = false;
      if (createdUrl) {
        try {
          URL.revokeObjectURL(createdUrl);
        } catch {
          // Ignore
        }
      }
    };
  }, [localMediaId, mime, attachment.fileName]);

  const handleSaveToDevice = async () => {
    if (!blob || savingProgress !== null) return;
    hapticTick(12);
    setSavingProgress(0.02);
    if (isVirtualFolder && attachment.vfsEntries) {
      let savedCount = 0;
      const entries = attachment.vfsEntries;
      for (let i = 0; i < entries.length; i++) {
        const entry = entries[i];
        const entryBlob = extractVfsEntryBlob(blob, entry);
        const ok = await saveBlobToDevice(entryBlob, entry.name);
        if (ok) savedCount++;
        setSavingProgress((i + 1) / entries.length);
      }
      setSavingProgress(null);
      if (savedCount > 0) {
        onSavedToDevice();
        onNotify(`Saved ${savedCount} file${savedCount === 1 ? '' : 's'} from "${attachment.fileName}".`);
      } else {
        onNotify('Could not export folder files.');
      }
      return;
    }
    const ok = await saveBlobToDevice(blob, attachment.fileName || 'shush-file', (ratio) => {
      setSavingProgress(ratio);
    });
    setSavingProgress(null);
    if (ok) {
      onSavedToDevice();
      onNotify(`Saved "${attachment.fileName}" to Downloads.`);
    } else {
      onNotify('Could not export file to device storage.');
    }
  };

  const handleCopyShareLink = async () => {
    if (sharingLink) return;
    hapticTick(10);
    if (shareUrl) {
      await copyTextSafely(shareUrl);
      onNotify('Zero-install encrypted link copied.');
      return;
    }
    if (!hasHttpRelayAvailable()) {
      onNotify('Web share links need a custom relay URL in Settings → Device & Storage.');
      return;
    }
    if (!onCreateShareLink) return;
    setSharingLink(true);
    try {
      const url = await onCreateShareLink();
      if (url) {
        setShareUrl(url);
        await copyTextSafely(url);
        onNotify('Encrypted web share link copied (key stays in #fragment).');
      } else {
        onNotify('Could not publish encrypted share link.');
      }
    } finally {
      setSharingLink(false);
    }
  };

  const handleOpenInPhoneViewer = async () => {
    if (!blob || openingNative) return;
    hapticTick(10);
    setOpeningNative(true);
    try {
      const opened = await openBlobWithNativeViewer(
        blob,
        attachment.fileName || 'shush-file',
        mime
      );
      if (!opened) {
        onNotify('No viewer app found for this file — tap Save to Device instead.');
      }
    } finally {
      setOpeningNative(false);
    }
  };

  const handleCopyText = async () => {
    if (!textContent) return;
    const ok = await copyTextSafely(textContent);
    if (ok) {
      setCopiedText(true);
      hapticTick(8);
      setTimeout(() => setCopiedText(false), 1800);
    } else {
      onNotify('Could not copy preview text.');
    }
  };

  const ext = (attachment.fileName.split('.').pop() || '').toUpperCase().slice(0, 6);

  return (
    <motion.div
      initial={{ opacity: 0 }}
      animate={{ opacity: 1 }}
      exit={{ opacity: 0 }}
      transition={{ duration: 0.16 }}
      className="fixed inset-0 z-50 bg-black/92 backdrop-blur-md flex flex-col"
      style={{
        paddingTop: 'env(safe-area-inset-top, 0px)',
        paddingBottom: 'env(safe-area-inset-bottom, 0px)',
      }}
    >
      {/* Top Bar */}
      <header className="shrink-0 h-14 px-3 flex items-center justify-between gap-3 border-b border-white/10">
        <button
          type="button"
          onClick={onClose}
          aria-label="Close file viewer"
          className="min-w-[44px] min-h-[44px] rounded-full flex items-center justify-center text-white/90 hover:bg-white/10 active:scale-95 transition-transform"
        >
          <X className="w-5 h-5" />
        </button>

        <div className="min-w-0 flex-1 text-center">
          <div className="text-sm font-semibold text-white truncate">{attachment.fileName}</div>
          <div className="text-[11px] font-mono tabular-nums text-white/65 flex items-center justify-center gap-1.5">
            <span>{formatBytes(blob?.size || attachment.fileSizeBytes)}</span>
            <span aria-hidden="true">·</span>
            <span>{attachment.activeTierLabel || (attachment.transferMode === 'p2p' ? 'Direct P2P' : 'Encrypted Vault')}</span>
          </div>
        </div>

        <div className="flex items-center gap-1 shrink-0">
          {onCreateShareLink && (
            <button
              type="button"
              disabled={sharingLink}
              onClick={() => void handleCopyShareLink()}
              aria-label="Create zero-install encrypted share link"
              title="Copy Zero-Install Encrypted Share Link"
              className="min-w-[44px] min-h-[44px] rounded-full flex items-center justify-center text-white/90 hover:bg-white/10 active:scale-95 transition-transform disabled:opacity-50"
            >
              <Link2 className={`w-4 h-4 ${sharingLink ? 'animate-pulse' : ''}`} />
            </button>
          )}
          {kind === 'text' && textContent !== null ? (
            <button
              type="button"
              onClick={() => void handleCopyText()}
              aria-label="Copy text"
              className="min-w-[44px] min-h-[44px] rounded-full flex items-center justify-center text-white/90 hover:bg-white/10 active:scale-95 transition-transform"
            >
              {copiedText ? <Check className="w-5 h-5 text-emerald-400" /> : <Copy className="w-4 h-4" />}
            </button>
          ) : !onCreateShareLink ? (
            <div className="w-11 shrink-0" />
          ) : null}
        </div>
      </header>

      {/* Main Encrypted Preview Viewport */}
      <div className="flex-1 min-h-0 flex items-center justify-center p-4 overflow-auto">
        {loading ? (
          <div className="text-sm text-white/70 font-mono">Opening encrypted file…</div>
        ) : !blob || !objectUrl ? (
          <div className="text-center max-w-xs space-y-2">
            <FileText className="w-10 h-10 text-white/50 mx-auto" />
            <p className="text-sm text-white/85 font-medium">Local copy not found</p>
            <p className="text-xs text-white/55">
              This file was removed from device storage or is still downloading.
            </p>
          </div>
        ) : kind === 'image' ? (
          <img
            src={objectUrl}
            alt={attachment.fileName}
            className="max-w-full max-h-full object-contain rounded-xl shadow-2xl"
          />
        ) : kind === 'video' ? (
          <video
            src={objectUrl}
            controls
            playsInline
            autoPlay
            className="max-w-full max-h-full rounded-xl bg-black shadow-2xl"
          />
        ) : kind === 'audio' ? (
          <div className="w-full max-w-md rounded-2xl bg-white/8 border border-white/12 p-6 flex flex-col items-center gap-5">
            <div className="w-16 h-16 rounded-2xl bg-white/12 flex items-center justify-center text-white">
              <Music className="w-8 h-8" />
            </div>
            <div className="text-center min-w-0 w-full">
              <div className="text-sm font-semibold text-white truncate">{attachment.fileName}</div>
              <div className="text-xs font-mono tabular-nums text-white/60 mt-1">
                {formatBytes(blob.size)}
              </div>
            </div>
            <audio src={objectUrl} controls className="w-full" />
          </div>
        ) : kind === 'pdf' && !isAndroidRuntime ? (
          <iframe
            src={objectUrl}
            title={attachment.fileName}
            className="w-full h-full max-w-4xl rounded-xl bg-white"
          />
        ) : kind === 'pdf' ? (
          <div className="w-full max-w-sm rounded-2xl bg-white/8 border border-white/12 p-6 text-center space-y-4">
            <div className="w-16 h-16 rounded-2xl bg-rose-500/20 border border-rose-400/25 flex items-center justify-center text-rose-300 mx-auto">
              <FileText className="w-8 h-8" />
            </div>
            <div className="space-y-1">
              <div className="text-base font-semibold text-white break-all">{attachment.fileName}</div>
              <div className="text-xs font-mono tabular-nums text-white/65">
                PDF Document · {formatBytes(blob.size)}
              </div>
              {attachment.merkleRoot && (
                <div className="text-[10.5px] font-mono text-emerald-300/85 truncate">
                  Merkle Root: {attachment.merkleRoot.slice(0, 20)}…
                </div>
              )}
            </div>
            {hasNativeViewerBridge ? (
              <button
                type="button"
                disabled={openingNative}
                onClick={() => void handleOpenInPhoneViewer()}
                className="w-full min-h-[44px] px-4 rounded-xl bg-white/14 hover:bg-white/20 text-white text-sm font-semibold inline-flex items-center justify-center gap-2 active:scale-[0.98] transition-transform disabled:opacity-50"
              >
                <ExternalLink className="w-4 h-4 shrink-0" />
                <span>{openingNative ? 'Opening…' : 'Open PDF on Phone'}</span>
              </button>
            ) : (
              <p className="text-xs text-white/60 leading-relaxed">
                Tap Save to Device below to open this PDF in your phone&apos;s viewer.
              </p>
            )}
          </div>
        ) : kind === 'text' && textContent !== null ? (
          <div className="w-full h-full max-w-3xl rounded-2xl bg-white/6 border border-white/10 flex flex-col overflow-hidden">
            {textTruncated && (
              <div className="px-4 py-2 text-[11px] font-mono text-amber-300/90 border-b border-white/10">
                Showing first 256 KB · Save to Device to view full file
              </div>
            )}
            <pre className="flex-1 p-4 text-xs leading-relaxed font-mono text-white/90 overflow-auto whitespace-pre-wrap break-words">
              {textContent}
            </pre>
          </div>
        ) : isVirtualFolder && attachment.vfsEntries ? (
          <div className="w-full max-w-md rounded-2xl bg-white/8 border border-white/12 overflow-hidden flex flex-col max-h-full">
            <div className="p-4 border-b border-white/10 flex items-center gap-3">
              <div className="w-11 h-11 rounded-xl bg-white/12 flex items-center justify-center text-white shrink-0">
                <FolderOpen className="w-5 h-5" />
              </div>
              <div className="min-w-0 flex-1">
                <div className="text-sm font-semibold text-white truncate">{attachment.fileName}</div>
                <div className="text-[11px] font-mono text-white/65">
                  {attachment.vfsEntries.length} files · {formatBytes(blob.size)} · Zero-zip VFS
                </div>
                {attachment.merkleRoot && (
                  <div className="text-[10px] font-mono text-emerald-300/85 truncate mt-0.5">
                    Merkle: {attachment.merkleRoot.slice(0, 22)}…
                  </div>
                )}
              </div>
            </div>
            <div className="flex-1 overflow-y-auto divide-y divide-white/10">
              {attachment.vfsEntries.map((entry, idx) => (
                <div
                  key={`${entry.path}-${idx}`}
                  className="px-4 py-2.5 flex items-center justify-between gap-3"
                >
                  <div className="min-w-0 flex-1">
                    <div className="text-xs font-medium text-white truncate">{entry.path}</div>
                    <div className="text-[10.5px] font-mono text-white/55">
                      {formatBytes(entry.sizeBytes)}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      hapticTick(8);
                      const entryBlob = extractVfsEntryBlob(blob, entry);
                      void saveBlobToDevice(entryBlob, entry.name).then((ok) => {
                        if (ok) onNotify(`Saved "${entry.name}".`);
                      });
                    }}
                    className="h-8 px-2.5 rounded-lg bg-white/12 hover:bg-white/20 text-white text-[11px] font-semibold shrink-0"
                  >
                    Save
                  </button>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="w-full max-w-sm rounded-2xl bg-white/8 border border-white/12 p-6 text-center space-y-4">
            <div className="w-16 h-16 rounded-2xl bg-white/12 flex items-center justify-center text-white mx-auto">
              {ext === 'ZIP' || ext === 'RAR' || ext === '7Z' || ext === 'TAR' || ext === 'GZ' || ext === 'TGZ' ? (
                <FileArchive className="w-8 h-8" />
              ) : classifyFileKind(attachment.fileName, mime) === 'video' ? (
                <Film className="w-8 h-8" />
              ) : classifyFileKind(attachment.fileName, mime) === 'image' ? (
                <ImageIcon className="w-8 h-8" />
              ) : (
                <FileText className="w-8 h-8" />
              )}
            </div>
            <div className="space-y-1">
              <div className="text-base font-semibold text-white break-all">{attachment.fileName}</div>
              <div className="text-xs font-mono tabular-nums text-white/65">
                {ext ? `${ext} file · ` : ''}
                {formatBytes(blob.size)}
              </div>
              {attachment.merkleRoot && (
                <div className="text-[10.5px] font-mono text-emerald-300/85 truncate">
                  Merkle Root: {attachment.merkleRoot.slice(0, 20)}…
                </div>
              )}
            </div>
            <p className="text-xs text-white/55 leading-relaxed flex items-center justify-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>Stored privately in Shush. Open with a phone app or save to Downloads.</span>
            </p>
            {hasNativeViewerBridge && (
              <button
                type="button"
                disabled={openingNative}
                onClick={() => void handleOpenInPhoneViewer()}
                className="w-full min-h-[42px] px-4 rounded-xl bg-white/14 hover:bg-white/20 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 active:scale-[0.98] transition-transform disabled:opacity-50"
              >
                <ExternalLink className="w-4 h-4 shrink-0" />
                <span>{openingNative ? 'Opening…' : 'Open with Phone App'}</span>
              </button>
            )}
          </div>
        )}
      </div>

      {/* Bottom Thumb-Zone Action Bar */}
      <footer className="shrink-0 px-4 py-3 border-t border-white/10 flex items-center gap-3 max-w-xl w-full mx-auto">
        {onDeleteLocalCopy && (
          <button
            type="button"
            onClick={() => {
              hapticTick(10);
              onDeleteLocalCopy();
              onClose();
            }}
            className="min-h-[46px] px-4 rounded-xl bg-white/10 hover:bg-white/15 text-white/85 text-xs font-medium inline-flex items-center justify-center gap-2 whitespace-nowrap shrink-0 active:scale-[0.98] transition-transform"
          >
            <Trash2 className="w-4 h-4" />
            <span>Remove copy</span>
          </button>
        )}

        <button
          type="button"
          disabled={!blob || savingProgress !== null}
          onClick={() => void handleSaveToDevice()}
          className="flex-1 min-h-[46px] px-4 rounded-xl shush-brand-gradient text-[var(--shush-accent-fg)] text-sm font-semibold inline-flex items-center justify-center gap-2 whitespace-nowrap disabled:opacity-50 active:scale-[0.98] transition-transform"
        >
          <Download className="w-4 h-4 shrink-0" />
          <span>
            {savingProgress !== null
              ? `Saving ${Math.round(savingProgress * 100)}%`
              : attachment.savedToDevice
                ? 'Save Copy to Device'
                : 'Save to Device'}
          </span>
        </button>
      </footer>
    </motion.div>
  );
};

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'motion/react';
import {
  BarChart3,
  BellOff,
  Bookmark,
  Check,
  CheckCheck,
  Clock,
  Eye,
  EyeOff,
  FileText,
  FolderOpen,
  Lock,
  MapPin,
  PhoneCall,
  PhoneMissed,
  Pin,
  Play,
  ShieldCheck,
  Sparkles,
  Star,
  Timer,
  Video,
  X,
} from 'lucide-react';
import type { ChatFontSize, ChatMessage, ChatWallpaperId, Contact } from '../types/shush';
import { getContactDisplayName } from '../data/seedData';
import {
  classifyFileKind,
  formatBytes,
  formatDuration,
  getLocalMediaRecord,
} from '../storage/mediaStore';
import {
  RichMessageText,
  formatDaySeparator,
  getChatFontClass,
  getWallpaperCss,
  isDifferentCalendarDay,
} from '../utils/richText';
import { Avatar } from './Avatar';
import { hapticTick } from '../transport/transportClient';

interface PeekChatModalProps {
  contact: Contact;
  messages: ChatMessage[];
  defaultChatWallpaper?: ChatWallpaperId;
  chatFontSize?: ChatFontSize;
  nowMs: number;
  onClose: () => void;
  onOpenChat: () => void;
  onPinHomeScreenShortcut?: () => void;
}

function formatPeekTime(ts: number): string {
  return new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
}

function formatRelativeLastSeen(ts: number, nowMs: number): string {
  const diffMin = Math.max(1, Math.floor((nowMs - ts) / 60_000));
  if (diffMin < 60) return `Last seen ${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `Last seen ${diffHr}h ago`;
  return `Last seen ${Math.floor(diffHr / 24)}d ago`;
}

export const PeekChatModal: React.FC<PeekChatModalProps> = ({
  contact,
  messages,
  defaultChatWallpaper = 'none',
  chatFontSize = 'md',
  nowMs,
  onClose,
  onOpenChat,
  onPinHomeScreenShortcut,
}) => {
  const [resolvedMedia, setResolvedMedia] = useState<Record<string, string>>({});
  const scrollRef = useRef<HTMLDivElement | null>(null);

  const activeMessages = useMemo(
    () => messages.filter((m) => !m.expiresAt || m.expiresAt > nowMs),
    [messages, nowMs]
  );

  const recentMessages = useMemo(() => activeMessages.slice(-20), [activeMessages]);
  const hiddenEarlierCount = Math.max(0, activeMessages.length - recentMessages.length);

  // Locate the exact first unread incoming message for the unread divider pill
  const unreadDividerMsgId = useMemo(() => {
    const unread = contact.unreadCount || 0;
    if (unread <= 0 || recentMessages.length === 0) return null;
    let remaining = unread;
    let targetId: string | null = null;
    for (let i = recentMessages.length - 1; i >= 0; i--) {
      const m = recentMessages[i];
      if (m.sender === 'peer' && m.type !== 'call-event') {
        targetId = m.id;
        remaining -= 1;
        if (remaining <= 0) break;
      }
    }
    return targetId;
  }, [contact.unreadCount, recentMessages]);

  // Hydrate IndexedDB binary/dataUrl media so real photos, videos, voice notes & video notes render in the snapshot
  useEffect(() => {
    let active = true;
    const idsToLoad = new Set<string>();
    for (const m of recentMessages) {
      if (m.viewOnce) continue;
      if (m.attachment?.localMediaId) idsToLoad.add(m.attachment.localMediaId);
      if (m.voiceNote?.mediaLocalId) idsToLoad.add(m.voiceNote.mediaLocalId);
      if (m.videoNote?.localMediaId) idsToLoad.add(m.videoNote.localMediaId);
    }
    for (const id of idsToLoad) {
      if (resolvedMedia[id]) continue;
      void getLocalMediaRecord(id).then((url) => {
        if (active && url) {
          setResolvedMedia((prev) => (prev[id] ? prev : { ...prev, [id]: url }));
        }
      });
    }
    return () => {
      active = false;
    };
  }, [recentMessages, resolvedMedia]);

  // Scroll snapshot to bottom on open or when new message arrives
  useEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    requestAnimationFrame(() => {
      el.scrollTop = el.scrollHeight;
    });
  }, [contact.id, recentMessages.length]);

  const shownName = contact.isSelfNotes ? 'Saved Messages' : getContactDisplayName(contact);
  const activeWallpaper = contact.chatWallpaper || defaultChatWallpaper || 'none';
  const wallpaperStyle = getWallpaperCss(activeWallpaper, contact.customWallpaperUrl);
  const statusSubtitle = contact.isSelfNotes
    ? 'Private notes · No read receipts'
    : contact.isTyping
      ? 'typing… · No read receipts sent'
      : contact.isOnline
        ? 'Active now · No read receipts sent'
        : contact.lastSeenAt
          ? `${formatRelativeLastSeen(contact.lastSeenAt, nowMs)} · Private peek`
          : 'Private peek · No read receipts sent';

  const resolveAttachmentSrc = (m: ChatMessage): string | undefined => {
    const att = m.attachment;
    if (!att) return undefined;
    if (att.localMediaId && resolvedMedia[att.localMediaId]) {
      return resolvedMedia[att.localMediaId];
    }
    return att.lightDataUrl || att.microPreviewDataUrl;
  };

  return (
    <div
      className="fixed inset-0 z-50 bg-black/72 backdrop-blur-sm flex items-center justify-center p-4"
      onClick={onClose}
    >
      <motion.div
        data-theme={contact.chatTheme && contact.chatTheme !== 'default' ? contact.chatTheme : undefined}
        initial={{ opacity: 0, scale: 0.94, y: 10 }}
        animate={{ opacity: 1, scale: 1, y: 0 }}
        exit={{ opacity: 0, scale: 0.94, y: 10 }}
        transition={{ duration: 0.18 }}
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-3xl bg-[var(--shush-bg)] text-[var(--shush-fg)] border border-[var(--shush-border)] shadow-2xl overflow-hidden flex flex-col max-h-[82vh]"
      >
        {/* Snapshot Header */}
        <div className="px-4 py-3 bg-[var(--shush-surface)] border-b border-[var(--shush-border)] flex items-center justify-between gap-2 shrink-0">
          <div className="flex items-center gap-2.5 min-w-0">
            {contact.isSelfNotes ? (
              <div className="w-10 h-10 rounded-full shush-brand-gradient text-[var(--shush-accent-fg)] flex items-center justify-center shrink-0">
                <Bookmark className="w-4 h-4" />
              </div>
            ) : (
              <Avatar
                name={shownName}
                initials={contact.initials}
                avatarUrl={contact.avatarUrl}
                accentTone={contact.accentTone}
                isOnline={contact.isOnline}
                size="sm"
              />
            )}
            <div className="min-w-0">
              <div className="flex items-center gap-1.5">
                <span className="text-sm font-display font-bold truncate">{shownName}</span>
                {contact.locked && <Lock className="w-3 h-3 text-[var(--shush-accent)] shrink-0" />}
                <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-full bg-[var(--shush-accent-soft)] text-[var(--shush-accent)] text-[9.5px] font-semibold shrink-0">
                  <Eye className="w-2.5 h-2.5" />
                  Peek
                </span>
              </div>
              <div className="text-[11px] text-[var(--shush-muted)] truncate flex items-center gap-1">
                <ShieldCheck className="w-3 h-3 text-emerald-400 shrink-0" />
                <span className="truncate">{statusSubtitle}</span>
              </div>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close private peek"
            className="w-9 h-9 rounded-full flex items-center justify-center text-[var(--shush-muted)] hover:bg-[var(--shush-elevated)] shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Real Chat Snapshot Viewport */}
        <div
          ref={scrollRef}
          style={wallpaperStyle}
          className="flex-1 min-h-[240px] max-h-[54vh] overflow-y-auto no-scrollbar px-3 py-3 space-y-1 bg-[var(--shush-bg)]"
        >
          {hiddenEarlierCount > 0 && (
            <div className="text-center pb-2">
              <span className="inline-block px-2.5 py-0.5 rounded-full bg-[var(--shush-surface)]/85 border border-[var(--shush-border)] text-[10.5px] text-[var(--shush-muted)]">
                Showing latest {recentMessages.length} of {activeMessages.length} messages
              </span>
            </div>
          )}

          {recentMessages.length === 0 ? (
            <div className="py-12 text-center space-y-1.5">
              <p className="text-xs font-medium text-[var(--shush-muted)]">No messages yet.</p>
              <p className="text-[11px] text-[var(--shush-muted)]/80">
                {contact.isSelfNotes
                  ? 'Save private notes, photos, or files to yourself.'
                  : 'Recent messages will appear here without notifying the sender.'}
              </p>
            </div>
          ) : (
            recentMessages.map((msg, idx) => {
              const prev = recentMessages[idx - 1];
              const next = recentMessages[idx + 1];
              const showDayHeader =
                idx === 0 || (prev && isDifferentCalendarDay(prev.timestamp, msg.timestamp));
              const samePrev =
                !showDayHeader &&
                prev &&
                prev.type !== 'call-event' &&
                msg.type !== 'call-event' &&
                prev.sender === msg.sender &&
                msg.timestamp - prev.timestamp < 3 * 60 * 1000;
              const sameNext =
                next &&
                next.type !== 'call-event' &&
                msg.type !== 'call-event' &&
                !isDifferentCalendarDay(msg.timestamp, next.timestamp) &&
                next.sender === msg.sender &&
                next.timestamp - msg.timestamp < 3 * 60 * 1000;
              const isMe = msg.sender === 'me';
              const isPinned = (contact.pinnedMessageIds || []).includes(msg.id);
              const imgSrc = resolveAttachmentSrc(msg);
              const isVideoFile =
                msg.type === 'file' &&
                Boolean(msg.attachment) &&
                classifyFileKind(msg.attachment!.fileName, msg.attachment!.mimeType) === 'video';
              const isFramelessMedia =
                !isPinned &&
                !msg.replyTo &&
                !msg.viewOnce &&
                ((msg.type === 'sticker' && !msg.attachment?.sharedPack) ||
                  msg.type === 'gif' ||
                  msg.type === 'sketch' ||
                  msg.type === 'video-note' ||
                  (msg.type === 'image' && !msg.text) ||
                  (isVideoFile && Boolean(imgSrc)));
              const reactionEntries = Object.entries(msg.reactions || {}).filter(
                ([, list]) => list.length > 0
              );

              if (msg.type === 'call-event' && msg.callEvent) {
                const ce = msg.callEvent;
                const isMissed =
                  ce.direction === 'missed' ||
                  ce.endReason === 'declined' ||
                  ce.endReason === 'no-answer';
                return (
                  <React.Fragment key={msg.id}>
                    {showDayHeader && (
                      <div className="my-2 flex items-center justify-center select-none">
                        <span className="text-[10.5px] font-medium text-[var(--shush-muted)]">
                          {formatDaySeparator(msg.timestamp)}
                        </span>
                      </div>
                    )}
                    <div className="my-2 flex justify-center">
                      <div className="px-3 py-1.5 rounded-2xl bg-[var(--shush-surface)]/90 border border-[var(--shush-border)] flex items-center gap-2">
                        <div
                          className={`w-7 h-7 rounded-full flex items-center justify-center shrink-0 ${
                            isMissed
                              ? 'bg-rose-500/15 text-rose-400'
                              : 'bg-[var(--shush-accent-soft)] text-[var(--shush-accent)]'
                          }`}
                        >
                          {isMissed ? (
                            <PhoneMissed className="w-3.5 h-3.5" />
                          ) : ce.mode === 'video' ? (
                            <Video className="w-3.5 h-3.5" />
                          ) : (
                            <PhoneCall className="w-3.5 h-3.5" />
                          )}
                        </div>
                        <div className="text-left">
                          <div className="text-[11.5px] font-semibold">
                            {isMissed
                              ? `Missed ${ce.mode} call`
                              : `${ce.mode === 'video' ? 'Video' : 'Voice'} call`}
                          </div>
                          <div className="text-[10px] text-[var(--shush-muted)] font-mono tabular-nums">
                            {ce.durationSec > 0 ? formatDuration(ce.durationSec) : ce.direction} ·{' '}
                            {formatPeekTime(msg.timestamp)}
                          </div>
                        </div>
                      </div>
                    </div>
                  </React.Fragment>
                );
              }

              return (
                <React.Fragment key={msg.id}>
                  {showDayHeader && (
                    <div className="my-2 flex items-center justify-center select-none">
                      <span className="text-[10.5px] font-medium text-[var(--shush-muted)] tracking-wide">
                        {formatDaySeparator(msg.timestamp)}
                      </span>
                    </div>
                  )}
                  {msg.id === unreadDividerMsgId && (
                    <div className="my-2 flex items-center justify-center">
                      <span className="px-3 py-0.5 rounded-full bg-[var(--shush-accent-soft)] border border-[var(--shush-accent)]/30 text-[10.5px] font-semibold text-[var(--shush-accent)]">
                        {contact.unreadCount} unread message{contact.unreadCount === 1 ? '' : 's'}
                      </span>
                    </div>
                  )}

                  <div
                    className={`flex flex-col ${isMe ? 'items-end' : 'items-start'} ${
                      samePrev ? 'mt-0.5' : 'mt-2'
                    }`}
                  >
                    <div
                      className={`max-w-[85%] ${
                        isFramelessMedia
                          ? 'bg-transparent p-0'
                          : isMe
                            ? `shush-bubble-out-bg text-[var(--shush-bubble-out-fg)] rounded-[16px] ${
                                sameNext ? 'rounded-br-[10px]' : 'rounded-br-[4px]'
                              } px-3 py-2 shadow-xs`
                            : `bg-[var(--shush-bubble-in)] text-[var(--shush-fg)] rounded-[16px] ${
                                sameNext ? 'rounded-bl-[10px]' : 'rounded-bl-[4px]'
                              } px-3 py-2 shadow-xs`
                      }`}
                    >
                      {isPinned && (
                        <div className="flex items-center gap-1 text-[10px] opacity-80 mb-1">
                          <Pin className="w-2.5 h-2.5" />
                          <span>Pinned</span>
                        </div>
                      )}

                      {msg.replyTo && (
                        <div
                          className={`mb-1.5 px-2 py-1 rounded-lg text-[11px] border-l-2 ${
                            isMe
                              ? 'bg-black/15 border-current/55 text-[var(--shush-bubble-out-fg)]'
                              : 'bg-[var(--shush-bg)]/55 border-[var(--shush-accent)] text-[var(--shush-muted)]'
                          }`}
                        >
                          <div className="font-semibold text-[10px] truncate">
                            {msg.replyTo.senderName}
                            {msg.replyTo.momentId ? ' · Moment' : ''}
                          </div>
                          <div className="truncate opacity-90">{msg.replyTo.preview}</div>
                        </div>
                      )}

                      {/* Shared Sticker Pack */}
                      {msg.type === 'sticker' && msg.attachment?.sharedPack && (
                        <div className="space-y-1.5 min-w-[170px]">
                          <div className="flex items-center gap-1.5 text-[11px] font-semibold">
                            <Sparkles className="w-3.5 h-3.5 shrink-0" />
                            <span className="truncate">Pack: {msg.attachment.sharedPack.name}</span>
                          </div>
                          <div className="grid grid-cols-4 gap-1">
                            {msg.attachment.sharedPack.stickers.slice(0, 4).map((s) => (
                              <img
                                key={s.id}
                                src={s.dataUrl}
                                alt={s.label}
                                referrerPolicy="no-referrer"
                                className="w-9 h-9 rounded-lg bg-black/15 p-0.5 object-contain"
                              />
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Single Sticker */}
                      {msg.type === 'sticker' &&
                        msg.attachment?.stickerDataUrl &&
                        !msg.attachment?.sharedPack && (
                          <img
                            src={msg.attachment.stickerDataUrl}
                            alt={msg.text || 'Sticker'}
                            referrerPolicy="no-referrer"
                            className="w-24 h-24 object-contain drop-shadow-md"
                          />
                        )}

                      {/* GIF */}
                      {msg.type === 'gif' && msg.attachment?.gifUrl && (
                        <img
                          src={msg.attachment.gifUrl}
                          alt={msg.text || 'GIF'}
                          referrerPolicy="no-referrer"
                          className="w-full max-w-[210px] max-h-48 object-cover rounded-[16px] block"
                        />
                      )}

                      {/* Live Sketch */}
                      {msg.type === 'sketch' && msg.attachment?.lightDataUrl && (
                        <img
                          src={msg.attachment.lightDataUrl}
                          alt="Live Sketch"
                          className="w-40 aspect-square object-cover rounded-[16px] block"
                        />
                      )}

                      {/* View-Once Photo (never expose media in peek) */}
                      {msg.type === 'image' && msg.viewOnce && (
                        <div className="flex items-center gap-2 py-0.5 min-w-[155px]">
                          <div className="w-8 h-8 rounded-full bg-black/18 flex items-center justify-center shrink-0">
                            <EyeOff className="w-4 h-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="text-xs font-semibold">
                              {msg.viewOnceOpened ? 'Opened' : 'Photo · View once'}
                            </div>
                            <div className="text-[10px] opacity-75">
                              {msg.viewOnceOpened ? 'Media removed' : 'Open chat to view once'}
                            </div>
                          </div>
                        </div>
                      )}

                      {/* Normal Photo */}
                      {msg.type === 'image' && msg.attachment && !msg.viewOnce && (
                        <div className={`relative overflow-hidden rounded-[16px] ${isFramelessMedia ? '' : 'mb-1'}`}>
                          {imgSrc ? (
                            <img
                              src={imgSrc}
                              alt={msg.attachment.fileName}
                              className={`w-full max-w-[220px] max-h-52 object-cover rounded-[16px] block ${
                                !msg.attachment.hdDownloaded &&
                                !msg.attachment.lightDataUrl &&
                                msg.attachment.microPreviewDataUrl
                                  ? 'blur-[2px] scale-[1.02]'
                                  : ''
                              }`}
                            />
                          ) : (
                            <div className="px-3 py-4 rounded-xl bg-black/15 text-[11px] opacity-80">
                              Photo · {msg.attachment.fileName}
                            </div>
                          )}
                          {isFramelessMedia && !sameNext && (
                            <div className="absolute bottom-1.5 right-1.5 px-1.5 py-0.5 rounded-full bg-black/60 text-white text-[9.5px] font-mono tabular-nums inline-flex items-center gap-1">
                              <span>{formatPeekTime(msg.timestamp)}</span>
                            </div>
                          )}
                        </div>
                      )}

                      {/* Video File Preview */}
                      {isVideoFile && msg.attachment && imgSrc && (
                        <div className="relative overflow-hidden rounded-[16px] max-w-[220px] bg-black">
                          <video
                            src={imgSrc}
                            muted
                            playsInline
                            preload="metadata"
                            className="w-full max-h-48 rounded-[16px] block bg-black"
                          />
                          <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
                            <span className="w-9 h-9 rounded-full bg-black/60 text-white flex items-center justify-center">
                              <Play className="w-4 h-4 ml-0.5" />
                            </span>
                          </div>
                          <div className="px-2.5 py-1 bg-black/75 text-white text-[10px] font-mono truncate flex items-center justify-between gap-2">
                            <span className="truncate">{msg.attachment.fileName}</span>
                            <span className="shrink-0">{formatBytes(msg.attachment.fileSizeBytes)}</span>
                          </div>
                        </div>
                      )}

                      {/* General File / Virtual Folder Attachment */}
                      {msg.type === 'file' && msg.attachment && !(isVideoFile && imgSrc) && (() => {
                        const att = msg.attachment;
                        const isFolder = Boolean(att.vfsEntries && att.vfsEntries.length > 0);
                        const tState = att.transferState;
                        const tPct = Math.round((att.transferProgress || 0) * 100);
                        const statusLabel =
                          tState === 'transferring'
                            ? `${tPct}%`
                            : tState === 'connecting'
                              ? 'Connecting…'
                              : tState === 'waiting-peer'
                                ? 'Waiting for peer'
                                : tState === 'paused'
                                  ? `Paused (${tPct}%)`
                                  : tState === 'failed'
                                    ? 'Interrupted'
                                    : tState === 'canceled'
                                      ? 'Canceled'
                                      : att.activeTierLabel || (att.transferMode === 'p2p' ? 'Direct P2P' : 'Encrypted File');
                        return (
                          <div
                            className={`rounded-xl p-2 flex items-center gap-2.5 min-w-[185px] ${
                              isMe ? 'bg-black/15' : 'bg-[var(--shush-surface)]'
                            }`}
                          >
                            <div
                              className={`w-8 h-8 rounded-lg flex items-center justify-center shrink-0 ${
                                isMe
                                  ? 'bg-current/15 text-[var(--shush-bubble-out-fg)]'
                                  : 'bg-[var(--shush-accent-soft)] text-[var(--shush-accent)]'
                              }`}
                            >
                              {isFolder ? (
                                <FolderOpen className="w-4 h-4" />
                              ) : isVideoFile ? (
                                <Play className="w-4 h-4" />
                              ) : (
                                <FileText className="w-4 h-4" />
                              )}
                            </div>
                            <div className="min-w-0 flex-1">
                              <div className="text-[11.5px] font-semibold truncate">{att.fileName}</div>
                              <div className="text-[10px] opacity-80 font-mono tabular-nums truncate">
                                {formatBytes(att.fileSizeBytes)}
                                {isFolder ? ` · ${att.vfsEntries!.length} files` : ''}
                                {` · ${statusLabel}`}
                              </div>
                            </div>
                          </div>
                        );
                      })()}

                      {/* Voice Note */}
                      {msg.type === 'voice' && msg.voiceNote && (
                        <div className="space-y-1 min-w-[185px]">
                          <div className="flex items-center gap-2">
                            <div
                              className={`w-8 h-8 rounded-full flex items-center justify-center shrink-0 ${
                                isMe
                                  ? 'bg-black/18 text-[var(--shush-bubble-out-fg)]'
                                  : 'shush-brand-gradient text-[var(--shush-accent-fg)]'
                              }`}
                            >
                              <Play className="w-3.5 h-3.5 ml-0.5" />
                            </div>
                            <div className="flex-1 flex flex-col gap-0.5 min-w-0">
                              <div className="flex items-end gap-[2px] h-5">
                                {msg.voiceNote.waveform.slice(0, 24).map((amp, wIdx) => (
                                  <div
                                    key={wIdx}
                                    style={{ height: `${Math.max(18, Math.round(amp * 100))}%` }}
                                    className={`flex-1 rounded-full ${
                                      isMe ? 'bg-current/55' : 'bg-[var(--shush-accent)]/60'
                                    }`}
                                  />
                                ))}
                              </div>
                              <div className="text-[10px] font-mono tabular-nums opacity-80">
                                Voice · {formatDuration(msg.voiceNote.durationSec)}
                              </div>
                            </div>
                          </div>
                          {msg.voiceNote.transcript && (
                            <p className="text-[11px] opacity-85 line-clamp-2 pt-1 border-t border-current/15">
                              {msg.voiceNote.transcript}
                            </p>
                          )}
                        </div>
                      )}

                      {/* Circular Video Note */}
                      {msg.type === 'video-note' && msg.videoNote && (() => {
                        const vnSrc =
                          msg.videoNote.videoDataUrl ||
                          (msg.videoNote.localMediaId
                            ? resolvedMedia[msg.videoNote.localMediaId]
                            : undefined);
                        return (
                          <div className="relative w-32 h-32 rounded-full overflow-hidden border-2 border-[var(--shush-accent)]/60 bg-black">
                            {vnSrc ? (
                              <video
                                src={vnSrc}
                                poster={msg.videoNote.posterDataUrl}
                                muted
                                playsInline
                                preload="metadata"
                                className="w-full h-full object-cover"
                              />
                            ) : msg.videoNote.posterDataUrl ? (
                              <img
                                src={msg.videoNote.posterDataUrl}
                                alt="Video note"
                                className="w-full h-full object-cover"
                              />
                            ) : (
                              <div className="w-full h-full flex items-center justify-center text-[10px] text-white/70">
                                Video note
                              </div>
                            )}
                            <div className="absolute bottom-1.5 left-1/2 -translate-x-1/2 px-1.5 py-0.5 rounded-full bg-black/70 text-white text-[9.5px] font-mono tabular-nums">
                              {formatDuration(msg.videoNote.durationSec)}
                            </div>
                          </div>
                        );
                      })()}

                      {/* Poll */}
                      {msg.type === 'poll' && msg.poll && (() => {
                        const totalVotes = msg.poll.options.reduce((s, o) => s + o.voterIds.length, 0);
                        return (
                          <div className="min-w-[190px] space-y-1.5">
                            <div className="flex items-start gap-1.5">
                              <BarChart3 className="w-3.5 h-3.5 shrink-0 mt-0.5 opacity-85" />
                              <div className="text-xs font-semibold leading-snug">{msg.poll.question}</div>
                            </div>
                            <div className="space-y-1">
                              {msg.poll.options.slice(0, 4).map((opt) => {
                                const pct =
                                  totalVotes > 0 ? Math.round((opt.voterIds.length / totalVotes) * 100) : 0;
                                return (
                                  <div
                                    key={opt.id}
                                    className="relative overflow-hidden rounded-lg px-2 py-1 border border-current/15 text-[11px] flex items-center justify-between gap-2"
                                  >
                                    <div
                                      style={{ width: `${pct}%` }}
                                      className="absolute inset-y-0 left-0 bg-current/12"
                                    />
                                    <span className="relative truncate">{opt.text}</span>
                                    <span className="relative font-mono text-[10px] opacity-80">
                                      {opt.voterIds.length > 0 ? `${pct}%` : ''}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                            <div className="text-[10px] opacity-75 font-mono">
                              {totalVotes} {totalVotes === 1 ? 'vote' : 'votes'}
                            </div>
                          </div>
                        );
                      })()}

                      {/* Location */}
                      {msg.type === 'location' && msg.location && (
                        <div className="flex items-center gap-2 min-w-[175px]">
                          <div className="w-8 h-8 rounded-lg bg-black/18 flex items-center justify-center shrink-0">
                            <MapPin className="w-4 h-4" />
                          </div>
                          <div className="min-w-0">
                            <div className="text-xs font-semibold truncate">
                              {msg.location.label || 'Shared Location'}
                            </div>
                            <div className="text-[10px] font-mono opacity-80">
                              {msg.location.latitude.toFixed(4)}, {msg.location.longitude.toFixed(4)}
                            </div>
                          </div>
                        </div>
                      )}

                      {/* Contact Card */}
                      {msg.type === 'contact-card' && msg.contactCard && (
                        <div className="flex items-center gap-2 min-w-[175px]">
                          <Avatar
                            name={msg.contactCard.displayName}
                            initials={msg.contactCard.initials || msg.contactCard.displayName.slice(0, 2).toUpperCase()}
                            avatarUrl={msg.contactCard.avatarUrl}
                            accentTone={msg.contactCard.accentTone || 'from-cyan-500 to-indigo-500'}
                            size="sm"
                          />
                          <div className="min-w-0">
                            <div className="text-xs font-semibold truncate">{msg.contactCard.displayName}</div>
                            <div className="text-[10px] font-mono opacity-80 truncate">
                              {msg.contactCard.handle}
                            </div>
                          </div>
                        </div>
                      )}

                      {/* Text / Caption */}
                      {msg.type !== 'voice' &&
                        msg.type !== 'sticker' &&
                        msg.type !== 'gif' &&
                        msg.type !== 'sketch' &&
                        msg.type !== 'poll' &&
                        msg.type !== 'location' &&
                        msg.type !== 'contact-card' &&
                        msg.type !== 'video-note' &&
                        msg.text && (
                          <RichMessageText
                            text={msg.text}
                            isMine={isMe}
                            className={`${getChatFontClass(chatFontSize)} text-[13px] leading-snug`}
                          />
                        )}

                      {/* Timestamp + Status Row */}
                      {(!sameNext || msg.editedAt || msg.starred || msg.silent || msg.expiresAt) &&
                        !(isFramelessMedia && msg.type === 'image') && (
                          <div
                            className={`mt-1 flex items-center justify-end gap-1 text-[9.5px] font-mono tabular-nums ${
                              isFramelessMedia
                                ? 'text-[var(--shush-muted)] px-1'
                                : isMe
                                  ? 'text-[var(--shush-bubble-out-fg)]/75'
                                  : 'text-[var(--shush-muted)]'
                            }`}
                          >
                            {msg.starred && <Star className="w-2.5 h-2.5 fill-current text-amber-400" />}
                            {msg.silent && <BellOff className="w-2.5 h-2.5 opacity-80" />}
                            {msg.expiresAt && <Timer className="w-2.5 h-2.5 opacity-80" />}
                            {msg.editedAt && <span className="font-sans italic opacity-85">edited</span>}
                            <span>{formatPeekTime(msg.timestamp)}</span>
                            {isMe && (
                              <span className="inline-flex items-center ml-0.5">
                                {msg.status === 'queued' && <Clock className="w-3 h-3 opacity-80" />}
                                {msg.status === 'sent' && <Check className="w-3 h-3" />}
                                {msg.status === 'delivered' && <CheckCheck className="w-3 h-3" />}
                                {msg.status === 'read' && (
                                  <CheckCheck className="w-3 h-3 text-[var(--shush-secondary)]" />
                                )}
                              </span>
                            )}
                          </div>
                        )}
                    </div>

                    {reactionEntries.length > 0 && (
                      <div className={`flex items-center gap-1 -mt-1 z-10 ${isMe ? 'mr-1.5' : 'ml-1.5'}`}>
                        {reactionEntries.map(([emoji, users]) => (
                          <span
                            key={emoji}
                            className="h-5 px-1.5 rounded-full bg-[var(--shush-surface)] border border-[var(--shush-border)] text-[11px] inline-flex items-center gap-0.5 shadow-sm"
                          >
                            <span>{emoji}</span>
                            {users.length > 1 && <span className="text-[9.5px] font-mono">{users.length}</span>}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </React.Fragment>
              );
            })
          )}
        </div>

        {/* Snapshot Actions */}
        <div className="p-3 bg-[var(--shush-surface)] border-t border-[var(--shush-border)] flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              hapticTick(8);
              onOpenChat();
            }}
            className="flex-1 h-10 rounded-xl shush-brand-gradient text-[var(--shush-accent-fg)] text-xs font-semibold active:scale-[0.99] transition-transform"
          >
            Open Chat
          </button>
          {onPinHomeScreenShortcut && !contact.isSelfNotes && (
            <button
              type="button"
              onClick={() => {
                hapticTick(8);
                onPinHomeScreenShortcut();
              }}
              className="h-10 px-3 rounded-xl bg-[var(--shush-elevated)] text-xs font-semibold flex items-center gap-1 active:scale-[0.99] transition-transform"
            >
              <Pin className="w-3.5 h-3.5" />
              Shortcut
            </button>
          )}
        </div>
      </motion.div>
    </div>
  );
};

import type {
  HybridSourceEndpoint,
  HybridTransportTier,
  P2PTransferState,
} from '../types/shush';
import { base64ToBytes, bytesToBase64 } from '../crypto/vault';
import {
  assembleBinaryP2PChunksToBlob,
  clearBinaryP2PChunks,
  deleteTransferBitmapRecord,
  formatBytes,
  getBinaryP2PChunk,
  getLocalMediaBlob,
  getTransferBitmapRecord,
  listBinaryP2PChunkIndices,
  putBinaryP2PChunk,
  putLocalMediaBlob,
  putTransferBitmapRecord,
} from '../storage/mediaStore';
import { getShushAndroidBridge, hasHttpRelayAvailable } from '../config/relayEndpoint';
import { getCallIceServers } from './callEngine';
import { transportClient } from './transportClient';
import {
  computeBlobMerkleTree,
  decryptBinaryParityPacket,
  encryptBinaryParityPacket,
  fetchHybridEncryptedChunk,
  fetchHybridParityPacket,
  getParityGroupIndexForChunk,
  isHybridMeshConnected,
  registerHybridWatchToken,
  sha256BytesHex,
  uploadHybridEncryptedChunk,
} from './hybridFilePipeline';
import {
  BINARY_PARITY_GROUP_SIZE,
  encodeBinaryParityGroup,
  recoverBinaryParityChunk,
} from './swarmParity';

// 48 KB raw binary chunk size -> stays safely under WebRTC SCTP 64 KB message limits on all browsers/WebViews
export const P2P_CHUNK_BYTES = 48 * 1024;
const HEADER_BYTES = 44; // 36-byte ASCII transferId + 4-byte uint32BE chunkIndex + 4-byte uint32BE totalChunks
const HIGH_WATER_MARK = 1024 * 1024; // 1 MB DataChannel send buffer ceiling
const LOW_WATER_MARK = 256 * 1024; // 256 KB resume threshold
const STALL_FAILOVER_MS = 3000; // 3s P2P stall timeout before Tier 3/4/5 HTTP/Range failover
const MAX_AUTO_RELAY_SEED_BYTES = 24 * 1024 * 1024; // Auto-seed encrypted chunks to Tier 3 relay for offline delivery up to 24 MB

export interface P2PTransferProgressUpdate {
  transferId: string;
  contactId: string;
  messageId: string;
  state: P2PTransferState;
  progress: number;
  receivedChunks: number;
  totalChunks: number;
  speedBps?: number;
  etaSec?: number;
  localMediaId?: string;
  activeTier?: HybridTransportTier;
  activeTierLabel?: string;
}

export interface OutboundP2PFileJob {
  transferId: string;
  contactId: string;
  peerRendezvousId: string;
  messageId: string;
  localMediaId: string;
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  totalChunks: number;
  keyB64: string; // 32-byte AES-256-GCM key + 8-byte nonce prefix concatenated (40 bytes)
  state: P2PTransferState;
  pausedByUser: boolean;
  sending: boolean;
  seedingFallback: boolean;
  relaySeeded: boolean;
  peerRequested: boolean;
  restartScan: boolean;
  sentCount: number;
  acknowledgedSet: Set<number>;
  lastSpeedTs: number;
  lastSpeedBytes: number;
  speedBps: number;
  activeTier: HybridTransportTier;
  activeTierLabel: string;
  merkleRoot?: string;
  parityEnabled?: boolean;
  endpoints?: HybridSourceEndpoint[];
  fallbackTimer?: ReturnType<typeof setTimeout> | null;
}

export interface InboundP2PFileJob {
  transferId: string;
  contactId: string;
  peerRendezvousId: string;
  messageId: string;
  fileName: string;
  mimeType: string;
  fileSizeBytes: number;
  totalChunks: number;
  keyB64: string;
  state: P2PTransferState;
  pausedByUser: boolean;
  receivedSet: Set<number>;
  completing: boolean;
  pullingFallback: boolean;
  fallbackAttempts: number;
  lastChunkRxTs: number;
  lastPersistTs: number;
  lastWantSentTs: number;
  lastWantCount: number;
  stallTimer: ReturnType<typeof setTimeout> | null;
  lastSpeedTs: number;
  lastSpeedBytes: number;
  speedBps: number;
  activeTier: HybridTransportTier;
  activeTierLabel: string;
  merkleRoot?: string;
  chunkHashes?: string[];
  parityEnabled?: boolean;
  endpoints?: HybridSourceEndpoint[];
}

interface PeerFileChannel {
  pc: RTCPeerConnection;
  dc: RTCDataChannel | null;
  iceBuffer: RTCIceCandidateInit[];
  iceFlushTimer: ReturnType<typeof setTimeout> | null;
  pendingRemoteIce: RTCIceCandidateInit[];
  connectingSince: number;
}

function encodeTransferIdFixed(id: string): Uint8Array {
  const out = new Uint8Array(36);
  const raw = new TextEncoder().encode(id.slice(0, 36));
  out.set(raw, 0);
  return out;
}

function decodeTransferIdFixed(bytes: Uint8Array): string {
  let end = 36;
  while (end > 0 && bytes[end - 1] === 0) end--;
  return new TextDecoder().decode(bytes.subarray(0, end));
}

/**
 * Generates a fresh 40-byte key bundle (32-byte AES-256-GCM key + 8-byte deterministic IV prefix)
 * so every single chunk index gets a unique 96-bit GCM nonce with zero extra per-chunk IV overhead.
 */
export function generateP2PFileKeyBundle(): string {
  const raw = new Uint8Array(40);
  crypto.getRandomValues(raw);
  return bytesToBase64(raw);
}

async function importChunkKey(keyBundleB64: string): Promise<{ key: CryptoKey; prefix: Uint8Array } | null> {
  try {
    const raw = base64ToBytes(keyBundleB64);
    if (raw.byteLength < 40) return null;
    const keyBytes = raw.slice(0, 32);
    const prefix = raw.slice(32, 40);
    const key = await crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
    return { key, prefix };
  } catch {
    return null;
  }
}

function buildChunkIv(prefix: Uint8Array, chunkIndex: number): Uint8Array<ArrayBuffer> {
  const iv = new Uint8Array(new ArrayBuffer(12));
  iv.set(prefix.subarray(0, 8), 0);
  const dv = new DataView(iv.buffer);
  dv.setUint32(8, chunkIndex >>> 0, false);
  return iv;
}

/**
 * Zero-Server, Zero-Leak Binary WebRTC P2P File Streaming Engine.
 *
 * - Streams multi-GB files directly peer-to-peer over a dedicated binary `shush-file` DataChannel.
 * - Zero file bytes ever touch any server or public MQTT broker.
 * - Constant ~4 MB memory footprint via `Blob.slice()` + IndexedDB binary chunk storage.
 * - Double-encrypted (WebRTC DTLS + per-chunk AES-256-GCM with GCM integrity verification).
 * - Automatic offline waiting queue & bitmap-based resume the instant both peers are online.
 */
export class ShushP2PFileEngine {
  private myRendezvousId = '';
  private onUpdate: ((update: P2PTransferProgressUpdate) => void) | null = null;
  private onNotify: ((message: string) => void) | null = null;

  private outbound = new Map<string, OutboundP2PFileJob>();
  private inbound = new Map<string, InboundP2PFileJob>();
  private channels = new Map<string, PeerFileChannel>();
  private keyCache = new Map<string, { key: CryptoKey; prefix: Uint8Array }>();
  private onlinePeers = new Set<string>();

  public configure(opts: {
    myRendezvousId: string;
    onUpdate: (update: P2PTransferProgressUpdate) => void;
    onNotify: (message: string) => void;
  }) {
    this.myRendezvousId = opts.myRendezvousId;
    this.onUpdate = opts.onUpdate;
    this.onNotify = opts.onNotify;
  }

  public setMyRendezvousId(id: string) {
    this.myRendezvousId = id;
  }

  public markPeerPresence(peerRendezvousId: string, online: boolean) {
    if (!peerRendezvousId) return;
    if (online) {
      this.onlinePeers.add(peerRendezvousId);
      // Automatically wake waiting outbound & inbound transfers for this peer
      void this.tryResumePeerTransfers(peerRendezvousId);
    } else {
      this.onlinePeers.delete(peerRendezvousId);
      this.handlePeerDisconnected(peerRendezvousId);
    }
  }

  /**
   * Retries any pending Blind Relay seeding for offline-queued files and re-polls waiting inbound jobs
   * whenever local network/relay connectivity is restored.
   */
  public onTransportConnected() {
    for (const job of this.outbound.values()) {
      const ch = this.channels.get(job.peerRendezvousId);
      const dcOpen = Boolean(ch?.dc && ch.dc.readyState === 'open');
      if (
        !job.pausedByUser &&
        !job.relaySeeded &&
        job.state !== 'completed' &&
        job.state !== 'canceled' &&
        job.fileSizeBytes <= MAX_AUTO_RELAY_SEED_BYTES &&
        (!this.onlinePeers.has(job.peerRendezvousId) || !dcOpen)
      ) {
        if (!this.onlinePeers.has(job.peerRendezvousId)) {
          void this.seedHybridRelayFallback(job);
        } else {
          this.scheduleOutboundFallbackSeed(job, 3500);
        }
      }
    }
    for (const job of this.inbound.values()) {
      if (!job.pausedByUser && job.state !== 'completed' && job.state !== 'canceled') {
        job.fallbackAttempts = 0;
        this.scheduleStallFailover(job, 600);
      }
    }
  }

  private scheduleOutboundFallbackSeed(job: OutboundP2PFileJob, delayMs = 3500) {
    if (job.fallbackTimer) clearTimeout(job.fallbackTimer);
    if (
      job.pausedByUser ||
      job.relaySeeded ||
      job.state === 'completed' ||
      job.state === 'canceled' ||
      job.fileSizeBytes > MAX_AUTO_RELAY_SEED_BYTES
    ) {
      return;
    }
    job.fallbackTimer = setTimeout(() => {
      job.fallbackTimer = null;
      const curState = job.state as P2PTransferState;
      if (job.pausedByUser || job.relaySeeded || curState === 'completed' || curState === 'canceled') {
        return;
      }
      const ch = this.channels.get(job.peerRendezvousId);
      const dcOpen = Boolean(ch?.dc && ch.dc.readyState === 'open');
      if (!dcOpen || (job.sentCount === 0 && !this.onlinePeers.has(job.peerRendezvousId))) {
        void this.seedHybridRelayFallback(job);
      }
    }, delayMs);
  }

  public registerOutboundJob(params: {
    transferId: string;
    contactId: string;
    peerRendezvousId: string;
    messageId: string;
    localMediaId: string;
    fileName: string;
    mimeType: string;
    fileSizeBytes: number;
    keyB64: string;
    initialState?: P2PTransferState;
    merkleRoot?: string;
    parityEnabled?: boolean;
    endpoints?: HybridSourceEndpoint[];
  }): OutboundP2PFileJob {
    const safeTransferId = params.transferId.slice(0, 36);
    const totalChunks = Math.max(1, Math.ceil(Math.max(1, params.fileSizeBytes) / P2P_CHUNK_BYTES));
    const existing = this.outbound.get(safeTransferId);
    if (existing) return existing;

    const job: OutboundP2PFileJob = {
      transferId: safeTransferId,
      contactId: params.contactId,
      peerRendezvousId: params.peerRendezvousId,
      messageId: params.messageId,
      localMediaId: params.localMediaId,
      fileName: params.fileName,
      mimeType: params.mimeType,
      fileSizeBytes: params.fileSizeBytes,
      totalChunks,
      keyB64: params.keyB64,
      state: params.initialState || 'waiting-peer',
      pausedByUser: params.initialState === 'paused',
      sending: false,
      seedingFallback: false,
      relaySeeded: false,
      peerRequested: false,
      restartScan: false,
      sentCount: 0,
      acknowledgedSet: new Set(),
      lastSpeedTs: Date.now(),
      lastSpeedBytes: 0,
      speedBps: 0,
      activeTier: 'global-p2p',
      activeTierLabel: 'Global P2P',
      merkleRoot: params.merkleRoot,
      parityEnabled: params.parityEnabled ?? true,
      endpoints: params.endpoints,
    };
    this.outbound.set(job.transferId, job);

    if (!job.pausedByUser && this.onlinePeers.has(job.peerRendezvousId)) {
      void this.ensureFileChannel(job.peerRendezvousId);
    }

    // Seed encrypted chunks + parity immediately when peer is offline,
    // or after a brief 3.5s grace period if P2P ICE fails behind carrier CGNAT.
    if (!job.pausedByUser && job.fileSizeBytes <= MAX_AUTO_RELAY_SEED_BYTES) {
      if (!this.onlinePeers.has(job.peerRendezvousId)) {
        void this.seedHybridRelayFallback(job);
      } else {
        this.scheduleOutboundFallbackSeed(job, 3500);
      }
    }
    return job;
  }

  public async registerInboundJob(params: {
    transferId: string;
    contactId: string;
    peerRendezvousId: string;
    messageId: string;
    fileName: string;
    mimeType: string;
    fileSizeBytes: number;
    totalChunks: number;
    keyB64: string;
    initialState?: P2PTransferState;
    merkleRoot?: string;
    chunkHashes?: string[];
    parityEnabled?: boolean;
    endpoints?: HybridSourceEndpoint[];
  }): Promise<InboundP2PFileJob> {
    const safeTransferId = params.transferId.slice(0, 36);
    const existing = this.inbound.get(safeTransferId);
    if (existing) return existing;

    const [alreadyReceived, persistedBitmap] = await Promise.all([
      listBinaryP2PChunkIndices(safeTransferId),
      getTransferBitmapRecord(safeTransferId),
    ]);
    const totalChunks = Math.max(
      1,
      params.totalChunks || Math.ceil(Math.max(1, params.fileSizeBytes) / P2P_CHUNK_BYTES)
    );
    const alreadySet = new Set<number>(alreadyReceived);
    const mergedIndices = new Set<number>(alreadyReceived);
    if (persistedBitmap?.verifiedRanges) {
      for (const idx of this.expandRangesToSet(persistedBitmap.verifiedRanges, totalChunks)) {
        if (alreadySet.has(idx)) mergedIndices.add(idx);
      }
    } else if (persistedBitmap?.verifiedBitmap) {
      for (let i = 0; i < persistedBitmap.verifiedBitmap.length && i < totalChunks; i++) {
        if (persistedBitmap.verifiedBitmap[i] === 1 && alreadySet.has(i)) {
          mergedIndices.add(i);
        }
      }
    }

    const job: InboundP2PFileJob = {
      transferId: safeTransferId,
      contactId: params.contactId,
      peerRendezvousId: params.peerRendezvousId,
      messageId: params.messageId,
      fileName: params.fileName,
      mimeType: params.mimeType,
      fileSizeBytes: params.fileSizeBytes,
      totalChunks,
      keyB64: params.keyB64,
      state: params.initialState || 'waiting-peer',
      pausedByUser: params.initialState === 'paused',
      receivedSet: mergedIndices,
      completing: false,
      pullingFallback: false,
      fallbackAttempts: 0,
      lastChunkRxTs: Date.now(),
      lastPersistTs: 0,
      lastWantSentTs: 0,
      lastWantCount: -1,
      stallTimer: null,
      lastSpeedTs: Date.now(),
      lastSpeedBytes: mergedIndices.size * P2P_CHUNK_BYTES,
      speedBps: 0,
      activeTier: 'global-p2p',
      activeTierLabel: 'Global P2P',
      merkleRoot: params.merkleRoot,
      chunkHashes: params.chunkHashes,
      parityEnabled: params.parityEnabled ?? true,
      endpoints: params.endpoints,
    };
    this.inbound.set(job.transferId, job);

    if (job.receivedSet.size >= job.totalChunks) {
      void this.finalizeInboundJob(job);
      return job;
    }

    if (!job.pausedByUser) {
      // Request chunks from sender over direct P2P immediately
      this.sendFileWant(job);
      void this.ensureFileChannel(job.peerRendezvousId);

      // Schedule 3s failover check to Tier 3/4/5 HTTP endpoints if P2P hasn't delivered
      this.scheduleStallFailover(job);
    }
    return job;
  }

  public pauseTransfer(transferId: string) {
    const out = this.outbound.get(transferId);
    if (out) {
      out.pausedByUser = true;
      out.state = 'paused';
      this.sendControl(out.peerRendezvousId, { p2pAction: 'file-pause', transferId });
      this.emitOutbound(out);
      return;
    }
    const inb = this.inbound.get(transferId);
    if (inb) {
      inb.pausedByUser = true;
      inb.state = 'paused';
      this.sendControl(inb.peerRendezvousId, { p2pAction: 'file-pause', transferId });
      this.emitInbound(inb);
    }
  }

  public resumeTransfer(transferId: string) {
    const out = this.outbound.get(transferId);
    if (out) {
      out.pausedByUser = false;
      out.state = this.onlinePeers.has(out.peerRendezvousId) ? 'transferring' : 'waiting-peer';
      this.emitOutbound(out);
      this.sendControl(out.peerRendezvousId, { p2pAction: 'file-resume', transferId });
      if (!this.onlinePeers.has(out.peerRendezvousId) && !out.relaySeeded && out.fileSizeBytes <= MAX_AUTO_RELAY_SEED_BYTES) {
        void this.seedHybridRelayFallback(out);
      }
      void this.ensureFileChannel(out.peerRendezvousId).then(() => {
        void this.pumpOutboundJob(out);
      });
      return;
    }
    const inb = this.inbound.get(transferId);
    if (inb) {
      inb.pausedByUser = false;
      inb.fallbackAttempts = 0;
      inb.state = 'waiting-peer';
      this.emitInbound(inb);
      this.sendFileWant(inb, true);
      void this.ensureFileChannel(inb.peerRendezvousId);
      this.scheduleStallFailover(inb, 800);
    }
  }

  public cancelTransfer(transferId: string) {
    const out = this.outbound.get(transferId);
    if (out) {
      out.pausedByUser = true;
      out.state = 'canceled';
      if (out.fallbackTimer) {
        clearTimeout(out.fallbackTimer);
        out.fallbackTimer = null;
      }
      this.sendControl(out.peerRendezvousId, { p2pAction: 'file-cancel', transferId });
      this.emitOutbound(out);
      this.syncAndroidTransferNotification(out.transferId, out.fileName, 0, out.fileSizeBytes, false);
      this.outbound.delete(transferId);
      this.keyCache.delete(transferId);
      return;
    }
    const inb = this.inbound.get(transferId);
    if (inb) {
      inb.pausedByUser = true;
      inb.state = 'canceled';
      if (inb.stallTimer) {
        clearTimeout(inb.stallTimer);
        inb.stallTimer = null;
      }
      this.sendControl(inb.peerRendezvousId, { p2pAction: 'file-cancel', transferId });
      this.emitInbound(inb);
      this.syncAndroidTransferNotification(inb.transferId, inb.fileName, 0, inb.fileSizeBytes, false);
      this.inbound.delete(transferId);
      this.keyCache.delete(transferId);
      void clearBinaryP2PChunks(transferId);
      void deleteTransferBitmapRecord(transferId);
    }
  }

  public async seedTransferToRelay(transferId: string): Promise<boolean> {
    const out = this.outbound.get(transferId);
    if (!out) return false;
    return this.seedHybridRelayFallback(out);
  }

  public getOutboundJob(transferId: string): OutboundP2PFileJob | undefined {
    return this.outbound.get(transferId);
  }

  public getActiveTransferIds(): Set<string> {
    const ids = new Set<string>();
    for (const [id, job] of this.outbound.entries()) {
      if (job.state !== 'completed' && job.state !== 'canceled') ids.add(id);
    }
    for (const [id, job] of this.inbound.entries()) {
      if (job.state !== 'completed' && job.state !== 'canceled') ids.add(id);
    }
    return ids;
  }

  public handleSignal(fromPeerId: string, sig: Record<string, unknown>) {
    if (!fromPeerId || fromPeerId === this.myRendezvousId) return;
    this.onlinePeers.add(fromPeerId);

    const p2pAction = typeof sig.p2pAction === 'string' ? sig.p2pAction : '';
    if (p2pAction) {
      this.handleControlMessage(fromPeerId, sig);
      return;
    }

    void this.handleWebRtcSignal(fromPeerId, sig);
  }

  private handleControlMessage(fromPeerId: string, msg: Record<string, unknown>) {
    const action = String(msg.p2pAction || '');
    const transferId = String(msg.transferId || '');
    if (!transferId) return;

    if (action === 'file-want') {
      const out = this.outbound.get(transferId);
      if (!out || out.state === 'canceled' || out.state === 'completed') return;
      const ranges = Array.isArray(msg.haveRanges) ? (msg.haveRanges as Array<[number, number]>) : [];
      const haveSet = this.expandRangesToSet(ranges, out.totalChunks);
      const isResync = msg.resync === true;
      if (!out.peerRequested || isResync) {
        out.acknowledgedSet = haveSet;
        out.sentCount = out.acknowledgedSet.size;
        out.restartScan = true;
      } else {
        for (const idx of haveSet) {
          out.acknowledgedSet.add(idx);
        }
        out.sentCount = out.acknowledgedSet.size;
      }
      out.peerRequested = true;
      if (
        msg.needFallback === true &&
        !out.pausedByUser &&
        !out.relaySeeded &&
        out.fileSizeBytes <= MAX_AUTO_RELAY_SEED_BYTES
      ) {
        void this.seedHybridRelayFallback(out);
      }
      if (!out.pausedByUser && !out.sending && out.acknowledgedSet.size < out.totalChunks) {
        void this.ensureFileChannel(fromPeerId).then(() => {
          void this.pumpOutboundJob(out);
        });
      }
      return;
    }

    if (action === 'file-pause') {
      const out = this.outbound.get(transferId);
      if (out && out.state !== 'completed') {
        out.state = 'paused';
        this.emitOutbound(out);
      }
      const inb = this.inbound.get(transferId);
      if (inb && inb.state !== 'completed') {
        if (inb.stallTimer) {
          clearTimeout(inb.stallTimer);
          inb.stallTimer = null;
        }
        inb.state = 'paused';
        this.emitInbound(inb);
      }
      return;
    }

    if (action === 'file-resume') {
      const inb = this.inbound.get(transferId);
      if (inb && !inb.pausedByUser && inb.state !== 'completed') {
        this.sendFileWant(inb);
      }
      const out = this.outbound.get(transferId);
      if (out && !out.pausedByUser && out.state !== 'completed') {
        out.peerRequested = true;
        out.restartScan = true;
        void this.ensureFileChannel(fromPeerId).then(() => {
          void this.pumpOutboundJob(out);
        });
      }
      return;
    }

    if (action === 'file-complete') {
      const out = this.outbound.get(transferId);
      if (out) {
        if (out.fallbackTimer) {
          clearTimeout(out.fallbackTimer);
          out.fallbackTimer = null;
        }
        out.state = 'completed';
        out.sentCount = out.totalChunks;
        out.speedBps = 0;
        this.emitOutbound(out);
        this.syncAndroidTransferNotification(out.transferId, out.fileName, 100, out.fileSizeBytes, false);
        this.outbound.delete(transferId);
        this.keyCache.delete(transferId);
      }
      return;
    }

    if (action === 'file-cancel') {
      const out = this.outbound.get(transferId);
      if (out) {
        if (out.fallbackTimer) {
          clearTimeout(out.fallbackTimer);
          out.fallbackTimer = null;
        }
        out.state = 'canceled';
        this.emitOutbound(out);
        this.syncAndroidTransferNotification(out.transferId, out.fileName, 0, out.fileSizeBytes, false);
        this.outbound.delete(transferId);
        this.keyCache.delete(transferId);
      }
      const inb = this.inbound.get(transferId);
      if (inb) {
        inb.state = 'canceled';
        if (inb.stallTimer) {
          clearTimeout(inb.stallTimer);
          inb.stallTimer = null;
        }
        this.emitInbound(inb);
        this.syncAndroidTransferNotification(inb.transferId, inb.fileName, 0, inb.fileSizeBytes, false);
        this.inbound.delete(transferId);
        this.keyCache.delete(transferId);
        void clearBinaryP2PChunks(transferId);
        void deleteTransferBitmapRecord(transferId);
      }
    }
  }

  private sendControl(targetPeerId: string, payload: Record<string, unknown>) {
    // Prefer open file DataChannel for instant control frames, fall back to E2E signaling
    const ch = this.channels.get(targetPeerId);
    if (ch?.dc && ch.dc.readyState === 'open') {
      try {
        ch.dc.send(JSON.stringify(payload));
        return;
      } catch {
        // Fall through to relay signaling
      }
    }
    transportClient.sendCallSignal(targetPeerId, {
      channelType: 'p2p-file',
      ...payload,
    });
  }

  private sendFileWant(job: InboundP2PFileJob, forceResync = false, needFallback = false) {
    const now = Date.now();
    if (!forceResync && !needFallback && now - job.lastWantSentTs < 300 && job.receivedSet.size === job.lastWantCount) {
      return;
    }
    job.lastWantSentTs = now;
    job.lastWantCount = job.receivedSet.size;
    this.sendControl(job.peerRendezvousId, {
      p2pAction: 'file-want',
      transferId: job.transferId,
      haveRanges: this.compressIndicesToRanges(job.receivedSet),
      resync: forceResync || undefined,
      needFallback: needFallback || undefined,
    });
  }

  private async tryResumePeerTransfers(peerRendezvousId: string) {
    let hasWork = false;
    for (const job of this.inbound.values()) {
      if (job.peerRendezvousId === peerRendezvousId && !job.pausedByUser && job.state !== 'completed') {
        hasWork = true;
        this.sendFileWant(job, true);
      }
    }
    for (const job of this.outbound.values()) {
      if (job.peerRendezvousId === peerRendezvousId && !job.pausedByUser && job.state !== 'completed') {
        hasWork = true;
      }
    }
    if (!hasWork) return;

    await this.ensureFileChannel(peerRendezvousId);
    for (const job of this.outbound.values()) {
      if (job.peerRendezvousId === peerRendezvousId && !job.pausedByUser && job.state !== 'completed') {
        void this.pumpOutboundJob(job);
      }
    }
  }

  private handlePeerDisconnected(peerRendezvousId: string) {
    for (const job of this.outbound.values()) {
      if (job.peerRendezvousId === peerRendezvousId && job.state !== 'completed' && job.state !== 'canceled') {
        // Wait for receiver's authoritative haveRanges on reconnect instead of assuming buffered chunks landed
        job.peerRequested = false;
        if (job.state === 'transferring' || job.state === 'connecting') {
          job.state = 'waiting-peer';
          job.speedBps = 0;
          this.emitOutbound(job);
        }
        // Seamless offline continuity: if peer dropped mid-transfer, seed remainder to Blind Relay
        if (!job.pausedByUser && !job.relaySeeded && job.fileSizeBytes <= MAX_AUTO_RELAY_SEED_BYTES) {
          void this.seedHybridRelayFallback(job);
        }
      }
    }
    for (const job of this.inbound.values()) {
      if (job.peerRendezvousId === peerRendezvousId && !job.pausedByUser && job.state !== 'completed' && job.state !== 'canceled') {
        if (job.state === 'transferring' || job.state === 'connecting') {
          job.state = 'waiting-peer';
          job.speedBps = 0;
          this.emitInbound(job);
        }
        // Continue pulling from Blind Relay / 7-Day Vault even after peer goes offline
        this.scheduleStallFailover(job, 600);
      }
    }
  }

  private isInitiatorFor(peerId: string): boolean {
    if (!this.myRendezvousId) return true;
    return this.myRendezvousId < peerId;
  }

  private async ensureFileChannel(peerId: string): Promise<RTCDataChannel | null> {
    const existing = this.channels.get(peerId);
    if (existing?.dc && existing.dc.readyState === 'open') {
      return existing.dc;
    }
    if (existing && Date.now() - existing.connectingSince < 12_000) {
      return existing.dc;
    }

    // Deterministic initiator avoids SDP glare; if we are the non-initiator, nudge initiator via control frame
    if (!this.isInitiatorFor(peerId)) {
      const stalled = existing && (!existing.dc || existing.dc.readyState !== 'open') && Date.now() - existing.connectingSince >= 8_000;
      if (!existing || stalled) {
        if (stalled) this.closeChannel(peerId);
        transportClient.sendCallSignal(peerId, {
          channelType: 'p2p-file',
          p2pWake: true,
        });
      }
      return existing?.dc || null;
    }

    this.closeChannel(peerId);

    try {
      const iceServers = await getCallIceServers();
      const pc = new RTCPeerConnection({ iceServers, iceCandidatePoolSize: 2 });
      const channelState: PeerFileChannel = {
        pc,
        dc: null,
        iceBuffer: [],
        iceFlushTimer: null,
        pendingRemoteIce: [],
        connectingSince: Date.now(),
      };
      this.channels.set(peerId, channelState);

      this.bindPeerConnectionEvents(peerId, channelState);

      const dc = pc.createDataChannel('shush-file', { ordered: true });
      this.wireDataChannel(peerId, channelState, dc);

      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      transportClient.sendCallSignal(peerId, {
        channelType: 'p2p-file',
        sdp: pc.localDescription?.toJSON(),
      });
      return dc;
    } catch {
      this.closeChannel(peerId);
      return null;
    }
  }

  private bindPeerConnectionEvents(peerId: string, state: PeerFileChannel) {
    const { pc } = state;
    pc.onicecandidate = (ev) => {
      if (ev.candidate) {
        state.iceBuffer.push(ev.candidate.toJSON());
        if (state.iceBuffer.length >= 10) {
          this.flushIceBuffer(peerId, state);
        } else if (!state.iceFlushTimer) {
          state.iceFlushTimer = setTimeout(() => this.flushIceBuffer(peerId, state), 140);
        }
      } else {
        this.flushIceBuffer(peerId, state);
      }
    };

    pc.onconnectionstatechange = () => {
      if (pc.connectionState === 'failed' || pc.connectionState === 'closed') {
        if (this.channels.get(peerId) === state) {
          this.closeChannel(peerId);
          this.handlePeerDisconnected(peerId);
        }
      }
    };
  }

  private flushIceBuffer(peerId: string, state: PeerFileChannel) {
    if (state.iceFlushTimer) {
      clearTimeout(state.iceFlushTimer);
      state.iceFlushTimer = null;
    }
    if (state.iceBuffer.length === 0) return;
    const batch = state.iceBuffer.splice(0, 12);
    transportClient.sendCallSignal(peerId, {
      channelType: 'p2p-file',
      candidates: batch,
    });
  }

  private wireDataChannel(peerId: string, state: PeerFileChannel, dc: RTCDataChannel) {
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = LOW_WATER_MARK;
    state.dc = dc;

    dc.onopen = () => {
      // Request missing chunks for any pending inbound jobs
      for (const inb of this.inbound.values()) {
        if (inb.peerRendezvousId === peerId && !inb.pausedByUser && inb.state !== 'completed') {
          this.sendFileWant(inb);
        }
      }
      // For outbound jobs: if receiver already sent file-want, pump immediately; otherwise nudge receiver to send haveRanges
      for (const out of this.outbound.values()) {
        if (out.peerRendezvousId === peerId && !out.pausedByUser && out.state !== 'completed') {
          if (out.peerRequested) {
            void this.pumpOutboundJob(out);
          } else {
            this.sendControl(peerId, {
              p2pAction: 'file-resume',
              transferId: out.transferId,
            });
          }
        }
      }
    };

    dc.onclose = () => {
      if (state.dc === dc) {
        state.dc = null;
      }
      this.handlePeerDisconnected(peerId);
    };

    dc.onmessage = (ev) => {
      if (typeof ev.data === 'string') {
        try {
          const parsed = JSON.parse(ev.data) as Record<string, unknown>;
          if (typeof parsed.p2pAction === 'string') {
            this.handleControlMessage(peerId, parsed);
          }
        } catch {
          // Ignore malformed control frame
        }
      } else if (ev.data instanceof ArrayBuffer) {
        void this.handleIncomingBinaryChunk(peerId, new Uint8Array(ev.data));
      } else if (ev.data instanceof Blob) {
        void ev.data.arrayBuffer().then((buf) => this.handleIncomingBinaryChunk(peerId, new Uint8Array(buf)));
      }
    };
  }

  private async handleWebRtcSignal(fromPeerId: string, sig: Record<string, unknown>) {
    if (sig.p2pWake) {
      if (this.isInitiatorFor(fromPeerId)) {
        void this.ensureFileChannel(fromPeerId);
      }
      return;
    }

    let state = this.channels.get(fromPeerId);
    if (!state && sig.sdp) {
      const desc = sig.sdp as RTCSessionDescriptionInit;
      if (desc.type === 'offer') {
        const iceServers = await getCallIceServers();
        const pc = new RTCPeerConnection({ iceServers, iceCandidatePoolSize: 2 });
        state = {
          pc,
          dc: null,
          iceBuffer: [],
          iceFlushTimer: null,
          pendingRemoteIce: [],
          connectingSince: Date.now(),
        };
        this.channels.set(fromPeerId, state);
        this.bindPeerConnectionEvents(fromPeerId, state);
        pc.ondatachannel = (ev) => {
          if (ev.channel.label === 'shush-file') {
            this.wireDataChannel(fromPeerId, state!, ev.channel);
          }
        };
      }
    }
    if (!state) return;

    try {
      if (sig.sdp) {
        const desc = sig.sdp as RTCSessionDescriptionInit;
        await state.pc.setRemoteDescription(new RTCSessionDescription(desc));
        while (state.pendingRemoteIce.length > 0) {
          const c = state.pendingRemoteIce.shift()!;
          await state.pc.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
        }
        if (desc.type === 'offer') {
          const answer = await state.pc.createAnswer();
          await state.pc.setLocalDescription(answer);
          transportClient.sendCallSignal(fromPeerId, {
            channelType: 'p2p-file',
            sdp: state.pc.localDescription?.toJSON(),
          });
        }
      }
      const candidates: RTCIceCandidateInit[] = [];
      if (Array.isArray(sig.candidates)) {
        for (const item of sig.candidates) {
          if (item && typeof item === 'object') candidates.push(item as RTCIceCandidateInit);
        }
      } else if (sig.candidate && typeof sig.candidate === 'object') {
        candidates.push(sig.candidate as RTCIceCandidateInit);
      }
      for (const c of candidates) {
        if (state.pc.remoteDescription) {
          await state.pc.addIceCandidate(new RTCIceCandidate(c)).catch(() => {});
        } else {
          state.pendingRemoteIce.push(c);
        }
      }
    } catch {
      // Ignore transient negotiation race; reconnect on next wake
    }
  }

  private closeChannel(peerId: string) {
    const existing = this.channels.get(peerId);
    if (!existing) return;
    if (existing.iceFlushTimer) clearTimeout(existing.iceFlushTimer);
    try {
      existing.dc?.close();
      existing.pc.close();
    } catch {
      // Ignore
    }
    this.channels.delete(peerId);
  }

  private async getOrImportKey(transferId: string, keyB64: string) {
    const cached = this.keyCache.get(transferId);
    if (cached) return cached;
    const imported = await importChunkKey(keyB64);
    if (imported) this.keyCache.set(transferId, imported);
    return imported;
  }

  private waitForBufferDrain(dc: RTCDataChannel): Promise<boolean> {
    return new Promise((resolve) => {
      if (dc.readyState !== 'open') {
        resolve(false);
        return;
      }
      if (dc.bufferedAmount <= LOW_WATER_MARK) {
        resolve(true);
        return;
      }
      let settled = false;
      const done = (ok: boolean) => {
        if (settled) return;
        settled = true;
        dc.removeEventListener('bufferedamountlow', onLow);
        dc.removeEventListener('close', onClose);
        clearTimeout(timer);
        resolve(ok);
      };
      const onLow = () => done(dc.readyState === 'open');
      const onClose = () => done(false);
      const timer = setTimeout(() => done(dc.readyState === 'open'), 4000);
      dc.addEventListener('bufferedamountlow', onLow);
      dc.addEventListener('close', onClose);
    });
  }

  private async pumpOutboundJob(job: OutboundP2PFileJob) {
    if (job.sending || job.pausedByUser || job.state === 'completed' || job.state === 'canceled') {
      return;
    }
    if (!job.peerRequested) {
      // Wait for receiver's authoritative file-want (avoid blasting chunks before receiver registers inbound job)
      this.sendControl(job.peerRendezvousId, {
        p2pAction: 'file-resume',
        transferId: job.transferId,
      });
      return;
    }
    const ch = this.channels.get(job.peerRendezvousId);
    const dc = ch?.dc;
    if (!dc || dc.readyState !== 'open') {
      if (job.state !== 'waiting-peer') {
        job.state = 'waiting-peer';
        this.emitOutbound(job);
      }
      return;
    }

    job.sending = true;
    try {
      const blob = await getLocalMediaBlob(job.localMediaId);
      if (!blob) {
        job.state = 'failed';
        this.emitOutbound(job);
        this.onNotify?.(`Local file "${job.fileName}" is no longer available to stream.`);
        return;
      }

      const cryptoMat = await this.getOrImportKey(job.transferId, job.keyB64);
      if (!cryptoMat) {
        job.state = 'failed';
        this.emitOutbound(job);
        return;
      }

      job.state = 'transferring';
      job.lastSpeedTs = Date.now();
      job.lastSpeedBytes = job.acknowledgedSet.size * P2P_CHUNK_BYTES;
      this.emitOutbound(job);

      const idBytes = encodeTransferIdFixed(job.transferId);

      const getJobState = (): P2PTransferState => job.state;

      try {
      do {
        job.restartScan = false;
        for (let idx = 0; idx < job.totalChunks; idx++) {
          const st = getJobState();
          if (job.pausedByUser || st === 'canceled' || st === 'paused' || st === 'completed') {
            break;
          }
          if (dc.readyState !== 'open') {
            job.state = 'waiting-peer';
            job.speedBps = 0;
            this.emitOutbound(job);
            break;
          }
          if (job.acknowledgedSet.has(idx)) {
            continue;
          }

          let stalledWaits = 0;
          while (dc.bufferedAmount > HIGH_WATER_MARK) {
            const drained = await this.waitForBufferDrain(dc);
            const afterState = getJobState();
            if (
              !drained ||
              job.pausedByUser ||
              afterState === 'canceled' ||
              afterState === 'paused' ||
              afterState === 'completed' ||
              dc.readyState !== 'open'
            ) {
              break;
            }
            if (dc.bufferedAmount > HIGH_WATER_MARK) {
              stalledWaits++;
              if (stalledWaits >= 8) {
                job.state = 'waiting-peer';
                job.speedBps = 0;
                this.emitOutbound(job);
                break;
              }
            }
          }
          const postDrainState = getJobState();
          if (
            dc.readyState !== 'open' ||
            dc.bufferedAmount > HIGH_WATER_MARK ||
            job.pausedByUser ||
            postDrainState === 'canceled' ||
            postDrainState === 'paused' ||
            postDrainState === 'completed'
          ) {
            break;
          }

          const start = idx * P2P_CHUNK_BYTES;
          const end = Math.min(blob.size, start + P2P_CHUNK_BYTES);
          const plainBuf = await blob.slice(start, end).arrayBuffer();
          const iv = buildChunkIv(cryptoMat.prefix, idx);
          const cipherBuf = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            cryptoMat.key,
            plainBuf
          );

          const packet = new Uint8Array(HEADER_BYTES + cipherBuf.byteLength);
          packet.set(idBytes, 0);
          const dv = new DataView(packet.buffer);
          dv.setUint32(36, idx >>> 0, false);
          dv.setUint32(40, job.totalChunks >>> 0, false);
          packet.set(new Uint8Array(cipherBuf), HEADER_BYTES);

          dc.send(packet.buffer);
          job.acknowledgedSet.add(idx);
          job.sentCount = job.acknowledgedSet.size;

          const now = Date.now();
          if (now - job.lastSpeedTs >= 450 || job.sentCount === job.totalChunks) {
            const currentBytes = Math.min(job.fileSizeBytes, job.sentCount * P2P_CHUNK_BYTES);
            const dtSec = Math.max(0.15, (now - job.lastSpeedTs) / 1000);
            const deltaBytes = Math.max(0, currentBytes - job.lastSpeedBytes);
            job.speedBps =
              job.speedBps > 0 ? job.speedBps * 0.55 + (deltaBytes / dtSec) * 0.45 : deltaBytes / dtSec;
            job.lastSpeedTs = now;
            job.lastSpeedBytes = currentBytes;
            this.emitOutbound(job);
          }
        }
      } while (
        job.restartScan &&
        !job.pausedByUser &&
        getJobState() === 'transferring' &&
        dc.readyState === 'open'
      );
      } catch {
        if (job.state === 'transferring') {
          job.state = 'waiting-peer';
          job.speedBps = 0;
          this.emitOutbound(job);
        }
      }
    } finally {
      job.sending = false;
    }
  }

  private async handleIncomingBinaryChunk(fromPeerId: string, packet: Uint8Array) {
    if (packet.byteLength <= HEADER_BYTES) return;
    const transferId = decodeTransferIdFixed(packet.subarray(0, 36));
    const dv = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
    const chunkIndex = dv.getUint32(36, false);
    const totalChunks = dv.getUint32(40, false);

    const job = this.inbound.get(transferId);
    if (!job || job.pausedByUser || job.state === 'canceled' || job.state === 'completed') return;
    if (job.peerRendezvousId !== fromPeerId) return;
    if (totalChunks > 0 && totalChunks !== job.totalChunks) return;
    if (chunkIndex >= job.totalChunks) return;
    if (job.receivedSet.has(chunkIndex)) return;

    const cryptoMat = await this.getOrImportKey(job.transferId, job.keyB64);
    if (!cryptoMat) return;

    try {
      const cipherSlice = packet.buffer.slice(
        packet.byteOffset + HEADER_BYTES,
        packet.byteOffset + packet.byteLength
      ) as ArrayBuffer;
      const iv = buildChunkIv(cryptoMat.prefix, chunkIndex);
      const plainBuf = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv },
        cryptoMat.key,
        cipherSlice
      );
      const plainBytes = new Uint8Array(plainBuf);

      if (job.chunkHashes && job.chunkHashes[chunkIndex]) {
        const verifiedHash = await sha256BytesHex(plainBytes);
        if (verifiedHash !== job.chunkHashes[chunkIndex]) {
          return;
        }
      }

      await putBinaryP2PChunk(job.transferId, chunkIndex, plainBytes);
      job.receivedSet.add(chunkIndex);
      const rxNow = Date.now();
      job.lastChunkRxTs = rxNow;
      job.activeTier = 'global-p2p';
      job.activeTierLabel = 'Global P2P';
      job.state = 'transferring';

      if (
        job.receivedSet.size >= job.totalChunks ||
        (job.receivedSet.size % 32 === 0 && rxNow - job.lastPersistTs >= 1200)
      ) {
        job.lastPersistTs = rxNow;
        void this.persistInboundBitmap(job);
      }

      // Schedule automatic 3s stall failover: re-send haveRanges AND pull from Tier 3/4/5 if P2P stalls
      this.scheduleStallFailover(job);

      const now = Date.now();
      if (now - job.lastSpeedTs >= 400 || job.receivedSet.size >= job.totalChunks) {
        const currentBytes = Math.min(job.fileSizeBytes, job.receivedSet.size * P2P_CHUNK_BYTES);
        const dtSec = Math.max(0.15, (now - job.lastSpeedTs) / 1000);
        const deltaBytes = Math.max(0, currentBytes - job.lastSpeedBytes);
        job.speedBps = job.speedBps > 0 ? job.speedBps * 0.55 + (deltaBytes / dtSec) * 0.45 : deltaBytes / dtSec;
        job.lastSpeedTs = now;
        job.lastSpeedBytes = currentBytes;
        this.emitInbound(job);
      }

      if (job.receivedSet.size >= job.totalChunks) {
        if (job.stallTimer) {
          clearTimeout(job.stallTimer);
          job.stallTimer = null;
        }
        await this.finalizeInboundJob(job);
      }
    } catch {
      // GCM auth tag failed or corrupted packet — stall failover / parity will recover cleanly
    }
  }

  private scheduleStallFailover(job: InboundP2PFileJob, delayMs = STALL_FAILOVER_MS) {
    if (job.stallTimer) clearTimeout(job.stallTimer);
    if (job.pausedByUser || job.state === 'completed' || job.state === 'canceled') return;
    if (job.receivedSet.size >= job.totalChunks) return;

    job.stallTimer = setTimeout(() => {
      job.stallTimer = null;
      if (
        job.pausedByUser ||
        job.state === 'completed' ||
        job.state === 'canceled' ||
        job.receivedSet.size >= job.totalChunks
      ) {
        return;
      }
      // 1. Nudge P2P peer if online and ask for fallback seeding if P2P stalled
      if (this.onlinePeers.has(job.peerRendezvousId)) {
        this.sendFileWant(job, true, job.receivedSet.size === 0 || Date.now() - job.lastChunkRxTs >= 2500);
      }
      // 2. Seamless Mid-Transfer Failover to Tier 3/4/5 (Serverless Mesh, HTTP Relay, BYOS) without restarting
      void this.pullFromHybridFallback(job);
    }, delayMs);
  }

  private async persistInboundBitmap(job: InboundP2PFileJob) {
    const verifiedRanges = this.compressIndicesToRanges(job.receivedSet);
    await putTransferBitmapRecord({
      transferId: job.transferId,
      totalChunks: job.totalChunks,
      verifiedRanges,
      merkleRoot: job.merkleRoot,
      activeTier: job.activeTier,
      updatedAt: Date.now(),
    });
  }

  public async seedHybridRelayFallback(job: OutboundP2PFileJob): Promise<boolean> {
    if (job.seedingFallback || job.relaySeeded || job.state === 'canceled') return job.relaySeeded;
    if (!hasHttpRelayAvailable() && !isHybridMeshConnected()) return false;
    job.seedingFallback = true;
    try {
      const blob = await getLocalMediaBlob(job.localMediaId);
      const cryptoMat = await this.getOrImportKey(job.transferId, job.keyB64);
      if (!blob || !cryptoMat) return false;

      const useHttp = hasHttpRelayAvailable();
      const UPLOAD_CONCURRENCY = useHttp ? 4 : 1;
      for (let gStart = 0; gStart < job.totalChunks; gStart += BINARY_PARITY_GROUP_SIZE) {
        if ((job.state as P2PTransferState) === 'canceled') return false;
        const gEnd = Math.min(job.totalChunks, gStart + BINARY_PARITY_GROUP_SIZE);
        const groupPlainBufs: Uint8Array[] = [];
        const groupCiphers: Uint8Array[] = [];

        for (let idx = gStart; idx < gEnd; idx++) {
          const start = idx * P2P_CHUNK_BYTES;
          const end = Math.min(blob.size, start + P2P_CHUNK_BYTES);
          const plainBuf = await blob.slice(start, end).arrayBuffer();
          groupPlainBufs.push(new Uint8Array(plainBuf));
          const iv = buildChunkIv(cryptoMat.prefix, idx);
          const cipherBuf = await crypto.subtle.encrypt(
            { name: 'AES-GCM', iv },
            cryptoMat.key,
            plainBuf
          );
          groupCiphers.push(new Uint8Array(cipherBuf));
        }

        let parityBytes: Uint8Array | undefined;
        let parityGroupIndex: number | undefined;
        if (job.parityEnabled) {
          parityGroupIndex = getParityGroupIndexForChunk(gStart);
          const rawParity = encodeBinaryParityGroup(groupPlainBufs);
          parityBytes = await encryptBinaryParityPacket(job.keyB64, parityGroupIndex, rawParity);
        }

        const lastLocalIdx = gEnd - gStart - 1;
        for (let off = 0; off <= lastLocalIdx; off += UPLOAD_CONCURRENCY) {
          if ((job.state as P2PTransferState) === 'canceled') return false;
          const batchEnd = Math.min(lastLocalIdx + 1, off + UPLOAD_CONCURRENCY);
          const batchIndices = Array.from(
            { length: batchEnd - off },
            (_, k) => off + k
          );
          const results = await Promise.all(
            batchIndices.map((localIdx) =>
              uploadHybridEncryptedChunk({
                transferId: job.transferId,
                chunkIndex: gStart + localIdx,
                totalChunks: job.totalChunks,
                cipherBytes: groupCiphers[localIdx],
                parityGroupIndex: localIdx === lastLocalIdx ? parityGroupIndex : undefined,
                parityBytes: localIdx === lastLocalIdx ? parityBytes : undefined,
                tier: 'blind-relay',
              })
            )
          );
          if (results.some((ok) => !ok)) {
            return false;
          }
          // When uploading via public MQTT Mesh (no HTTP relay), pace cleanly to respect broker burst limits
          if (!useHttp && gStart + off + 1 < job.totalChunks) {
            await new Promise((r) => setTimeout(r, 95));
          }
        }
      }
      job.relaySeeded = true;
      return true;
    } catch {
      return false;
    } finally {
      job.seedingFallback = false;
    }
  }

  private async pullFromHybridFallback(job: InboundP2PFileJob) {
    if (job.pullingFallback || job.pausedByUser || job.completing || job.state === 'completed' || job.state === 'canceled') {
      return;
    }
    job.pullingFallback = true;
    let pulledAny = false;
    try {
      const cryptoMat = await this.getOrImportKey(job.transferId, job.keyB64);
      if (!cryptoMat) return;

      const fallbackEndpoints: HybridSourceEndpoint[] = (
        job.endpoints && job.endpoints.length > 0
          ? job.endpoints
          : [
              {
                tier: 'blind-relay' as const,
                priority: 3,
                label: 'Blind Encrypted Relay',
              },
            ]
      )
        .filter((ep) => ep.tier === 'blind-relay' || ep.tier === 'byos-cloud' || ep.tier === 'temp-vault')
        .sort((a, b) => a.priority - b.priority);

      if (fallbackEndpoints.length === 0) {
        if (!this.onlinePeers.has(job.peerRendezvousId)) {
          job.state = 'waiting-peer';
          this.emitInbound(job);
          if (this.myRendezvousId) {
            void registerHybridWatchToken(job.transferId, job.peerRendezvousId, this.myRendezvousId);
          }
        }
        return;
      }
      const missing: number[] = [];
      for (let i = 0; i < job.totalChunks; i++) {
        if (!job.receivedSet.has(i)) missing.push(i);
      }
      if (missing.length === 0) {
        await this.finalizeInboundJob(job);
        return;
      }

      const CONCURRENCY = 4;
      for (let start = 0; start < missing.length; start += CONCURRENCY) {
        const liveState = job.state as P2PTransferState;
        if (job.pausedByUser || liveState === 'canceled' || liveState === 'completed') break;
        const batch = missing.slice(start, start + CONCURRENCY);
        await Promise.all(
          batch.map(async (chunkIndex) => {
            if (job.receivedSet.has(chunkIndex)) return;
            for (const ep of fallbackEndpoints) {
              const res = await fetchHybridEncryptedChunk({
                transferId: job.transferId,
                chunkIndex,
                endpoint: ep,
              });
              if (!res) continue;
              try {
                const iv = buildChunkIv(cryptoMat.prefix, chunkIndex);
                const plainBuf = await crypto.subtle.decrypt(
                  { name: 'AES-GCM', iv },
                  cryptoMat.key,
                  res.cipherBytes.buffer.slice(
                    res.cipherBytes.byteOffset,
                    res.cipherBytes.byteOffset + res.cipherBytes.byteLength
                  ) as ArrayBuffer
                );
                const plainBytes = new Uint8Array(plainBuf);
                if (job.chunkHashes && job.chunkHashes[chunkIndex]) {
                  const h = await sha256BytesHex(plainBytes);
                  if (h !== job.chunkHashes[chunkIndex]) continue;
                }
                await putBinaryP2PChunk(job.transferId, chunkIndex, plainBytes);
                job.receivedSet.add(chunkIndex);
                pulledAny = true;
                job.activeTier = ep.tier;
                job.activeTierLabel = ep.label;
                job.state = 'transferring';
                this.emitInbound(job);
                break;
              } catch {
                // Try next fallback tier
              }
            }
          })
        );
      }

      // Attempt Binary XOR Parity Reconstruction for any single lost chunk per 8-chunk group
      if (job.parityEnabled && job.receivedSet.size < job.totalChunks) {
        for (let gStart = 0; gStart < job.totalChunks; gStart += BINARY_PARITY_GROUP_SIZE) {
          const gEnd = Math.min(job.totalChunks, gStart + BINARY_PARITY_GROUP_SIZE);
          const missingInGroup: number[] = [];
          for (let idx = gStart; idx < gEnd; idx++) {
            if (!job.receivedSet.has(idx)) missingInGroup.push(idx);
          }
          if (missingInGroup.length === 1) {
            const groupIdx = getParityGroupIndexForChunk(gStart);
            const parityRaw = await fetchHybridParityPacket(job.transferId, groupIdx);
            if (parityRaw) {
              // Decrypt authenticated parity packet (fall back to unencrypted only if hash-verified legacy packet)
              const parityPacket =
                (await decryptBinaryParityPacket(job.keyB64, groupIdx, parityRaw)) ||
                (job.chunkHashes?.[missingInGroup[0]] ? parityRaw : null);
              if (parityPacket) {
                const groupChunks: Array<Uint8Array | null> = [];
                for (let idx = gStart; idx < gEnd; idx++) {
                  groupChunks.push(
                    job.receivedSet.has(idx) ? await getBinaryP2PChunk(job.transferId, idx) : null
                  );
                }
                const recovered = recoverBinaryParityChunk(groupChunks, parityPacket);
                if (recovered) {
                  const missingIdx = missingInGroup[0];
                  let hashOk = true;
                  if (job.chunkHashes && job.chunkHashes[missingIdx]) {
                    const h = await sha256BytesHex(recovered);
                    hashOk = h === job.chunkHashes[missingIdx];
                  }
                  if (hashOk) {
                    await putBinaryP2PChunk(job.transferId, missingIdx, recovered);
                    job.receivedSet.add(missingIdx);
                    pulledAny = true;
                  }
                }
              }
            }
          }
        }
      }

      await this.persistInboundBitmap(job);

      const liveState = job.state as P2PTransferState;
      if (job.receivedSet.size >= job.totalChunks) {
        await this.finalizeInboundJob(job);
      } else if (!job.pausedByUser && liveState !== 'canceled' && liveState !== 'completed') {
        if (pulledAny) {
          // Sender may still be uploading remaining chunks to Blind Relay — continue polling shortly!
          job.fallbackAttempts = 0;
          this.scheduleStallFailover(job, 1200);
        } else {
          job.fallbackAttempts++;
          if (!this.onlinePeers.has(job.peerRendezvousId)) {
            job.state = 'waiting-peer';
            job.speedBps = 0;
            this.emitInbound(job);
            if (this.myRendezvousId) {
              void registerHybridWatchToken(job.transferId, job.peerRendezvousId, this.myRendezvousId);
            }
          }
          // Bounded backoff retry in case sender is still seeding or P2P DataChannel stalled
          if (job.fallbackAttempts <= 10) {
            const backoffMs = Math.min(15_000, 1500 * Math.pow(1.4, job.fallbackAttempts - 1));
            this.scheduleStallFailover(job, backoffMs);
          }
        }
      }
    } finally {
      job.pullingFallback = false;
    }
  }

  private async finalizeInboundJob(job: InboundP2PFileJob) {
    if (job.completing) return;
    job.completing = true;
    if (job.stallTimer) {
      clearTimeout(job.stallTimer);
      job.stallTimer = null;
    }
    try {
      const assembled = await assembleBinaryP2PChunksToBlob(
        job.transferId,
        job.totalChunks,
        job.mimeType
      );
      if (!assembled) {
        job.completing = false;
        job.state = 'waiting-peer';
        this.emitInbound(job);
        return;
      }

      const sizeMismatch = job.fileSizeBytes >= 0 && assembled.size !== job.fileSizeBytes;
      let merkleMismatch = false;
      if (!sizeMismatch && job.merkleRoot) {
        const computedTree = await computeBlobMerkleTree(assembled, P2P_CHUNK_BYTES);
        merkleMismatch = computedTree.rootHash !== job.merkleRoot;
      }

      // Cryptographic end-to-end size & Merkle Root verification before persisting to local vault
      if (sizeMismatch || merkleMismatch) {
        await clearBinaryP2PChunks(job.transferId);
        await deleteTransferBitmapRecord(job.transferId);
        job.receivedSet.clear();
        job.completing = false;
        job.state = 'failed';
        job.speedBps = 0;
        this.emitInbound(job);
        this.onNotify?.(`Integrity check failed for "${job.fileName}". Tap to re-download.`);
        return;
      }

      const localMediaId = `file_${job.messageId}`;
      await putLocalMediaBlob(localMediaId, assembled);
      await clearBinaryP2PChunks(job.transferId);
      await deleteTransferBitmapRecord(job.transferId);

      job.state = 'completed';
      job.speedBps = 0;
      this.syncAndroidTransferNotification(job.transferId, job.fileName, 100, job.fileSizeBytes, false);
      this.sendControl(job.peerRendezvousId, {
        p2pAction: 'file-complete',
        transferId: job.transferId,
      });

      this.onUpdate?.({
        transferId: job.transferId,
        contactId: job.contactId,
        messageId: job.messageId,
        state: 'completed',
        progress: 1,
        receivedChunks: job.totalChunks,
        totalChunks: job.totalChunks,
        speedBps: 0,
        etaSec: 0,
        localMediaId,
        activeTier: job.activeTier,
        activeTierLabel: job.activeTierLabel,
      });

      this.inbound.delete(job.transferId);
      this.keyCache.delete(job.transferId);
    } catch {
      job.completing = false;
      job.state = 'failed';
      this.emitInbound(job);
    }
  }

  private syncAndroidTransferNotification(
    transferId: string,
    fileName: string,
    pct: number,
    totalBytes: number,
    active: boolean
  ) {
    try {
      getShushAndroidBridge()?.updateFileTransferNotification?.(
        transferId,
        fileName,
        pct,
        formatBytes(totalBytes),
        active
      );
    } catch {
      // Non-Android / unsupported bridge
    }
  }

  private emitOutbound(job: OutboundP2PFileJob) {
    const progress = Math.min(1, job.sentCount / Math.max(1, job.totalChunks));
    const remainingBytes = Math.max(0, job.fileSizeBytes * (1 - progress));
    const etaSec = job.speedBps > 512 ? Math.ceil(remainingBytes / job.speedBps) : undefined;
    const pct = Math.round(progress * 100);
    if (job.state === 'transferring' || job.state === 'completed') {
      this.syncAndroidTransferNotification(
        job.transferId,
        job.fileName,
        pct,
        job.fileSizeBytes,
        job.state === 'transferring'
      );
    }
    this.onUpdate?.({
      transferId: job.transferId,
      contactId: job.contactId,
      messageId: job.messageId,
      state: job.state,
      progress,
      receivedChunks: job.sentCount,
      totalChunks: job.totalChunks,
      speedBps: job.speedBps,
      etaSec,
      activeTier: job.activeTier,
      activeTierLabel: job.activeTierLabel,
    });
  }

  private emitInbound(job: InboundP2PFileJob) {
    const progress = Math.min(1, job.receivedSet.size / Math.max(1, job.totalChunks));
    const remainingBytes = Math.max(0, job.fileSizeBytes * (1 - progress));
    const etaSec = job.speedBps > 512 ? Math.ceil(remainingBytes / job.speedBps) : undefined;
    const pct = Math.round(progress * 100);
    if (job.state === 'transferring') {
      this.syncAndroidTransferNotification(
        job.transferId,
        job.fileName,
        pct,
        job.fileSizeBytes,
        true
      );
    }
    this.onUpdate?.({
      transferId: job.transferId,
      contactId: job.contactId,
      messageId: job.messageId,
      state: job.state,
      progress,
      receivedChunks: job.receivedSet.size,
      totalChunks: job.totalChunks,
      speedBps: job.speedBps,
      etaSec,
      activeTier: job.activeTier,
      activeTierLabel: job.activeTierLabel,
    });
  }

  private compressIndicesToRanges(indices: Set<number>): Array<[number, number]> {
    if (indices.size === 0) return [];
    const sorted = Array.from(indices).sort((a, b) => a - b);
    const ranges: Array<[number, number]> = [];
    let start = sorted[0];
    let end = sorted[0];
    for (let i = 1; i < sorted.length; i++) {
      if (sorted[i] === end + 1) {
        end = sorted[i];
      } else {
        ranges.push([start, end]);
        start = sorted[i];
        end = sorted[i];
      }
    }
    ranges.push([start, end]);
    return ranges;
  }

  private expandRangesToSet(ranges: Array<[number, number]>, maxChunks?: number): Set<number> {
    const set = new Set<number>();
    const upperBound = maxChunks && maxChunks > 0 ? maxChunks - 1 : 2_000_000;
    for (const r of ranges) {
      if (!Array.isArray(r) || r.length < 2) continue;
      const lo = Math.max(0, Number(r[0]) | 0);
      const hi = Math.min(upperBound, Math.max(lo, Number(r[1]) | 0));
      for (let i = lo; i <= hi; i++) {
        set.add(i);
      }
    }
    return set;
  }

  public destroy() {
    for (const peerId of Array.from(this.channels.keys())) {
      this.closeChannel(peerId);
    }
    for (const job of this.inbound.values()) {
      if (job.stallTimer) clearTimeout(job.stallTimer);
    }
    this.outbound.clear();
    this.inbound.clear();
    this.keyCache.clear();
    this.onlinePeers.clear();
  }
}

export const p2pFileEngine = new ShushP2PFileEngine();

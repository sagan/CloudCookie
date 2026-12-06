import {
  base64Decode,
  base64Encode,
  decodeSlotPlaintext,
  decryptSlotRawBytes,
  deriveKeys,
  type DerivedKeys,
  encryptSlotRawBytes,
  generateRequestNonce,
  prepareSlotPlaintext,
  signSyncRequest,
} from './crypto';
import type { ListSlotEntry, SyncAction } from './types';

export const BINARY_MIME = 'application/vnd.cloudcookie.v1+bin';
const BINARY_HEADER_LEN = 8;
const MAX_BINARY_META_BYTES = 64 * 1024;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const unsupportedBinaryServers = new Set<string>();

export function encodeBinaryFrame(
  meta: Record<string, unknown>,
  encrypted: Uint8Array,
): Uint8Array {
  const metaBytes = textEncoder.encode(JSON.stringify(meta));
  const out = new Uint8Array(BINARY_HEADER_LEN + metaBytes.length + encrypted.length);
  out[0] = 0x43; // 'C'
  out[1] = 0x43; // 'C'
  out[2] = 0x30; // '0'
  out[3] = 0x31; // '1'
  new DataView(out.buffer, out.byteOffset, BINARY_HEADER_LEN).setUint32(4, metaBytes.length, false);
  out.set(metaBytes, BINARY_HEADER_LEN);
  out.set(encrypted, BINARY_HEADER_LEN + metaBytes.length);
  return out;
}

export function decodeBinaryFrame(buffer: ArrayBuffer): {
  meta: Record<string, unknown>;
  encrypted: Uint8Array;
} {
  const bytes = new Uint8Array(buffer);
  if (
    bytes.length < BINARY_HEADER_LEN ||
    bytes[0] !== 0x43 ||
    bytes[1] !== 0x43 ||
    bytes[2] !== 0x30 ||
    bytes[3] !== 0x31
  ) {
    throw new ApiError(200, 'invalid_binary_frame', 'Invalid binary frame magic header');
  }
  const metaLen = new DataView(bytes.buffer, bytes.byteOffset, BINARY_HEADER_LEN).getUint32(4, false);
  if (metaLen === 0 || metaLen > MAX_BINARY_META_BYTES || BINARY_HEADER_LEN + metaLen > bytes.length) {
    throw new ApiError(200, 'invalid_binary_frame', 'Invalid binary frame metadata length');
  }
  const metaJson = textDecoder.decode(bytes.subarray(BINARY_HEADER_LEN, BINARY_HEADER_LEN + metaLen));
  const meta = JSON.parse(metaJson) as Record<string, unknown>;
  if (meta === null || typeof meta !== 'object' || Array.isArray(meta)) {
    throw new ApiError(200, 'invalid_binary_frame', 'Binary frame metadata must be a JSON object');
  }
  if ('encrypted' in meta) {
    throw new ApiError(
      200,
      'invalid_binary_frame',
      'Binary frame metadata must not contain encrypted field',
    );
  }
  const encrypted = bytes.subarray(BINARY_HEADER_LEN + metaLen);
  return { meta, encrypted };
}

export class ApiError extends Error {
  status: number;
  code: string;
  currentVersion?: number;
  serverTime?: number;

  constructor(
    status: number,
    code: string,
    message: string,
    extra?: { currentVersion?: number; serverTime?: number },
  ) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.currentVersion = extra?.currentVersion;
    this.serverTime = extra?.serverTime;
  }
}

export function normalizeServerUrl(input: string): string {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Server URL is required');
  }
  const withScheme = /^https?:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;
  const url = new URL(withScheme);
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error('Server URL must use http or https');
  }
  return url.origin;
}

export interface SlotVersionStore {
  getHighestVersion(serverUrl: string, clientId: string, slot: number): Promise<number>;
  setHighestVersion(
    serverUrl: string,
    clientId: string,
    slot: number,
    version: number,
  ): Promise<void>;
}

function createDefaultVersionStore(): SlotVersionStore {
  const memoryFallback = new Map<string, number>();

  const hasBrowserRuntime = (): boolean => {
    const g = globalThis as { chrome?: { runtime?: { id?: string } }; browser?: { storage?: unknown } };
    return Boolean(g.chrome?.runtime?.id || g.browser?.storage);
  };

  return {
    async getHighestVersion(serverUrl: string, clientId: string, slot: number): Promise<number> {
      if (hasBrowserRuntime()) {
        const { getHighestSlotVersion } = await import('./storage');
        return getHighestSlotVersion(serverUrl, clientId, slot);
      }
      return memoryFallback.get(`${serverUrl}|${clientId}:${slot}`) ?? 0;
    },
    async setHighestVersion(
      serverUrl: string,
      clientId: string,
      slot: number,
      version: number,
    ): Promise<void> {
      if (hasBrowserRuntime()) {
        const { recordHighestSlotVersion } = await import('./storage');
        await recordHighestSlotVersion(serverUrl, clientId, slot, version);
        return;
      }
      const key = `${serverUrl}|${clientId}:${slot}`;
      const prev = memoryFallback.get(key) ?? 0;
      if (version > prev) {
        memoryFallback.set(key, version);
      }
    },
  };
}

export class CloudCookieClient {
  readonly serverUrl: string;
  readonly keys: DerivedKeys;
  private readonly versionStore: SlotVersionStore;
  private clockOffsetSecs = 0;

  constructor(serverUrl: string, rootKeyHex: string, versionStore?: SlotVersionStore) {
    this.serverUrl = normalizeServerUrl(serverUrl);
    this.keys = deriveKeys(rootKeyHex);
    this.versionStore = versionStore ?? createDefaultVersionStore();
  }

  get clientId(): string {
    return this.keys.clientId;
  }

  async getHighestSeenVersion(slot: number): Promise<number> {
    return this.versionStore.getHighestVersion(this.serverUrl, this.clientId, slot);
  }

  private nowSecs(): number {
    return Math.floor(Date.now() / 1000) + this.clockOffsetSecs;
  }

  private async postSync<T extends Record<string, unknown>>(
    action: SyncAction,
    buildBody: (timestamp: number, nonce: string) => Record<string, unknown>,
    retryOnClockSkew = true,
  ): Promise<T> {
    return this.postSyncRaw<T>(
      action,
      (timestamp, nonce) => ({
        contentType: 'application/json',
        body: JSON.stringify(buildBody(timestamp, nonce)),
      }),
      retryOnClockSkew,
    );
  }

  private async postSyncRaw<T extends Record<string, unknown>>(
    action: SyncAction,
    buildRequest: (timestamp: number, nonce: string) => {
      contentType: string;
      body: string | Uint8Array;
    },
    retryOnClockSkew = true,
  ): Promise<T> {
    const timestamp = this.nowSecs();
    const nonce = generateRequestNonce();
    const { contentType, body } = buildRequest(timestamp, nonce);

    let response: Response;
    try {
      response = await fetch(`${this.serverUrl}/`, {
        method: 'POST',
        headers: {
          'Content-Type': contentType,
          Accept: `${BINARY_MIME}, application/json;q=0.9`,
        },
        body: body as BodyInit,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new ApiError(0, 'network_error', `Network error contacting ${this.serverUrl}: ${msg}`);
    }

    let json: Record<string, unknown>;
    const respContentType = (response.headers.get('content-type') ?? '').toLowerCase();
    if (response.ok && respContentType.includes(BINARY_MIME)) {
      try {
        const frame = decodeBinaryFrame(await response.arrayBuffer());
        json = { ...frame.meta, encryptedBytes: frame.encrypted };
      } catch (err) {
        if (err instanceof ApiError) {
          throw err;
        }
        throw new ApiError(
          response.status,
          'invalid_response',
          `Server returned malformed binary frame (HTTP ${response.status})`,
        );
      }
    } else {
      try {
        json = (await response.json()) as Record<string, unknown>;
      } catch {
        throw new ApiError(
          response.status,
          'invalid_response',
          `Server returned non-JSON response (HTTP ${response.status})`,
        );
      }
    }

    if (!response.ok || json.ok !== true) {
      const code = typeof json.error === 'string' ? json.error : `http_${response.status}`;
      const message =
        typeof json.message === 'string' ? json.message : `Request failed with ${code}`;
      const serverTime = typeof json.server_time === 'number' ? json.server_time : undefined;
      const currentVersion =
        typeof json.current_version === 'number' ? json.current_version : undefined;

      if (
        retryOnClockSkew &&
        response.status === 401 &&
        code === 'timestamp_expired' &&
        serverTime !== undefined
      ) {
        this.clockOffsetSecs = serverTime - Math.floor(Date.now() / 1000);
        return this.postSyncRaw<T>(action, buildRequest, false);
      }

      throw new ApiError(response.status, code, message, { currentVersion, serverTime });
    }

    // Verify response consistency per PROTOCOL.md
    if (json.action !== action) {
      throw new ApiError(response.status, 'protocol_mismatch', 'Response action mismatch');
    }
    if (json.client_id !== undefined && json.client_id !== this.clientId) {
      throw new ApiError(response.status, 'protocol_mismatch', 'Response client_id mismatch');
    }

    return json as T;
  }

  async listSlots(): Promise<ListSlotEntry[]> {
    const res = await this.postSync<{ ok: true; action: 'list'; client_id: string; slots: ListSlotEntry[] }>(
      'list',
      (timestamp, nonce) => ({
        action: 'list',
        client_id: this.clientId,
        timestamp,
        nonce,
        signature: signSyncRequest({
          skAuth: this.keys.skAuth,
          action: 'list',
          clientId: this.clientId,
          slot: '-',
          timestamp,
          nonce,
        }),
      }),
    );
    return Array.isArray(res.slots) ? res.slots : [];
  }

  async getSlot<T = unknown>(slot: number): Promise<{
    slot: number;
    version: number;
    updated_at: string;
    data: T;
  }> {
    const res = await this.getSlotConditional<T>(slot);
    if (res.notModified) {
      throw new ApiError(200, 'protocol_mismatch', 'Unexpected not_modified response');
    }
    return {
      slot: res.slot,
      version: res.version,
      updated_at: res.updated_at,
      data: res.data,
    };
  }

  async getSlotConditional<T = unknown>(
    slot: number,
    knownVersion?: number,
  ): Promise<
    | {
        slot: number;
        version: number;
        updated_at: string;
        notModified: true;
      }
    | {
        slot: number;
        version: number;
        updated_at: string;
        notModified: false;
        data: T;
      }
  > {
    const hasKnownVersion =
      knownVersion !== undefined && Number.isInteger(knownVersion) && knownVersion >= 1;

    const res = await this.postSync<{
      ok: true;
      action: 'get';
      client_id: string;
      slot: number;
      encrypted?: string;
      encryptedBytes?: Uint8Array;
      not_modified?: boolean;
      updated_at: string;
      version: number;
    }>('get', (timestamp, nonce) => ({
      action: 'get',
      client_id: this.clientId,
      slot,
      ...(hasKnownVersion ? { if_none_match_version: knownVersion } : {}),
      timestamp,
      nonce,
      signature: signSyncRequest({
        skAuth: this.keys.skAuth,
        action: 'get',
        clientId: this.clientId,
        slot,
        timestamp,
        nonce,
      }),
    }));

    if (res.slot !== slot) {
      throw new ApiError(200, 'protocol_mismatch', 'Response slot mismatch');
    }
    if (!Number.isInteger(res.version) || res.version < 1) {
      throw new ApiError(200, 'protocol_mismatch', 'Response version is invalid');
    }

    const highestSeen = await this.versionStore.getHighestVersion(
      this.serverUrl,
      this.clientId,
      slot,
    );
    if (res.version < highestSeen) {
      throw new ApiError(
        200,
        'rollback_detected',
        `Rollback detected for slot ${slot}: server returned version ${res.version}, which is lower than locally recorded version ${highestSeen}.`,
      );
    }

    if (res.not_modified === true) {
      if (!hasKnownVersion || res.version !== knownVersion) {
        throw new ApiError(
          200,
          'protocol_mismatch',
          'Server returned not_modified with mismatched or unrequested version',
        );
      }
      return {
        slot,
        version: res.version,
        updated_at: res.updated_at,
        notModified: true,
      };
    }

    // AAD must use locally derived clientId and requested slot
    let rawPlaintext: Uint8Array;
    if (res.encryptedBytes instanceof Uint8Array && res.encryptedBytes.length > 0) {
      rawPlaintext = decryptSlotRawBytes(
        this.keys.kEnc,
        this.clientId,
        slot,
        res.version,
        res.encryptedBytes,
      );
    } else if (typeof res.encrypted === 'string' && res.encrypted) {
      rawPlaintext = decryptSlotRawBytes(
        this.keys.kEnc,
        this.clientId,
        slot,
        res.version,
        base64Decode(res.encrypted),
      );
    } else {
      throw new ApiError(200, 'protocol_mismatch', 'Response encrypted payload is missing');
    }
    const plaintext = await decodeSlotPlaintext(rawPlaintext);
    const data = JSON.parse(plaintext) as T;

    if (res.version > highestSeen) {
      await this.versionStore.setHighestVersion(this.serverUrl, this.clientId, slot, res.version);
    }

    return {
      slot,
      version: res.version,
      updated_at: res.updated_at,
      notModified: false,
      data,
    };
  }

  async updateSlot(
    slot: number,
    expectedVersion: number,
    payload: unknown,
  ): Promise<{ slot: number; version: number; updated_at: string }> {
    const highestSeen = await this.versionStore.getHighestVersion(
      this.serverUrl,
      this.clientId,
      slot,
    );
    if (expectedVersion < highestSeen) {
      throw new ApiError(
        409,
        'rollback_detected',
        `Rollback detected for slot ${slot}: expected version ${expectedVersion} is lower than locally recorded version ${highestSeen}.`,
        { currentVersion: highestSeen },
      );
    }

    const nextVersion = expectedVersion + 1;
    const plaintextBytes = await prepareSlotPlaintext(JSON.stringify(payload));
    const encryptedBytes = encryptSlotRawBytes(
      this.keys.kEnc,
      this.clientId,
      slot,
      nextVersion,
      plaintextBytes,
    );

    const sendUpdate = async (useBinary: boolean) => {
      if (useBinary) {
        return this.postSyncRaw<{
          ok: true;
          action: 'update';
          slot: number;
          version: number;
          updated_at: string;
        }>('update', (timestamp, nonce) => ({
          contentType: BINARY_MIME,
          body: encodeBinaryFrame(
            {
              action: 'update',
              client_id: this.clientId,
              slot,
              expected_version: expectedVersion,
              timestamp,
              nonce,
              signature: signSyncRequest({
                skAuth: this.keys.skAuth,
                action: 'update',
                clientId: this.clientId,
                slot,
                expectedVersion,
                timestamp,
                nonce,
                encryptedBytes,
              }),
            },
            encryptedBytes,
          ),
        }));
      }

      const encrypted = base64Encode(encryptedBytes);
      return this.postSync<{
        ok: true;
        action: 'update';
        slot: number;
        version: number;
        updated_at: string;
      }>('update', (timestamp, nonce) => ({
        action: 'update',
        client_id: this.clientId,
        slot,
        expected_version: expectedVersion,
        timestamp,
        nonce,
        encrypted,
        signature: signSyncRequest({
          skAuth: this.keys.skAuth,
          action: 'update',
          clientId: this.clientId,
          slot,
          expectedVersion,
          timestamp,
          nonce,
          encryptedBase64: encrypted,
        }),
      }));
    };

    const tryBinary = !unsupportedBinaryServers.has(this.serverUrl);
    let res: {
      ok: true;
      action: 'update';
      slot: number;
      version: number;
      updated_at: string;
    };
    try {
      res = await sendUpdate(tryBinary);
    } catch (err) {
      if (tryBinary && err instanceof ApiError && err.status === 415) {
        unsupportedBinaryServers.add(this.serverUrl);
        res = await sendUpdate(false);
      } else {
        throw err;
      }
    }

    if (res.slot !== slot || res.version !== nextVersion) {
      throw new ApiError(200, 'protocol_mismatch', 'Response slot or version mismatch');
    }

    await this.versionStore.setHighestVersion(this.serverUrl, this.clientId, slot, res.version);

    return {
      slot: res.slot,
      version: res.version,
      updated_at: res.updated_at,
    };
  }

  async deleteSlot(slot: number | 'all'): Promise<void> {
    await this.postSync('delete', (timestamp, nonce) => ({
      action: 'delete',
      client_id: this.clientId,
      slot,
      timestamp,
      nonce,
      signature: signSyncRequest({
        skAuth: this.keys.skAuth,
        action: 'delete',
        clientId: this.clientId,
        slot,
        timestamp,
        nonce,
      }),
    }));
  }
}

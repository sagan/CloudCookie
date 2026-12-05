import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ApiError,
  BINARY_MIME,
  CloudCookieClient,
  decodeBinaryFrame,
  encodeBinaryFrame,
  type SlotVersionStore,
} from '../src/lib/api';
import { base64Encode, deriveKeys, encryptSlot } from '../src/lib/crypto';

const TEST_ROOT_KEY_A = '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';
const TEST_ROOT_KEY_B = 'ff0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f';

function createMemoryVersionStore(): SlotVersionStore {
  const map = new Map<string, number>();
  return {
    async getHighestVersion(serverUrl: string, clientId: string, slot: number): Promise<number> {
      return map.get(`${serverUrl}|${clientId}:${slot}`) ?? 0;
    },
    async setHighestVersion(
      serverUrl: string,
      clientId: string,
      slot: number,
      version: number,
    ): Promise<void> {
      const key = `${serverUrl}|${clientId}:${slot}`;
      const prev = map.get(key) ?? 0;
      if (version > prev) {
        map.set(key, version);
      }
    },
  };
}

function withMockFetch<T>(
  handler: (body: Record<string, unknown>) => Record<string, unknown>,
  fn: () => Promise<T>,
): Promise<T> {
  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
    let reqBody: Record<string, unknown>;
    if (init?.body instanceof Uint8Array) {
      const frame = decodeBinaryFrame(
        init.body.buffer.slice(init.body.byteOffset, init.body.byteOffset + init.body.byteLength) as ArrayBuffer,
      );
      reqBody = { ...frame.meta, encrypted: base64Encode(frame.encrypted) };
    } else {
      reqBody = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
    }
    const resBody = handler(reqBody);
    return new Response(JSON.stringify(resBody), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    });
  }) as typeof fetch;

  return fn().finally(() => {
    globalThis.fetch = originalFetch;
  });
}

describe('CloudCookieClient rollback protection', () => {
  it('rejects lower version on getSlot for data slots and slot 0', async () => {
    const store = createMemoryVersionStore();
    const client = new CloudCookieClient('https://example.com', TEST_ROOT_KEY_A, store);
    const keys = deriveKeys(TEST_ROOT_KEY_A);

    const encV3 = encryptSlot(keys.kEnc, keys.clientId, 1, 3, JSON.stringify({ cookies: { 'a.com': [] } }));
    const encV2 = encryptSlot(keys.kEnc, keys.clientId, 1, 2, JSON.stringify({ cookies: { 'old.com': [] } }));

    let servedVersion = 3;
    await withMockFetch(
      (req) => ({
        ok: true,
        action: 'get',
        client_id: req.client_id,
        slot: req.slot,
        version: servedVersion,
        updated_at: '2026-01-01T00:00:00Z',
        encrypted: servedVersion === 3 ? encV3 : encV2,
      }),
      async () => {
        const first = await client.getSlot<{ cookies: Record<string, unknown> }>(1);
        assert.equal(first.version, 3);
        assert.equal(await client.getHighestSeenVersion(1), 3);

        // Server rolls back to valid (ciphertext, version=2) pair
        servedVersion = 2;
        await assert.rejects(
          () => client.getSlot(1),
          (err: unknown) => err instanceof ApiError && err.code === 'rollback_detected',
        );
      },
    );

    // Also verify slot 0 rollback protection
    const slot0V2 = encryptSlot(keys.kEnc, keys.clientId, 0, 2, JSON.stringify({ schema_version: 1, updated_at: 2, slots: {} }));
    const slot0V1 = encryptSlot(keys.kEnc, keys.clientId, 0, 1, JSON.stringify({ schema_version: 1, updated_at: 1, slots: {} }));
    let slot0Ver = 2;
    await withMockFetch(
      (req) => ({
        ok: true,
        action: 'get',
        client_id: req.client_id,
        slot: req.slot,
        version: slot0Ver,
        updated_at: '2026-01-01T00:00:00Z',
        encrypted: slot0Ver === 2 ? slot0V2 : slot0V1,
      }),
      async () => {
        const res = await client.getSlot(0);
        assert.equal(res.version, 2);

        slot0Ver = 1;
        await assert.rejects(
          () => client.getSlot(0),
          (err: unknown) => err instanceof ApiError && err.code === 'rollback_detected',
        );
      },
    );
  });

  it('tracks highest seen version per client_id independently', async () => {
    const store = createMemoryVersionStore();
    const clientA = new CloudCookieClient('https://example.com', TEST_ROOT_KEY_A, store);
    const clientB = new CloudCookieClient('https://example.com', TEST_ROOT_KEY_B, store);
    const keysA = deriveKeys(TEST_ROOT_KEY_A);
    const keysB = deriveKeys(TEST_ROOT_KEY_B);

    await withMockFetch(
      (req) => {
        const cid = String(req.client_id);
        const kEnc = cid === keysA.clientId ? keysA.kEnc : keysB.kEnc;
        const ver = cid === keysA.clientId ? 5 : 1;
        return {
          ok: true,
          action: 'get',
          client_id: cid,
          slot: 1,
          version: ver,
          updated_at: '2026-01-01T00:00:00Z',
          encrypted: encryptSlot(kEnc, cid, 1, ver, JSON.stringify({ ok: true })),
        };
      },
      async () => {
        assert.equal((await clientA.getSlot(1)).version, 5);
        assert.equal((await clientB.getSlot(1)).version, 1);
      },
    );
  });

  it('records version on updateSlot and rejects updates with expectedVersion < highestSeen', async () => {
    const store = createMemoryVersionStore();
    const client = new CloudCookieClient('https://example.com', TEST_ROOT_KEY_A, store);

    await withMockFetch(
      (req) => ({
        ok: true,
        action: 'update',
        slot: req.slot,
        version: Number(req.expected_version) + 1,
        updated_at: '2026-01-01T00:00:00Z',
      }),
      async () => {
        const res = await client.updateSlot(1, 0, { hello: 'world' });
        assert.equal(res.version, 1);
        assert.equal(await client.getHighestSeenVersion(1), 1);

        await assert.rejects(
          () => client.updateSlot(1, 0, { hello: 'stale' }),
          (err: unknown) => err instanceof ApiError && err.code === 'rollback_detected',
        );
      },
    );
  });

  it('tracks highest seen version per serverUrl independently for the same client_id', async () => {
    const store = createMemoryVersionStore();
    const clientServerA = new CloudCookieClient('https://server-a.example.com', TEST_ROOT_KEY_A, store);
    const clientServerB = new CloudCookieClient('https://server-b.example.com', TEST_ROOT_KEY_A, store);
    const keys = deriveKeys(TEST_ROOT_KEY_A);

    await withMockFetch(
      (req) => ({
        ok: true,
        action: 'get',
        client_id: req.client_id,
        slot: 0,
        version: 4,
        updated_at: '2026-01-01T00:00:00Z',
        encrypted: encryptSlot(keys.kEnc, keys.clientId, 0, 4, JSON.stringify({ schema_version: 1, updated_at: 4, slots: {} })),
      }),
      async () => {
        const resA = await clientServerA.getSlot(0);
        assert.equal(resA.version, 4);
        assert.equal(await clientServerA.getHighestSeenVersion(0), 4);
        assert.equal(await clientServerB.getHighestSeenVersion(0), 0);
      },
    );

    await withMockFetch(
      (req) => ({
        ok: true,
        action: 'get',
        client_id: req.client_id,
        slot: 0,
        version: 1,
        updated_at: '2026-01-01T00:00:00Z',
        encrypted: encryptSlot(keys.kEnc, keys.clientId, 0, 1, JSON.stringify({ schema_version: 1, updated_at: 1, slots: {} })),
      }),
      async () => {
        const resB = await clientServerB.getSlot(0);
        assert.equal(resB.version, 1);
        assert.equal(await clientServerB.getHighestSeenVersion(0), 1);
        assert.equal(await clientServerA.getHighestSeenVersion(0), 4);
      },
    );
  });

  it('supports conditional GET with if_none_match_version and validates not_modified', async () => {
    const store = createMemoryVersionStore();
    const client = new CloudCookieClient('https://example.com', TEST_ROOT_KEY_A, store);
    const keys = deriveKeys(TEST_ROOT_KEY_A);
    const encV2 = encryptSlot(keys.kEnc, keys.clientId, 1, 2, JSON.stringify({ hello: 'v2' }));

    await withMockFetch(
      (req) => {
        if (req.if_none_match_version === 2) {
          return {
            ok: true,
            action: 'get',
            client_id: req.client_id,
            slot: 1,
            not_modified: true,
            version: 2,
            updated_at: '2026-01-01T00:02:00Z',
          };
        }
        return {
          ok: true,
          action: 'get',
          client_id: req.client_id,
          slot: 1,
          version: 2,
          updated_at: '2026-01-01T00:02:00Z',
          encrypted: encV2,
        };
      },
      async () => {
        // Stale knownVersion=1 -> receives full data
        const full = await client.getSlotConditional<{ hello: string }>(1, 1);
        assert.equal(full.notModified, false);
        if (!full.notModified) {
          assert.equal(full.data.hello, 'v2');
        }

        // Matching knownVersion=2 -> receives notModified=true without encrypted payload
        const cached = await client.getSlotConditional<{ hello: string }>(1, 2);
        assert.equal(cached.notModified, true);
        assert.equal(cached.version, 2);
      },
    );

    await withMockFetch(
      (req) => ({
        ok: true,
        action: 'get',
        client_id: req.client_id,
        slot: 1,
        not_modified: true,
        version: 3,
        updated_at: '2026-01-01T00:03:00Z',
      }),
      async () => {
        await assert.rejects(
          () => client.getSlotConditional(1, 2),
          (err: unknown) => err instanceof ApiError && err.code === 'protocol_mismatch',
        );
      },
    );
  });

  it('rejects binary frames whose metadata contains an encrypted field', () => {
    const frame = encodeBinaryFrame({ ok: true, action: 'get', encrypted: 'AAAA' }, new Uint8Array(40));
    assert.throws(
      () =>
        decodeBinaryFrame(
          frame.buffer.slice(frame.byteOffset, frame.byteOffset + frame.byteLength) as ArrayBuffer,
        ),
      (err: unknown) => err instanceof ApiError && err.code === 'invalid_binary_frame',
    );
  });

  it('sends/receives binary frames and falls back to JSON on 415', async () => {
    const store = createMemoryVersionStore();
    const client = new CloudCookieClient('https://bin.example.com', TEST_ROOT_KEY_A, store);
    let storedBytes: Uint8Array | null = null;
    const seenContentTypes: string[] = [];

    const originalFetch = globalThis.fetch;
    globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      seenContentTypes.push(headers.get('content-type') ?? '');
      assert.ok((headers.get('accept') ?? '').includes(BINARY_MIME));

      if (init?.body instanceof Uint8Array) {
        const frame = decodeBinaryFrame(
          init.body.buffer.slice(init.body.byteOffset, init.body.byteOffset + init.body.byteLength) as ArrayBuffer,
        );
        assert.equal(frame.meta.action, 'update');
        assert.equal(frame.meta.encrypted, undefined);
        storedBytes = new Uint8Array(frame.encrypted);
        return new Response(
          JSON.stringify({
            ok: true,
            action: 'update',
            slot: frame.meta.slot,
            version: 1,
            updated_at: '2026-01-01T00:00:00Z',
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } },
        );
      }

      const req = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      assert.equal(req.action, 'get');
      const binRes = encodeBinaryFrame(
        {
          ok: true,
          action: 'get',
          client_id: req.client_id,
          slot: req.slot,
          version: 1,
          updated_at: '2026-01-01T00:00:00Z',
        },
        storedBytes!,
      );
      return new Response(binRes as BodyInit, {
        status: 200,
        headers: { 'Content-Type': BINARY_MIME },
      });
    }) as typeof fetch;

    try {
      const up = await client.updateSlot(1, 0, { hello: 'binary' });
      assert.equal(up.version, 1);
      assert.equal(seenContentTypes[0], BINARY_MIME);

      const got = await client.getSlot<{ hello: string }>(1);
      assert.equal(got.data.hello, 'binary');
    } finally {
      globalThis.fetch = originalFetch;
    }

    // Verify automatic 415 fallback to JSON + Base64 for legacy servers
    const legacyClient = new CloudCookieClient('https://legacy.example.com', TEST_ROOT_KEY_A, store);
    const legacyContentTypes: string[] = [];
    globalThis.fetch = (async (_input: unknown, init?: RequestInit) => {
      const headers = new Headers(init?.headers);
      const ct = headers.get('content-type') ?? '';
      legacyContentTypes.push(ct);
      if (ct === BINARY_MIME) {
        return new Response(
          JSON.stringify({ ok: false, error: 'unsupported_media_type', message: 'JSON only' }),
          { status: 415, headers: { 'Content-Type': 'application/json' } },
        );
      }
      const req = JSON.parse(String(init?.body ?? '{}')) as Record<string, unknown>;
      assert.equal(typeof req.encrypted, 'string');
      return new Response(
        JSON.stringify({
          ok: true,
          action: 'update',
          slot: req.slot,
          version: 1,
          updated_at: '2026-01-01T00:00:00Z',
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    }) as typeof fetch;

    try {
      const res = await legacyClient.updateSlot(2, 0, { hello: 'fallback' });
      assert.equal(res.version, 1);
      assert.deepEqual(legacyContentTypes, [BINARY_MIME, 'application/json']);
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});

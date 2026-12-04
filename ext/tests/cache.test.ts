import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ApiError, CloudCookieClient } from '../src/lib/api';
import {
  getScopedCache,
  revalidateAllSlots,
  revalidateSingleSlot,
  type CacheStorageAdapter,
} from '../src/lib/cache';
import type { ListSlotEntry, Slot0Payload, SlotDataPayload } from '../src/lib/types';

function createMemoryStorage(): CacheStorageAdapter {
  const store = new Map<string, unknown>();
  return {
    async get(key: string) {
      return store.has(key) ? { [key]: store.get(key) } : {};
    },
    async set(items: Record<string, unknown>) {
      for (const [k, v] of Object.entries(items)) {
        store.set(k, v);
      }
    },
  };
}

function makeSlotData(slot: number, name: string): SlotDataPayload {
  return {
    schema_version: 1,
    slot,
    instance_name: name,
    updated_at: 1000 * slot,
    cookie_count: 1,
    domain_count: 1,
    cookies: {
      'example.com': [
        {
          name: 'sid',
          value: `val-${slot}`,
          domain: 'example.com',
          path: '/',
          secure: true,
          httpOnly: true,
          hostOnly: true,
          session: false,
        },
      ],
    },
  };
}

function createMockClient(options?: {
  serverUrl?: string;
  clientId?: string;
  slot0Version?: number;
  slot0Data?: Slot0Payload;
  listEntries?: ListSlotEntry[];
  slotPayloads?: Record<number, { version: number; updated_at: string; data: unknown }>;
}) {
  const getCalls: number[] = [];
  const serverUrl = options?.serverUrl ?? 'https://sync.example.com';
  const clientId = options?.clientId ?? 'a'.repeat(64);
  const slot0Version = options?.slot0Version ?? 1;
  const slot0Data: Slot0Payload = options?.slot0Data ?? {
    schema_version: 1,
    updated_at: 1000,
    slots: {
      '1': { slot: 1, name: 'Self', created_at: 1000, updated_at: 1000 },
      '2': { slot: 2, name: 'Work', created_at: 1000, updated_at: 2000 },
      '3': { slot: 3, name: 'Deleted', created_at: 1000, updated_at: 3000, deleted: true },
    },
  };
  const listEntries: ListSlotEntry[] = options?.listEntries ?? [
    { slot: 0, version: slot0Version, updated_at: '2026-01-01T00:00:00Z', size_bytes: 100 },
    { slot: 1, version: 5, updated_at: '2026-01-01T00:01:00Z', size_bytes: 200 },
    { slot: 2, version: 3, updated_at: '2026-01-01T00:02:00Z', size_bytes: 300 },
    { slot: 3, version: 2, updated_at: '2026-01-01T00:03:00Z', size_bytes: 150 },
  ];
  const slotPayloads: Record<number, { version: number; updated_at: string; data: unknown }> =
    options?.slotPayloads ?? {
      1: { version: 5, updated_at: '2026-01-01T00:01:00Z', data: makeSlotData(1, 'Self') },
      2: { version: 3, updated_at: '2026-01-01T00:02:00Z', data: makeSlotData(2, 'Work') },
      3: { version: 2, updated_at: '2026-01-01T00:03:00Z', data: makeSlotData(3, 'Deleted') },
    };

  const mock = {
    serverUrl,
    clientId,
    async getSlot<T>(slot: number): Promise<{ slot: number; version: number; updated_at: string; data: T }> {
      getCalls.push(slot);
      if (slot === 0) {
        return {
          slot: 0,
          version: slot0Version,
          updated_at: '2026-01-01T00:00:00Z',
          data: slot0Data as unknown as T,
        };
      }
      const entry = slotPayloads[slot];
      if (!entry) {
        throw new ApiError(404, 'no_data', 'Not found');
      }
      return {
        slot,
        version: entry.version,
        updated_at: entry.updated_at,
        data: entry.data as T,
      };
    },
    async listSlots(): Promise<ListSlotEntry[]> {
      return listEntries;
    },
  };

  return {
    client: mock as unknown as CloudCookieClient,
    getCalls,
    listEntries,
    slotPayloads,
  };
}

describe('slot cache & SWR revalidation', () => {
  it('caches non-self, non-deleted slots and excludes current using_slot', async () => {
    const storage = createMemoryStorage();
    const { client, getCalls } = createMockClient();

    const res = await revalidateAllSlots(client, {
      excludeSlot: 1,
      storage,
    });

    assert.deepEqual(getCalls.sort((a, b) => a - b), [0, 2]);
    assert.equal(res.cache.slots['1'], undefined);
    assert.equal(res.cache.slots['3'], undefined);
    assert.equal(res.cache.slots['2']?.version, 3);
    assert.equal((res.cache.slots['2']?.data as SlotDataPayload).instance_name, 'Work');

    const persisted = await getScopedCache(client.serverUrl, client.clientId, storage);
    assert.equal(persisted.slots['2']?.version, 3);
    assert.equal(persisted.slots['1'], undefined);
  });

  it('skips getSlot when cached version matches server listSlots version unless force=true', async () => {
    const storage = createMemoryStorage();
    const { client, getCalls, listEntries, slotPayloads } = createMockClient();

    await revalidateAllSlots(client, { excludeSlot: 1, storage });
    assert.deepEqual(getCalls.sort((a, b) => a - b), [0, 2]);

    // Second revalidation with unchanged version: should only fetch slot 0 (not slot 2)
    getCalls.length = 0;
    await revalidateAllSlots(client, { excludeSlot: 1, storage });
    assert.deepEqual(getCalls, [0]);

    // Force refresh: should re-fetch slot 2 even though version is unchanged
    getCalls.length = 0;
    await revalidateAllSlots(client, { excludeSlot: 1, force: true, storage });
    assert.deepEqual(getCalls.sort((a, b) => a - b), [0, 2]);

    // Server bumps slot 2 version to 4: normal SWR should fetch slot 2
    listEntries[2] = { ...listEntries[2]!, version: 4 };
    slotPayloads[2] = {
      version: 4,
      updated_at: '2026-01-01T00:05:00Z',
      data: makeSlotData(2, 'Work-v4'),
    };
    getCalls.length = 0;
    const updated = await revalidateAllSlots(client, { excludeSlot: 1, storage });
    assert.deepEqual(getCalls.sort((a, b) => a - b), [0, 2]);
    assert.equal(updated.cache.slots['2']?.version, 4);
    assert.equal((updated.cache.slots['2']?.data as SlotDataPayload).instance_name, 'Work-v4');
  });

  it('revalidateSingleSlot fetches self slot without persisting it to cache', async () => {
    const storage = createMemoryStorage();
    const { client } = createMockClient();

    const selfRes = await revalidateSingleSlot<SlotDataPayload>(client, 1, {
      excludeSlot: 1,
      storage,
    });
    assert.equal(selfRes.entry?.slot, 1);
    assert.equal(selfRes.entry?.data.instance_name, 'Self');
    assert.equal(selfRes.cache.slots['1'], undefined);

    const otherRes = await revalidateSingleSlot<SlotDataPayload>(client, 2, {
      excludeSlot: 1,
      storage,
    });
    assert.equal(otherRes.entry?.slot, 2);
    assert.equal(otherRes.cache.slots['2']?.version, 3);
  });

  it('isolates cache by (serverUrl, clientId)', async () => {
    const storage = createMemoryStorage();
    const mockA = createMockClient({ serverUrl: 'https://a.example.com', clientId: 'a'.repeat(64) });
    const mockB = createMockClient({ serverUrl: 'https://b.example.com', clientId: 'a'.repeat(64) });

    await revalidateAllSlots(mockA.client, { excludeSlot: 1, storage });
    const cacheB = await getScopedCache(mockB.client.serverUrl, mockB.client.clientId, storage);
    assert.equal(cacheB.meta, null);
    assert.deepEqual(cacheB.slots, {});
  });
});

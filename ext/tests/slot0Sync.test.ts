import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { CloudCookieClient } from '../src/lib/api';
import { getScopedCache, makeCacheScopeKey, type CacheStorageAdapter } from '../src/lib/cache';
import {
  hasSyncedSlot0VersionMismatch,
  recordSyncedSlot0Version,
  SYNC_SLOT0_VERSIONS_KEY,
  syncSlot0WithClient,
} from '../src/lib/slot0Sync';
import type { Slot0Payload } from '../src/lib/types';

function createMemoryStorage(): CacheStorageAdapter & { setCalls: number } {
  const store = new Map<string, unknown>();
  return {
    setCalls: 0,
    async get(key: string) {
      return store.has(key) ? { [key]: store.get(key) } : {};
    },
    async set(items: Record<string, unknown>) {
      this.setCalls++;
      for (const [k, v] of Object.entries(items)) {
        store.set(k, v);
      }
    },
  };
}

function createMockClient(options: {
  serverUrl?: string;
  clientId?: string;
  version: number;
  domains: string[];
}) {
  const serverUrl = options.serverUrl ?? 'https://sync.example.com';
  const clientId = options.clientId ?? 'client-abc';
  let currentVersion = options.version;
  let currentDomains = options.domains;
  const conditionalCalls: Array<number | undefined> = [];

  const getSlotConditional = async <T>(_slot: number, knownVersion?: number) => {
    conditionalCalls.push(knownVersion);
    if (knownVersion !== undefined && knownVersion === currentVersion) {
      return {
        slot: 0,
        version: currentVersion,
        updated_at: '2026-01-01T00:00:00Z',
        notModified: true as const,
      };
    }
    const data: Slot0Payload = {
      schema_version: 1,
      type: 'meta',
      updated_at: 123456,
      local_storage_domains: currentDomains,
      slots: {},
    };
    return {
      slot: 0,
      version: currentVersion,
      updated_at: '2026-01-01T00:00:00Z',
      notModified: false as const,
      data: data as unknown as T,
    };
  };

  const client = {
    serverUrl,
    clientId,
    getSlotConditional,
    async getSlot<T>() {
      const res = await getSlotConditional<T>(0);
      if (res.notModified) throw new Error('unexpected');
      return res;
    },
    async getHighestSeenVersion() {
      return 0;
    },
  } as unknown as CloudCookieClient;

  return {
    client,
    conditionalCalls,
    setServerState(version: number, domains: string[]) {
      currentVersion = version;
      currentDomains = domains;
    },
  };
}

describe('slot0Sync', () => {
  it('fetches Slot 0, updates local cache + local_storage_domains, and records version in sync storage', async () => {
    const localStorage = createMemoryStorage();
    const syncStorage = createMemoryStorage();
    const mock = createMockClient({ version: 2, domains: ['app.example.com'] });

    const res = await syncSlot0WithClient(mock.client, { localStorage, syncStorage });
    assert.equal(res.updated, true);
    assert.equal(res.slot0Version, 2);
    assert.deepEqual(res.localStorageDomains, ['app.example.com']);

    const cached = await getScopedCache(mock.client.serverUrl, mock.client.clientId, localStorage);
    assert.equal(cached.slot0Version, 2);
    assert.deepEqual(cached.meta?.local_storage_domains, ['app.example.com']);

    const localDomains = await localStorage.get('local_storage_domains');
    assert.deepEqual(localDomains.local_storage_domains, ['app.example.com']);

    const scopeKey = makeCacheScopeKey(mock.client.serverUrl, mock.client.clientId);
    const synced = await syncStorage.get(SYNC_SLOT0_VERSIONS_KEY);
    assert.deepEqual(synced[SYNC_SLOT0_VERSIONS_KEY], { [scopeKey]: 2 });
  });

  it('uses conditional GET and skips redundant storage writes when Slot 0 is unchanged', async () => {
    const localStorage = createMemoryStorage();
    const syncStorage = createMemoryStorage();
    const mock = createMockClient({ version: 3, domains: ['a.com'] });

    await syncSlot0WithClient(mock.client, { localStorage, syncStorage });
    const localWritesAfterFirst = localStorage.setCalls;
    const syncWritesAfterFirst = syncStorage.setCalls;

    const second = await syncSlot0WithClient(mock.client, { localStorage, syncStorage });
    assert.equal(second.updated, false);
    assert.equal(second.slot0Version, 3);
    assert.deepEqual(mock.conditionalCalls, [undefined, 3]);
    assert.equal(localStorage.setCalls, localWritesAfterFirst);
    assert.equal(syncStorage.setCalls, syncWritesAfterFirst);
  });

  it('detects sync storage version mismatch per scope and updates local whitelist on re-sync', async () => {
    const localStorage = createMemoryStorage();
    const syncStorage = createMemoryStorage();
    const mock = createMockClient({ version: 1, domains: ['a.com'] });
    const scopeKey = makeCacheScopeKey(mock.client.serverUrl, mock.client.clientId);

    await syncSlot0WithClient(mock.client, { localStorage, syncStorage });

    // No mismatch when sync version matches local cached version
    assert.equal(
      await hasSyncedSlot0VersionMismatch(
        mock.client.serverUrl,
        mock.client.clientId,
        { [scopeKey]: 1 },
        localStorage,
      ),
      false,
    );

    // Browser A updates Slot 0 on server to v2 and pushes v2 to browser.storage.sync
    mock.setServerState(2, ['a.com', 'b.com']);
    await recordSyncedSlot0Version(mock.client.serverUrl, mock.client.clientId, 2, syncStorage);
    const syncRes = await syncStorage.get(SYNC_SLOT0_VERSIONS_KEY);

    assert.equal(
      await hasSyncedSlot0VersionMismatch(
        mock.client.serverUrl,
        mock.client.clientId,
        syncRes[SYNC_SLOT0_VERSIONS_KEY],
        localStorage,
      ),
      true,
    );

    // Different scope is unaffected
    assert.equal(
      await hasSyncedSlot0VersionMismatch(
        'https://other.example.com',
        mock.client.clientId,
        syncRes[SYNC_SLOT0_VERSIONS_KEY],
        localStorage,
      ),
      false,
    );

    // Browser B background syncs from server and updates local_storage_domains
    const res = await syncSlot0WithClient(mock.client, { localStorage, syncStorage });
    assert.equal(res.updated, true);
    assert.equal(res.slot0Version, 2);
    assert.deepEqual(res.localStorageDomains, ['a.com', 'b.com']);

    const localDomains = await localStorage.get('local_storage_domains');
    assert.deepEqual(localDomains.local_storage_domains, ['a.com', 'b.com']);
  });
});

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  canonicalizeLocalStorage,
  collectWhitelistedLocalStorage,
  hashLocalStorageMap,
  isDomainInLocalStorageWhitelist,
  mergeCollectedLocalStorage,
  normalizeLocalStorageDomains,
} from '../src/lib/localStorageSync';
import { createNewSlot, updateLocalStorageDomains } from '../src/lib/slots';
import { createSyncCoordinator } from '../src/lib/syncCore';
import type { CloudCookieClient } from '../src/lib/api';
import type { LocalState, Slot0Payload, SlotDataPayload } from '../src/lib/types';
import { DEFAULT_LOCAL_STATE } from '../src/lib/types';

describe('localStorageSync', () => {
  it('normalizes whitelist domains by trimming, lowercasing, and deduplicating', () => {
    const res = normalizeLocalStorageDomains([
      '  Example.COM ',
      '',
      'app.example.com',
      'example.com',
      '  ',
      'LOCALHOST',
    ]);
    assert.deepEqual(res, ['example.com', 'app.example.com', 'localhost']);
  });

  it('matches exact domains only and excludes subdomains', () => {
    const whitelist = ['example.com', 'app.other.org'];
    assert.equal(isDomainInLocalStorageWhitelist('example.com', whitelist), true);
    assert.equal(isDomainInLocalStorageWhitelist('EXAMPLE.COM', whitelist), true);
    assert.equal(isDomainInLocalStorageWhitelist('sub.example.com', whitelist), false);
    assert.equal(isDomainInLocalStorageWhitelist('other.org', whitelist), false);
    assert.equal(isDomainInLocalStorageWhitelist('app.other.org', whitelist), true);
    assert.equal(isDomainInLocalStorageWhitelist(null, whitelist), false);
  });

  it('canonicalizes localStorage keys alphabetically regardless of insertion order', () => {
    const a = canonicalizeLocalStorage({ z: '1', a: '2', m: '3' });
    const b = canonicalizeLocalStorage({ m: '3', z: '1', a: '2' });
    assert.equal(a.serialized, b.serialized);
    assert.deepEqual(Object.keys(a.data), ['a', 'm', 'z']);
  });

  it('preserves updated_at when collected localStorage is identical and updates when changed', () => {
    const first = mergeCollectedLocalStorage(undefined, { b: '2', a: '1' }, 1000);
    assert.equal(first.updated_at, 1000);

    const same = mergeCollectedLocalStorage(first, { a: '1', b: '2' }, 2000);
    assert.equal(same, first);
    assert.equal(same.updated_at, 1000);

    const changed = mergeCollectedLocalStorage(first, { a: '1', b: '3' }, 3000);
    assert.notEqual(changed, first);
    assert.equal(changed.updated_at, 3000);
    assert.deepEqual(changed.data, { a: '1', b: '3' });
  });

  it('filters cached localStorage strictly to whitelisted domains', () => {
    const cache = {
      'example.com': { updated_at: 100, serialized: '[["k","v"]]', data: { k: 'v' } },
      'sub.example.com': { updated_at: 200, serialized: '[["x","y"]]', data: { x: 'y' } },
      'removed.com': { updated_at: 300, serialized: '[["a","b"]]', data: { a: 'b' } },
    };
    const res = collectWhitelistedLocalStorage(['example.com'], cache);
    assert.deepEqual(Object.keys(res), ['example.com']);
    assert.deepEqual(res['example.com'], { updated_at: 100, data: { k: 'v' } });
  });

  it('hashes localStorage deterministically and detects changes', () => {
    const h1 = hashLocalStorageMap({
      'example.com': { updated_at: 100, data: { b: '2', a: '1' } },
    });
    const h2 = hashLocalStorageMap({
      'example.com': { updated_at: 100, data: { a: '1', b: '2' } },
    });
    const h3 = hashLocalStorageMap({
      'example.com': { updated_at: 101, data: { a: '1', b: '2' } },
    });
    assert.equal(h1, h2);
    assert.notEqual(h1, h3);
  });

  it('persists local_storage_domains in Slot 0 and preserves it across slot operations', async () => {
    let slot0Version = 1;
    let slot0Data: Slot0Payload = {
      schema_version: 1,
      updated_at: 1000,
      bookmarks_slot: 42,
      slots: {
        '1': { slot: 1, name: 'Work', type: 'cookies', created_at: 1000, updated_at: 1000 },
        '42': { slot: 42, name: 'Bookmarks', type: 'bookmarks', created_at: 1000, updated_at: 1000 },
      },
    };

    const mockClient = {
      async getSlot<T>(slot: number) {
        assert.equal(slot, 0);
        return { slot: 0, version: slot0Version, updated_at: '2026-01-01T00:00:00Z', data: slot0Data as T };
      },
      async listSlots() {
        return [{ slot: 0, version: slot0Version, updated_at: '2026-01-01T00:00:00Z', size_bytes: 100 }];
      },
      async updateSlot(slot: number, expectedVersion: number, payload: Slot0Payload) {
        assert.equal(slot, 0);
        assert.equal(expectedVersion, slot0Version);
        slot0Version += 1;
        slot0Data = payload;
        return { slot: 0, version: slot0Version, updated_at: '2026-01-01T00:00:00Z' };
      },
      async getHighestSeenVersion() {
        return slot0Version;
      },
    } as unknown as CloudCookieClient;

    const updated = await updateLocalStorageDomains(mockClient, ['App.Example.com', 'test.org']);
    assert.equal(updated.type, 'meta');
    assert.deepEqual(updated.local_storage_domains, ['app.example.com', 'test.org']);
    assert.equal(updated.bookmarks_slot, 42);

    const created = await createNewSlot(mockClient, 'Laptop');
    assert.deepEqual(created.meta.local_storage_domains, ['app.example.com', 'test.org']);
    assert.equal(created.meta.bookmarks_slot, 42);
  });

  it('uploads local_storage in the cookie slot payload and detects localStorage-only changes', async () => {
    let localState: LocalState = {
      ...DEFAULT_LOCAL_STATE,
      using_slot: 1,
      using_slot_name: 'Work',
      local_storage_domains: ['example.com'],
    };
    let currentLs = { token: 'abc' };
    let lsUpdatedAt = 1000;
    let slotVersion = 0;
    const uploadedPayloads: SlotDataPayload[] = [];

    const mockClient = {
      serverUrl: 'https://example.invalid',
      clientId: 'client-1',
      async listSlots() {
        return slotVersion > 0
          ? [{ slot: 1, version: slotVersion, updated_at: '2026-01-01T00:00:00Z', size_bytes: 200 }]
          : [];
      },
      async getHighestSeenVersion() {
        return slotVersion;
      },
      async updateSlot(slot: number, _expectedVersion: number, payload: SlotDataPayload) {
        assert.equal(slot, 1);
        slotVersion += 1;
        uploadedPayloads.push(payload);
        return { slot: 1, version: slotVersion, updated_at: '2026-01-01T00:00:00Z' };
      },
    } as unknown as CloudCookieClient;

    const coordinator = createSyncCoordinator({
      getSyncSettings: async () => ({ server_url: 'https://example.invalid', root_key: 'a'.repeat(64) }),
      getLocalState: async () => localState,
      saveLocalState: async (patch) => {
        localState = { ...localState, ...patch };
      },
      clearSlotBinding: async () => {},
      clearAllExtensionData: async () => {},
      collectLocalCookies: async () => ({ cookies: {}, cookieCount: 0, domainCount: 0 }),
      hashCookieMap: () => 'empty-cookies',
      collectLocalStorage: async () => ({
        'example.com': { updated_at: lsUpdatedAt, data: currentLs },
      }),
      hashLocalStorage: hashLocalStorageMap,
      createClient: () => mockClient,
      showBadge: () => {},
    });

    const first = await coordinator.performUpload({ force: false });
    assert.equal(first.ok, true);
    assert.equal(first.skipped, undefined);
    assert.equal(uploadedPayloads[0]?.type, 'cookies');
    assert.deepEqual(uploadedPayloads[0]?.local_storage, {
      'example.com': { updated_at: 1000, data: { token: 'abc' } },
    });

    const second = await coordinator.performUpload({ force: false });
    assert.equal(second.ok, true);
    assert.equal(second.skipped, true);

    currentLs = { token: 'xyz' };
    lsUpdatedAt = 2000;
    const third = await coordinator.performUpload({ force: false });
    assert.equal(third.ok, true);
    assert.equal(third.skipped, undefined);
    assert.deepEqual(uploadedPayloads[1]?.local_storage, {
      'example.com': { updated_at: 2000, data: { token: 'xyz' } },
    });
  });
});

import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { CachedSlotEntry } from '../src/lib/cache';
import {
  isCdnCookieName,
  selectSlotsForImportTab,
} from '../src/lib/cookieFreshness';
import type { ListSlotEntry, SerializedCookie, SlotDataPayload, SlotMetaEntry } from '../src/lib/types';

function makeCookie(name: string, domain: string, expirationDate?: number): SerializedCookie {
  return {
    name,
    value: 'val',
    domain,
    path: '/',
    secure: true,
    httpOnly: true,
    hostOnly: false,
    session: expirationDate === undefined,
    ...(expirationDate !== undefined ? { expirationDate } : {}),
  };
}

function makeCachedSlot(
  slot: number,
  updatedAt: number,
  cookies: Record<string, SerializedCookie[]>,
): CachedSlotEntry<SlotDataPayload> {
  return {
    slot,
    version: 1,
    updated_at: new Date(updatedAt).toISOString(),
    cached_at: updatedAt,
    data: {
      schema_version: 1,
      slot,
      instance_name: `Slot-${slot}`,
      updated_at: updatedAt,
      cookie_count: Object.values(cookies).reduce((n, list) => n + list.length, 0),
      domain_count: Object.keys(cookies).length,
      cookies,
    },
  };
}

describe('cookieFreshness & selectSlotsForImportTab', () => {
  const visibleSlots: SlotMetaEntry[] = [
    { slot: 1, name: 'Self', created_at: 100, updated_at: 100 },
    { slot: 2, name: 'Work', created_at: 100, updated_at: 200 },
    { slot: 3, name: 'Home', created_at: 100, updated_at: 300 },
    { slot: 4, name: 'Other', created_at: 100, updated_at: 400 },
  ];

  const serverSlots = new Map<number, ListSlotEntry>([
    [1, { slot: 1, version: 1, updated_at: new Date(5000).toISOString(), size_bytes: 100 }],
    [2, { slot: 2, version: 1, updated_at: new Date(2000).toISOString(), size_bytes: 100 }],
    [3, { slot: 3, version: 1, updated_at: new Date(3000).toISOString(), size_bytes: 100 }],
    [4, { slot: 4, version: 1, updated_at: new Date(4000).toISOString(), size_bytes: 100 }],
  ]);

  it('identifies CDN cookies like cf_clearance and __cf_bm', () => {
    assert.equal(isCdnCookieName('cf_clearance'), true);
    assert.equal(isCdnCookieName('__cf_bm'), true);
    assert.equal(isCdnCookieName('cf_chl_2'), true);
    assert.equal(isCdnCookieName('session_id'), false);
  });

  it('filters slots to matching site cookies in base_domain/domain mode and prioritizes non-CDN cookies', () => {
    const cachedSlots: Record<string, CachedSlotEntry> = {
      // Slot 2 has site cookie exp=20000 and cf_clearance exp=90000
      '2': makeCachedSlot(2, 2000, {
        'app.example.com': [
          makeCookie('cf_clearance', 'app.example.com', 90000),
          makeCookie('sid', 'app.example.com', 20000),
        ],
      }),
      // Slot 3 has site cookie exp=30000 on root domain (newer site cookie!)
      '3': makeCachedSlot(3, 3000, {
        '.example.com': [makeCookie('auth', '.example.com', 30000)],
      }),
      // Slot 4 only has cookies for another site
      '4': makeCachedSlot(4, 4000, {
        'unrelated.org': [makeCookie('sid', 'unrelated.org', 99999)],
      }),
    };

    const baseRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots,
      serverSlots,
      currentSlot: 1,
      mode: 'base_domain',
      activeHostname: 'app.example.com',
    });
    assert.deepEqual(
      baseRes.displayedSlots.map((s) => s.slot),
      [2, 3],
    );
    assert.equal(baseRes.latestSlotId, 3);

    // In exact domain mode for app.example.com, only slot 2 matches
    const domainRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots,
      serverSlots,
      currentSlot: 1,
      mode: 'domain',
      activeHostname: 'app.example.com',
    });
    assert.deepEqual(
      domainRes.displayedSlots.map((s) => s.slot),
      [2],
    );
    assert.equal(domainRes.latestSlotId, 2);
  });

  it('prefers any non-CDN site cookie over CDN-only cookies even if CDN expirationDate is larger', () => {
    const cachedSlots: Record<string, CachedSlotEntry> = {
      '2': makeCachedSlot(2, 2000, {
        'example.com': [makeCookie('cf_clearance', 'example.com', 999999)],
      }),
      '3': makeCachedSlot(3, 3000, {
        'example.com': [makeCookie('session_token', 'example.com', 1000)],
      }),
    };

    const res = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots,
      serverSlots,
      currentSlot: 1,
      mode: 'base_domain',
      activeHostname: 'example.com',
    });
    assert.equal(res.latestSlotId, 3);
  });

  it('lists all slots in all mode and selects latest non-self slot by updated_at', () => {
    const cachedSlots: Record<string, CachedSlotEntry> = {
      '2': makeCachedSlot(2, 2000, { 'a.com': [makeCookie('x', 'a.com', 100)] }),
      '3': makeCachedSlot(3, 8000, { 'b.com': [makeCookie('y', 'b.com', 100)] }),
      '4': makeCachedSlot(4, 4000, { 'c.com': [makeCookie('z', 'c.com', 100)] }),
    };

    const res = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots,
      serverSlots,
      currentSlot: 1,
      mode: 'all',
      activeHostname: 'example.com',
    });
    assert.deepEqual(
      res.displayedSlots.map((s) => s.slot),
      [1, 2, 3, 4],
    );
    assert.equal(res.latestSlotId, 3);
  });

  it('includes self slot in base_domain/domain tabs when it has matching cookies without participating in latest comparison', () => {
    const cachedSlots: Record<string, CachedSlotEntry> = {
      '2': makeCachedSlot(2, 2000, {
        'example.com': [makeCookie('sid', 'example.com', 5000)],
      }),
    };

    // Self has matching local domain and another slot also matches -> both shown, slot 2 is latest
    const bothRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots,
      serverSlots,
      currentSlot: 1,
      mode: 'base_domain',
      activeHostname: 'app.example.com',
      selfDomains: ['example.com'],
    });
    assert.deepEqual(
      bothRes.displayedSlots.map((s) => s.slot),
      [1, 2],
    );
    assert.equal(bothRes.latestSlotId, 2);

    // Self is the ONLY slot with matching cookies -> self is shown, latestSlotId is null (caller falls back to self)
    const selfOnlyRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots: {},
      serverSlots,
      currentSlot: 1,
      mode: 'base_domain',
      activeHostname: 'app.example.com',
      selfDomains: ['example.com'],
    });
    assert.deepEqual(
      selfOnlyRes.displayedSlots.map((s) => s.slot),
      [1],
    );
    assert.equal(selfOnlyRes.latestSlotId, null);

    // Self has not uploaded to server yet (absent from serverSlots), but has local cookies
    const unuploadedServerSlots = new Map<number, ListSlotEntry>();
    const selfUnuploadedRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots: {},
      serverSlots: unuploadedServerSlots,
      currentSlot: 1,
      mode: 'base_domain',
      activeHostname: 'app.example.com',
      selfDomains: ['example.com'],
    });
    assert.deepEqual(
      selfUnuploadedRes.displayedSlots.map((s) => s.slot),
      [1],
    );
    assert.equal(selfUnuploadedRes.latestSlotId, null);
  });

  it('includes slots that have matching localStorage even when they have zero cookies for the site', () => {
    const slot2WithLsOnly = makeCachedSlot(2, 2000, {});
    slot2WithLsOnly.data.local_storage = {
      'app.example.com': {
        updated_at: 2000,
        data: { token: 'abc' },
      },
    };
    const slot3WithCookies = makeCachedSlot(3, 1500, {
      'app.example.com': [makeCookie('sid', 'app.example.com', 5000)],
    });

    // Only localStorage slot -> displayed and selected as latest
    const lsOnlyRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots: { '2': slot2WithLsOnly },
      serverSlots,
      currentSlot: 1,
      mode: 'domain',
      activeHostname: 'app.example.com',
    });
    assert.deepEqual(
      lsOnlyRes.displayedSlots.map((s) => s.slot),
      [2],
    );
    assert.equal(lsOnlyRes.latestSlotId, 2);

    // Base domain mode also matches subdomain localStorage
    const baseLsOnlyRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots: { '2': slot2WithLsOnly },
      serverSlots,
      currentSlot: 1,
      mode: 'base_domain',
      activeHostname: 'example.com',
    });
    assert.deepEqual(
      baseLsOnlyRes.displayedSlots.map((s) => s.slot),
      [2],
    );

    // Cookie slot still outranks localStorage-only slot for latestSlotId
    const mixedRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots: { '2': slot2WithLsOnly, '3': slot3WithCookies },
      serverSlots,
      currentSlot: 1,
      mode: 'domain',
      activeHostname: 'app.example.com',
    });
    assert.deepEqual(
      mixedRes.displayedSlots.map((s) => s.slot),
      [2, 3],
    );
    assert.equal(mixedRes.latestSlotId, 3);

    // Self slot with localStorage-only is also included
    const selfPayload: SlotDataPayload = {
      schema_version: 1,
      slot: 1,
      instance_name: 'Self',
      updated_at: 3000,
      cookie_count: 0,
      domain_count: 0,
      cookies: {},
      local_storage: {
        'app.example.com': { updated_at: 3000, data: { k: 'v' } },
      },
    };
    const selfLsRes = selectSlotsForImportTab({
      visibleSlots,
      cachedSlots: {},
      serverSlots,
      currentSlot: 1,
      mode: 'domain',
      activeHostname: 'app.example.com',
      selfPayload,
    });
    assert.deepEqual(
      selfLsRes.displayedSlots.map((s) => s.slot),
      [1],
    );
  });
});

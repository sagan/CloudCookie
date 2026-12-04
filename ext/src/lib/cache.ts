import { ApiError, CloudCookieClient, normalizeServerUrl } from './api';
import { fetchSlotsWithServerInfo } from './slots';
import type {
  BookmarkSlotPayload,
  ListSlotEntry,
  Slot0Payload,
  SlotDataPayload,
} from './types';

export type CachedSlotPayload = SlotDataPayload | BookmarkSlotPayload;

export interface CachedSlotEntry<T = CachedSlotPayload> {
  slot: number;
  version: number;
  updated_at: string;
  data: T;
  cached_at: number;
}

export interface ScopedSlotCache {
  meta: Slot0Payload | null;
  slot0Version: number;
  serverSlots: ListSlotEntry[];
  slots: Record<string, CachedSlotEntry>;
  lastRevalidatedAt: number | null;
}

export interface CacheStorageAdapter {
  get(key: string): Promise<Record<string, unknown>>;
  set(items: Record<string, unknown>): Promise<void>;
}

const CACHE_STORAGE_KEY = 'slot_cache_v1';

const defaultStorageAdapter: CacheStorageAdapter = {
  async get(key: string) {
    const { default: browser } = await import('webextension-polyfill');
    return browser.storage.local.get([key]);
  },
  async set(items: Record<string, unknown>) {
    const { default: browser } = await import('webextension-polyfill');
    await browser.storage.local.set(items);
  },
};

export function emptyScopedCache(): ScopedSlotCache {
  return {
    meta: null,
    slot0Version: 0,
    serverSlots: [],
    slots: {},
    lastRevalidatedAt: null,
  };
}

export function makeCacheScopeKey(serverUrl: string, clientId: string): string {
  return `${normalizeServerUrl(serverUrl)}|${clientId}`;
}

async function readAllCaches(
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<Record<string, ScopedSlotCache>> {
  const res = await storage.get(CACHE_STORAGE_KEY);
  const raw = res[CACHE_STORAGE_KEY];
  if (!raw || typeof raw !== 'object') {
    return {};
  }
  return raw as Record<string, ScopedSlotCache>;
}

async function writeAllCaches(
  all: Record<string, ScopedSlotCache>,
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<void> {
  await storage.set({ [CACHE_STORAGE_KEY]: all });
}

export async function getScopedCache(
  serverUrl: string,
  clientId: string,
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<ScopedSlotCache> {
  const scopeKey = makeCacheScopeKey(serverUrl, clientId);
  const all = await readAllCaches(storage);
  const entry = all[scopeKey];
  if (!entry || typeof entry !== 'object') {
    return emptyScopedCache();
  }
  return {
    meta: entry.meta && typeof entry.meta === 'object' ? entry.meta : null,
    slot0Version: typeof entry.slot0Version === 'number' ? entry.slot0Version : 0,
    serverSlots: Array.isArray(entry.serverSlots) ? entry.serverSlots : [],
    slots: entry.slots && typeof entry.slots === 'object' ? { ...entry.slots } : {},
    lastRevalidatedAt:
      typeof entry.lastRevalidatedAt === 'number' ? entry.lastRevalidatedAt : null,
  };
}

export async function saveScopedCache(
  serverUrl: string,
  clientId: string,
  cache: ScopedSlotCache,
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<void> {
  const scopeKey = makeCacheScopeKey(serverUrl, clientId);
  const all = await readAllCaches(storage);
  await writeAllCaches(
    {
      ...all,
      [scopeKey]: cache,
    },
    storage,
  );
}

export async function updateScopedCacheMeta(
  serverUrl: string,
  clientId: string,
  patch: {
    meta?: Slot0Payload | null;
    slot0Version?: number;
    serverSlots?: ListSlotEntry[];
    excludeSlot?: number | null;
  },
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<ScopedSlotCache> {
  const current = await getScopedCache(serverUrl, clientId, storage);
  const nextSlots = { ...current.slots };
  if (typeof patch.excludeSlot === 'number' && patch.excludeSlot >= 1) {
    delete nextSlots[String(patch.excludeSlot)];
  }
  const next: ScopedSlotCache = {
    meta: patch.meta !== undefined ? patch.meta : current.meta,
    slot0Version: patch.slot0Version !== undefined ? patch.slot0Version : current.slot0Version,
    serverSlots: patch.serverSlots !== undefined ? patch.serverSlots : current.serverSlots,
    slots: nextSlots,
    lastRevalidatedAt: current.lastRevalidatedAt,
  };
  await saveScopedCache(serverUrl, clientId, next, storage);
  return next;
}

export async function saveCachedSlot(
  serverUrl: string,
  clientId: string,
  entry: CachedSlotEntry,
  excludeSlot: number | null,
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<ScopedSlotCache> {
  const current = await getScopedCache(serverUrl, clientId, storage);
  const nextSlots = { ...current.slots };
  if (typeof excludeSlot === 'number' && excludeSlot === entry.slot) {
    delete nextSlots[String(entry.slot)];
  } else {
    nextSlots[String(entry.slot)] = entry;
  }
  const next: ScopedSlotCache = {
    ...current,
    slots: nextSlots,
  };
  await saveScopedCache(serverUrl, clientId, next, storage);
  return next;
}

export async function removeCachedSlot(
  serverUrl: string,
  clientId: string,
  slot: number,
  storage: CacheStorageAdapter = defaultStorageAdapter,
): Promise<ScopedSlotCache> {
  const current = await getScopedCache(serverUrl, clientId, storage);
  const nextSlots = { ...current.slots };
  delete nextSlots[String(slot)];
  const next: ScopedSlotCache = {
    ...current,
    slots: nextSlots,
  };
  await saveScopedCache(serverUrl, clientId, next, storage);
  return next;
}

export function serverSlotsListToMap(list: ListSlotEntry[]): Map<number, ListSlotEntry> {
  const map = new Map<number, ListSlotEntry>();
  for (const entry of list) {
    map.set(entry.slot, entry);
  }
  return map;
}

export interface RevalidateAllOptions {
  excludeSlot: number | null;
  force?: boolean;
  storage?: CacheStorageAdapter;
}

export interface RevalidateAllResult {
  meta: Slot0Payload;
  slot0Version: number;
  serverSlots: Map<number, ListSlotEntry>;
  cache: ScopedSlotCache;
}

/**
 * Fetch latest Slot 0 + slot list from the server, then fetch & decrypt any
 * non-self, non-deleted slots whose server version differs from the local cache
 * (or all non-self slots when `force` is true).
 */
export async function revalidateAllSlots(
  client: CloudCookieClient,
  options: RevalidateAllOptions,
): Promise<RevalidateAllResult> {
  const storage = options.storage ?? defaultStorageAdapter;
  const force = options.force === true;
  const excludeSlot = options.excludeSlot;

  const existing = await getScopedCache(client.serverUrl, client.clientId, storage);
  const cachedSlot0 =
    !force && existing.meta && existing.slot0Version >= 1
      ? { meta: existing.meta, version: existing.slot0Version }
      : undefined;

  const { meta, slot0Version, serverSlots } = await fetchSlotsWithServerInfo(client, cachedSlot0);

  const nextSlots: Record<string, CachedSlotEntry> = {};
  const slotsToFetch: ListSlotEntry[] = [];

  for (const [slotId, srvEntry] of serverSlots.entries()) {
    if (slotId < 1) continue;
    if (excludeSlot !== null && slotId === excludeSlot) continue;
    const metaEntry = meta.slots[String(slotId)];
    if (metaEntry?.deleted) continue;

    const cached = existing.slots[String(slotId)];
    if (!force && cached && cached.version === srvEntry.version) {
      nextSlots[String(slotId)] = cached;
    } else {
      slotsToFetch.push(srvEntry);
    }
  }

  await Promise.all(
    slotsToFetch.map(async (srvEntry) => {
      try {
        const res = await client.getSlot<CachedSlotPayload>(srvEntry.slot);
        nextSlots[String(srvEntry.slot)] = {
          slot: srvEntry.slot,
          version: res.version,
          updated_at: res.updated_at,
          data: res.data,
          cached_at: Date.now(),
        };
      } catch (err) {
        if (err instanceof ApiError && err.code === 'no_data') {
          return;
        }
        // Preserve existing cached entry if transient fetch fails during background revalidation,
        // unless force refresh was requested.
        const fallback = existing.slots[String(srvEntry.slot)];
        if (!force && fallback) {
          nextSlots[String(srvEntry.slot)] = fallback;
        } else {
          throw err;
        }
      }
    }),
  );

  const nextCache: ScopedSlotCache = {
    meta,
    slot0Version,
    serverSlots: Array.from(serverSlots.values()),
    slots: nextSlots,
    lastRevalidatedAt: Date.now(),
  };

  await saveScopedCache(client.serverUrl, client.clientId, nextCache, storage);

  return {
    meta,
    slot0Version,
    serverSlots,
    cache: nextCache,
  };
}

/**
 * Revalidate a single slot from the server.
 * If `excludeSlot === slot` (the current browser's own slot), it is fetched
 * directly without being persisted into the local slot cache.
 */
export async function revalidateSingleSlot<T extends CachedSlotPayload = CachedSlotPayload>(
  client: CloudCookieClient,
  slot: number,
  options: {
    excludeSlot: number | null;
    storage?: CacheStorageAdapter;
  },
): Promise<{
  entry: CachedSlotEntry<T> | null;
  cache: ScopedSlotCache;
}> {
  const storage = options.storage ?? defaultStorageAdapter;
  const existing = await getScopedCache(client.serverUrl, client.clientId, storage);
  const cached =
    options.excludeSlot !== slot ? existing.slots[String(slot)] : undefined;

  try {
    if (
      cached &&
      cached.version >= 1 &&
      typeof client.getSlotConditional === 'function'
    ) {
      const res = await client.getSlotConditional<T>(slot, cached.version);
      if (res.notModified) {
        const entry: CachedSlotEntry<T> = {
          slot,
          version: res.version,
          updated_at: res.updated_at,
          data: cached.data as T,
          cached_at: Date.now(),
        };
        const cache = await saveCachedSlot(
          client.serverUrl,
          client.clientId,
          entry,
          options.excludeSlot,
          storage,
        );
        return { entry, cache };
      }
      const entry: CachedSlotEntry<T> = {
        slot,
        version: res.version,
        updated_at: res.updated_at,
        data: res.data,
        cached_at: Date.now(),
      };
      const cache = await saveCachedSlot(
        client.serverUrl,
        client.clientId,
        entry,
        options.excludeSlot,
        storage,
      );
      return { entry, cache };
    }

    const res = await client.getSlot<T>(slot);
    const entry: CachedSlotEntry<T> = {
      slot,
      version: res.version,
      updated_at: res.updated_at,
      data: res.data,
      cached_at: Date.now(),
    };
    const cache = await saveCachedSlot(
      client.serverUrl,
      client.clientId,
      entry,
      options.excludeSlot,
      storage,
    );
    return { entry, cache };
  } catch (err) {
    if (err instanceof ApiError && err.code === 'no_data') {
      const cache = await removeCachedSlot(client.serverUrl, client.clientId, slot, storage);
      return { entry: null, cache };
    }
    throw err;
  }
}

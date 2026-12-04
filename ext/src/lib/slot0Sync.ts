import { CloudCookieClient } from './api';
import {
  getScopedCache,
  makeCacheScopeKey,
  updateScopedCacheMeta,
  type CacheStorageAdapter,
} from './cache';
import { isValidRootKey } from './crypto';
import { fetchSlot0 } from './slots';
import type { Slot0Payload } from './types';

export const SYNC_SLOT0_VERSIONS_KEY = 'slot0_versions';
const LOCAL_STORAGE_DOMAINS_KEY = 'local_storage_domains';

const defaultLocalStorageAdapter: CacheStorageAdapter = {
  async get(key: string) {
    const { default: browser } = await import('webextension-polyfill');
    return browser.storage.local.get([key]);
  },
  async set(items: Record<string, unknown>) {
    const { default: browser } = await import('webextension-polyfill');
    await browser.storage.local.set(items);
  },
};

const defaultSyncStorageAdapter: CacheStorageAdapter = {
  async get(key: string) {
    const { default: browser } = await import('webextension-polyfill');
    return browser.storage.sync.get([key]);
  },
  async set(items: Record<string, unknown>) {
    const { default: browser } = await import('webextension-polyfill');
    await browser.storage.sync.set(items);
  },
};

function stringArraysEqual(a: unknown, b: string[]): boolean {
  if (!Array.isArray(a) || a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function readVersionMap(raw: unknown): Record<string, number> {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return {};
  }
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v === 'number' && Number.isInteger(v) && v >= 0) {
      out[k] = v;
    }
  }
  return out;
}

/**
 * Record the latest known Slot 0 version for `(serverUrl, clientId)` into `browser.storage.sync`
 * so other browser instances on the same browser account can detect updates immediately.
 */
export async function recordSyncedSlot0Version(
  serverUrl: string,
  clientId: string,
  version: number,
  syncStorage: CacheStorageAdapter = defaultSyncStorageAdapter,
): Promise<void> {
  if (!Number.isInteger(version) || version < 1) return;
  const scopeKey = makeCacheScopeKey(serverUrl, clientId);
  const res = await syncStorage.get(SYNC_SLOT0_VERSIONS_KEY);
  const current = readVersionMap(res[SYNC_SLOT0_VERSIONS_KEY]);
  if (current[scopeKey] === version) return;
  await syncStorage.set({
    [SYNC_SLOT0_VERSIONS_KEY]: {
      ...current,
      [scopeKey]: version,
    },
  });
}

/**
 * Check whether the Slot 0 version in `browser.storage.sync` differs from the local scoped cache.
 */
export async function hasSyncedSlot0VersionMismatch(
  serverUrl: string,
  clientId: string,
  rawSyncVersions: unknown,
  localStorage: CacheStorageAdapter = defaultLocalStorageAdapter,
): Promise<boolean> {
  const scopeKey = makeCacheScopeKey(serverUrl, clientId);
  const syncVersions = readVersionMap(rawSyncVersions);
  const syncedVersion = syncVersions[scopeKey];
  if (syncedVersion === undefined || syncedVersion < 1) {
    return false;
  }
  const cached = await getScopedCache(serverUrl, clientId, localStorage);
  return cached.slot0Version !== syncedVersion;
}

export interface SyncSlot0Options {
  localStorage?: CacheStorageAdapter;
  syncStorage?: CacheStorageAdapter;
}

export interface SyncSlot0Result {
  updated: boolean;
  slot0Version: number;
  meta: Slot0Payload;
  localStorageDomains: string[];
}

/**
 * Conditionally fetch Slot 0 from the server, update the scoped cache and local
 * `local_storage_domains`, and propagate the version to `browser.storage.sync`.
 */
export async function syncSlot0WithClient(
  client: CloudCookieClient,
  options: SyncSlot0Options = {},
): Promise<SyncSlot0Result> {
  const localStorage = options.localStorage ?? defaultLocalStorageAdapter;
  const syncStorage = options.syncStorage ?? defaultSyncStorageAdapter;

  const existing = await getScopedCache(client.serverUrl, client.clientId, localStorage);
  const cachedSlot0 =
    existing.meta && existing.slot0Version >= 1
      ? { meta: existing.meta, version: existing.slot0Version }
      : undefined;

  const { meta, version } = await fetchSlot0(client, cachedSlot0);
  const versionChanged = version !== existing.slot0Version || !existing.meta;

  if (versionChanged) {
    await updateScopedCacheMeta(
      client.serverUrl,
      client.clientId,
      { meta, slot0Version: version },
      localStorage,
    );
  }

  const nextDomains = meta.local_storage_domains ?? [];
  const storedDomainsRes = await localStorage.get(LOCAL_STORAGE_DOMAINS_KEY);
  const domainsChanged = !stringArraysEqual(storedDomainsRes[LOCAL_STORAGE_DOMAINS_KEY], nextDomains);
  if (domainsChanged) {
    await localStorage.set({ [LOCAL_STORAGE_DOMAINS_KEY]: nextDomains });
  }

  await recordSyncedSlot0Version(client.serverUrl, client.clientId, version, syncStorage);

  return {
    updated: versionChanged || domainsChanged,
    slot0Version: version,
    meta,
    localStorageDomains: nextDomains,
  };
}

const inFlightSyncByScope = new Map<string, Promise<SyncSlot0Result | null>>();

/**
 * Background-safe helper that reads sync settings, deduplicates concurrent calls per scope,
 * and syncs Slot 0 from the server.
 */
export async function syncSlot0FromServer(): Promise<SyncSlot0Result | null> {
  const { getSyncSettings } = await import('./storage');
  const sync = await getSyncSettings();
  if (!sync.server_url || !isValidRootKey(sync.root_key)) {
    return null;
  }

  let client: CloudCookieClient;
  try {
    client = new CloudCookieClient(sync.server_url, sync.root_key);
  } catch {
    return null;
  }

  const scopeKey = makeCacheScopeKey(client.serverUrl, client.clientId);
  const existing = inFlightSyncByScope.get(scopeKey);
  if (existing) {
    return existing;
  }

  const promise = syncSlot0WithClient(client).finally(() => {
    inFlightSyncByScope.delete(scopeKey);
  });
  inFlightSyncByScope.set(scopeKey, promise);
  return promise;
}

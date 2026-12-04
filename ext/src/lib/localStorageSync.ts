import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex } from '@noble/hashes/utils.js';
import type { LocalStorageCacheEntry, LocalStorageSiteData } from './types';

/**
 * Normalize a list of localStorage whitelist domains:
 * trim whitespace, lowercase, remove empty entries and duplicates.
 */
export function normalizeLocalStorageDomains(domains: string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of domains) {
    if (typeof raw !== 'string') continue;
    const clean = raw.trim().toLowerCase();
    if (clean && !seen.has(clean)) {
      seen.add(clean);
      out.push(clean);
    }
  }
  return out;
}

/**
 * Exact domain match check (subdomains are NOT matched).
 */
export function isDomainInLocalStorageWhitelist(
  hostname: string | null | undefined,
  whitelist: string[],
): boolean {
  if (!hostname) return false;
  const normalizedHost = hostname.trim().toLowerCase();
  if (!normalizedHost) return false;
  for (const domain of whitelist) {
    if (domain.trim().toLowerCase() === normalizedHost) {
      return true;
    }
  }
  return false;
}

/**
 * Canonicalize a localStorage key-value map by sorting keys alphabetically
 * and producing both a sorted record and a deterministic JSON string.
 */
export function canonicalizeLocalStorage(entries: Record<string, string>): {
  data: Record<string, string>;
  serialized: string;
} {
  const keys = Object.keys(entries).sort();
  const pairs: Array<[string, string]> = [];
  for (const key of keys) {
    const val = entries[key];
    if (typeof val === 'string') {
      pairs.push([key, val]);
    }
  }
  return {
    data: Object.fromEntries(pairs),
    serialized: JSON.stringify(pairs),
  };
}

/**
 * Merge newly collected localStorage data with the previously cached entry.
 * If the canonicalized JSON is identical to the previous snapshot, preserves
 * the previous `updated_at` timestamp.
 */
export function mergeCollectedLocalStorage(
  prev: LocalStorageCacheEntry | undefined,
  rawData: Record<string, string>,
  now: number = Date.now(),
): LocalStorageCacheEntry {
  const { data, serialized } = canonicalizeLocalStorage(rawData);
  if (prev && prev.serialized === serialized) {
    return prev;
  }
  return {
    updated_at: now,
    serialized,
    data,
  };
}

/**
 * Filter cached localStorage entries strictly to whitelisted domains (exact match).
 */
export function collectWhitelistedLocalStorage(
  whitelist: string[],
  cache: Record<string, LocalStorageCacheEntry>,
): Record<string, LocalStorageSiteData> {
  const normalizedDomains = normalizeLocalStorageDomains(whitelist).sort();
  const out: Record<string, LocalStorageSiteData> = {};
  for (const domain of normalizedDomains) {
    const entry = Object.prototype.hasOwnProperty.call(cache, domain) ? cache[domain] : undefined;
    if (!entry) continue;
    const { data } = canonicalizeLocalStorage(entry.data ?? {});
    out[domain] = {
      updated_at: entry.updated_at,
      data,
    };
  }
  return out;
}

/**
 * Compute a deterministic SHA-256 hash over whitelisted localStorage data
 * (including each site's `updated_at` and canonicalized key-value pairs).
 */
export function hashLocalStorageMap(localStorageMap: Record<string, LocalStorageSiteData>): string {
  const domains = Object.keys(localStorageMap).sort();
  const canonical = domains.map((domain) => {
    const site = localStorageMap[domain]!;
    const { serialized } = canonicalizeLocalStorage(site.data ?? {});
    return [domain, site.updated_at, serialized];
  });
  return bytesToHex(sha256(new TextEncoder().encode(JSON.stringify(canonical))));
}

/**
 * Collect whitelisted localStorage data from `browser.storage.local` for upload.
 */
export async function collectLocalStorageForUpload(
  whitelist: string[],
): Promise<Record<string, LocalStorageSiteData>> {
  const normalized = normalizeLocalStorageDomains(whitelist);
  if (normalized.length === 0) return {};
  const { getLocalState } = await import('./storage');
  const local = await getLocalState();
  return collectWhitelistedLocalStorage(normalized, local.local_storage_cache ?? {});
}

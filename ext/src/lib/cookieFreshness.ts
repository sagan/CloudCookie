import type { CachedSlotEntry } from './cache';
import { filterDomainsForMode } from './domains';
import type { ListSlotEntry, SlotDataPayload, SlotMetaEntry } from './types';

export type DomainFilterMode = 'base_domain' | 'domain' | 'all';

const CDN_COOKIE_EXACT_NAMES = new Set([
  'cf_clearance',
  '__cf_bm',
  '_cfuvid',
  'cf_ob_info',
  'cf_use_ob',
  '__cfruid',
  '__cflb',
  '_cf_chl_rc_i',
  '_cf_chl_rc_ni',
  'cf_chl_2',
  'cf_chl_prog',
  'ak_bmsc',
  'bm_sz',
  '_abck',
]);

export function isCdnCookieName(name: string): boolean {
  const lower = name.trim().toLowerCase();
  return CDN_COOKIE_EXACT_NAMES.has(lower) || lower.startsWith('cf_chl_');
}

export interface SiteCookieFreshnessScore {
  hasNonCdn: boolean;
  nonCdnMaxExp: number;
  cdnMaxExp: number;
  slotUpdatedAt: number;
}

export function hasLocalStorageForSite(
  payload: SlotDataPayload | undefined | null,
  mode: Exclude<DomainFilterMode, 'all'>,
  activeHostname: string | null,
): boolean {
  if (!payload?.local_storage || !activeHostname) return false;
  return filterDomainsForMode(Object.keys(payload.local_storage), mode, activeHostname).length > 0;
}

/**
 * Compute freshness score for a slot's cookies matching the current website
 * in `base_domain` or `domain` mode. Returns `null` if the slot has no
 * cookies for the current website.
 */
export function getSiteCookieFreshnessScore(
  payload: SlotDataPayload | undefined | null,
  mode: Exclude<DomainFilterMode, 'all'>,
  activeHostname: string | null,
): SiteCookieFreshnessScore | null {
  if (!payload?.cookies || !activeHostname) return null;
  const matchedDomains = filterDomainsForMode(Object.keys(payload.cookies), mode, activeHostname);
  if (matchedDomains.length === 0) return null;

  let hasAnyCookie = false;
  let hasNonCdn = false;
  let nonCdnMaxExp = -Infinity;
  let cdnMaxExp = -Infinity;

  for (const domain of matchedDomains) {
    const cookies = payload.cookies[domain];
    if (!Array.isArray(cookies)) continue;
    for (const cookie of cookies) {
      hasAnyCookie = true;
      const exp =
        typeof cookie.expirationDate === 'number' && Number.isFinite(cookie.expirationDate)
          ? cookie.expirationDate
          : 0;
      if (isCdnCookieName(cookie.name)) {
        if (exp > cdnMaxExp) cdnMaxExp = exp;
      } else {
        hasNonCdn = true;
        if (exp > nonCdnMaxExp) nonCdnMaxExp = exp;
      }
    }
  }

  if (!hasAnyCookie) return null;

  return {
    hasNonCdn,
    nonCdnMaxExp,
    cdnMaxExp,
    slotUpdatedAt: typeof payload.updated_at === 'number' ? payload.updated_at : 0,
  };
}

/**
 * Compare two freshness scores descending (positive if `b` is fresher than `a`,
 * negative if `a` is fresher than `b`).
 */
export function compareSiteCookieFreshnessDesc(
  a: SiteCookieFreshnessScore,
  b: SiteCookieFreshnessScore,
): number {
  if (a.hasNonCdn !== b.hasNonCdn) {
    return a.hasNonCdn ? -1 : 1;
  }
  if (a.nonCdnMaxExp !== b.nonCdnMaxExp) {
    return b.nonCdnMaxExp - a.nonCdnMaxExp;
  }
  if (a.cdnMaxExp !== b.cdnMaxExp) {
    return b.cdnMaxExp - a.cdnMaxExp;
  }
  return b.slotUpdatedAt - a.slotUpdatedAt;
}

export interface ImportTabSlotSelection {
  displayedSlots: SlotMetaEntry[];
  latestSlotId: number | null;
}

export function selectSlotsForImportTab(params: {
  visibleSlots: SlotMetaEntry[];
  cachedSlots: Record<string, CachedSlotEntry>;
  serverSlots: Map<number, ListSlotEntry>;
  currentSlot: number;
  mode: DomainFilterMode;
  activeHostname: string | null;
  selfPayload?: SlotDataPayload | null;
  selfDomains?: string[] | null;
}): ImportTabSlotSelection {
  const {
    visibleSlots,
    cachedSlots,
    serverSlots,
    currentSlot,
    mode,
    activeHostname,
    selfPayload,
    selfDomains,
  } = params;

  if (mode === 'all') {
    const otherWithData = visibleSlots.filter(
      (s) =>
        s.slot !== currentSlot &&
        (serverSlots.has(s.slot) || Boolean(cachedSlots[String(s.slot)])),
    );
    const sorted = [...otherWithData].sort((a, b) => {
      const payloadA = cachedSlots[String(a.slot)]?.data as SlotDataPayload | undefined;
      const payloadB = cachedSlots[String(b.slot)]?.data as SlotDataPayload | undefined;
      const tA =
        (typeof payloadA?.updated_at === 'number' ? payloadA.updated_at : 0) ||
        Date.parse(serverSlots.get(a.slot)?.updated_at ?? '') ||
        0;
      const tB =
        (typeof payloadB?.updated_at === 'number' ? payloadB.updated_at : 0) ||
        Date.parse(serverSlots.get(b.slot)?.updated_at ?? '') ||
        0;
      return tB - tA;
    });
    return {
      displayedSlots: visibleSlots,
      latestSlotId: sorted[0]?.slot ?? null,
    };
  }

  const displayedSlots: SlotMetaEntry[] = [];
  const nonSelfScored: Array<{ entry: SlotMetaEntry; score: SiteCookieFreshnessScore }> = [];

  for (const entry of visibleSlots) {
    if (entry.slot === currentSlot) {
      let selfMatches = false;
      if (selfPayload) {
        selfMatches =
          getSiteCookieFreshnessScore(selfPayload, mode, activeHostname) !== null ||
          hasLocalStorageForSite(selfPayload, mode, activeHostname);
      } else if (selfDomains && activeHostname) {
        selfMatches = filterDomainsForMode(selfDomains, mode, activeHostname).length > 0;
      }
      if (selfMatches) {
        displayedSlots.push(entry);
      }
      continue;
    }

    const payload = cachedSlots[String(entry.slot)]?.data as SlotDataPayload | undefined;
    const score = getSiteCookieFreshnessScore(payload, mode, activeHostname);
    if (score) {
      displayedSlots.push(entry);
      nonSelfScored.push({ entry, score });
    } else if (hasLocalStorageForSite(payload, mode, activeHostname)) {
      displayedSlots.push(entry);
      nonSelfScored.push({
        entry,
        score: {
          hasNonCdn: false,
          nonCdnMaxExp: -Infinity,
          cdnMaxExp: -Infinity,
          slotUpdatedAt: typeof payload?.updated_at === 'number' ? payload.updated_at : 0,
        },
      });
    }
  }

  nonSelfScored.sort((a, b) => compareSiteCookieFreshnessDesc(a.score, b.score));

  return {
    displayedSlots,
    latestSlotId: nonSelfScored[0]?.entry.slot ?? null,
  };
}

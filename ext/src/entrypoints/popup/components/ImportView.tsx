import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import browser from 'webextension-polyfill';
import { ApiError, CloudCookieClient } from '../../../lib/api';
import type { CachedSlotEntry } from '../../../lib/cache';
import {
  COOKIE_EXPORT_FORMATS,
  collectCookiesForDomains,
  formatCookiesForExport,
  type CookieExportFormat,
} from '../../../lib/cookieExport';
import { collectLocalCookies, importCookies } from '../../../lib/cookies';
import { collectLocalStorageForUpload } from '../../../lib/localStorageSync';
import { selectSlotsForImportTab } from '../../../lib/cookieFreshness';
import { extractHostnameFromUrl, filterDomainsForMode, getBaseDomain } from '../../../lib/domains';
import type { ListSlotEntry, Slot0Payload, SlotDataPayload } from '../../../lib/types';
import { CopyCookieButton } from './CopyCookieButton';

type ImportMode = 'base_domain' | 'domain' | 'all';

interface ImportViewProps {
  client: CloudCookieClient;
  meta: Slot0Payload;
  serverSlots: Map<number, ListSlotEntry>;
  cachedSlots: Record<string, CachedSlotEntry>;
  currentSlot: number;
  activeHostname: string | null;
  blacklistDomains?: string[];
  onRevalidateSlot: (slot: number) => Promise<CachedSlotEntry | null>;
}

async function copyTextToClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fallback below for environments where Clipboard API is restricted
    }
  }

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  textarea.style.position = 'fixed';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);
  textarea.select();
  const ok = document.execCommand('copy');
  document.body.removeChild(textarea);
  if (!ok) {
    throw new Error('Failed to copy to clipboard');
  }
}

const EMPTY_BLACKLIST: string[] = [];

export const ImportView: React.FC<ImportViewProps> = ({
  meta,
  serverSlots,
  cachedSlots,
  currentSlot,
  activeHostname,
  blacklistDomains = EMPTY_BLACKLIST,
  onRevalidateSlot,
}) => {
  const [mode, setMode] = useState<ImportMode>('base_domain');
  const [selectedSlot, setSelectedSlot] = useState<number | null>(null);
  const [selfSlotData, setSelfSlotData] = useState<SlotDataPayload | null>(null);
  const [localCookieDomains, setLocalCookieDomains] = useState<string[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [importing, setImporting] = useState(false);
  const [search, setSearch] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [actionResult, setActionResult] = useState<string | null>(null);
  const [openCopyMenuId, setOpenCopyMenuId] = useState<string | null>(null);
  const loadSeqRef = useRef(0);
  const cachedSlotsRef = useRef(cachedSlots);
  cachedSlotsRef.current = cachedSlots;

  const visibleSlots = useMemo(
    () =>
      Object.values(meta.slots)
        .filter((s) => !s.deleted && s.type !== 'bookmarks' && s.slot !== meta.bookmarks_slot)
        .sort((a, b) => a.slot - b.slot),
    [meta],
  );

  const isSelfSlot = selectedSlot === currentSlot;

  const slotData: SlotDataPayload | null = useMemo(() => {
    if (selectedSlot === null) return null;
    if (selectedSlot === currentSlot) return selfSlotData;
    const cached = cachedSlots[String(selectedSlot)];
    return cached ? (cached.data as SlotDataPayload) : null;
  }, [selectedSlot, currentSlot, selfSlotData, cachedSlots]);

  const baseDomain = useMemo(
    () => (activeHostname ? getBaseDomain(activeHostname) : null),
    [activeHostname],
  );

  const buildSelfSlotPayload = useCallback(async (): Promise<SlotDataPayload> => {
    const localStorageDomains = meta.local_storage_domains ?? [];
    const [cookieRes, localStorageData] = await Promise.all([
      collectLocalCookies(blacklistDomains),
      localStorageDomains.length > 0
        ? collectLocalStorageForUpload(localStorageDomains).catch(() => ({}))
        : Promise.resolve({}),
    ]);
    const selfEntry = meta.slots[String(currentSlot)];
    return {
      schema_version: 1,
      type: 'cookies',
      slot: currentSlot,
      instance_name: selfEntry?.name ?? `Slot ${currentSlot}`,
      updated_at: Date.now(),
      cookie_count: cookieRes.cookieCount,
      domain_count: cookieRes.domainCount,
      cookies: cookieRes.cookies,
      ...(Object.keys(localStorageData).length > 0 ? { local_storage: localStorageData } : {}),
    };
  }, [blacklistDomains, currentSlot, meta]);

  const loadSlot = useCallback(
    async (slot: number) => {
      const seq = ++loadSeqRef.current;
      setSelectedSlot(slot);
      setError(null);
      setActionResult(null);
      setOpenCopyMenuId(null);

      // Self slot always reads live local browser cookies and never downloads from server.
      if (slot === currentSlot) {
        setLoading(false);
        try {
          const payload = await buildSelfSlotPayload();
          if (seq !== loadSeqRef.current) return;
          setSelfSlotData(payload);
          setLocalCookieDomains(
            Array.from(
              new Set([
                ...Object.keys(payload.cookies),
                ...Object.keys(payload.local_storage ?? {}),
              ]),
            ),
          );
        } catch (err) {
          if (seq !== loadSeqRef.current) return;
          setSelfSlotData(null);
          setError(err instanceof Error ? err.message : String(err));
        }
        return;
      }

      const hasCached = Boolean(cachedSlotsRef.current[String(slot)]);
      setLoading(!hasCached);

      try {
        const entry = await onRevalidateSlot(slot);
        if (seq !== loadSeqRef.current) return;
        if (!entry) {
          setError('This slot has not uploaded any cookies yet.');
        }
      } catch (err) {
        if (seq !== loadSeqRef.current) return;
        if (err instanceof ApiError && err.code === 'no_data') {
          setError('This slot has not uploaded any cookies yet.');
        } else if (!hasCached) {
          setError(err instanceof Error ? err.message : String(err));
        }
      } finally {
        if (seq === loadSeqRef.current) {
          setLoading(false);
        }
      }
    },
    [currentSlot, buildSelfSlotPayload, onRevalidateSlot],
  );

  useEffect(() => {
    let cancelled = false;
    void buildSelfSlotPayload()
      .then((payload) => {
        if (!cancelled) {
          setSelfSlotData(payload);
          setLocalCookieDomains(
            Array.from(
              new Set([
                ...Object.keys(payload.cookies),
                ...Object.keys(payload.local_storage ?? {}),
              ]),
            ),
          );
        }
      })
      .catch(() => {
        if (!cancelled) {
          setLocalCookieDomains([]);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [buildSelfSlotPayload]);

  const { displayedSlots, latestSlotId } = useMemo(
    () =>
      selectSlotsForImportTab({
        visibleSlots,
        cachedSlots,
        serverSlots,
        currentSlot,
        mode,
        activeHostname,
        selfPayload: selfSlotData,
        selfDomains: localCookieDomains,
      }),
    [
      visibleSlots,
      cachedSlots,
      serverSlots,
      currentSlot,
      mode,
      activeHostname,
      selfSlotData,
      localCookieDomains,
    ],
  );

  const lastAutoModeRef = useRef<ImportMode | null>(null);

  // Auto-select the best ("latest") source slot when opening or switching tabs
  useEffect(() => {
    if (displayedSlots.length === 0) {
      lastAutoModeRef.current = mode;
      setSelectedSlot(null);
      setSelfSlotData(null);
      setError(null);
      return;
    }
    const modeChanged = lastAutoModeRef.current !== mode;
    const stillValid =
      selectedSlot !== null && displayedSlots.some((s) => s.slot === selectedSlot);

    if (modeChanged || !stillValid) {
      lastAutoModeRef.current = mode;
      const preferredSlot = latestSlotId ?? displayedSlots[0]?.slot ?? null;
      if (preferredSlot !== null && preferredSlot !== selectedSlot) {
        void loadSlot(preferredSlot);
      } else if (preferredSlot !== null && modeChanged) {
        void loadSlot(preferredSlot);
      }
    }
  }, [displayedSlots, latestSlotId, mode, selectedSlot, loadSlot]);

  const modeDomainKeys = useMemo(() => {
    if (!slotData) return [];
    const cookieKeys = slotData.cookies ? Object.keys(slotData.cookies) : [];
    const lsKeys = slotData.local_storage ? Object.keys(slotData.local_storage) : [];
    const allKeys = Array.from(new Set([...cookieKeys, ...lsKeys]));
    return filterDomainsForMode(allKeys, mode, activeHostname);
  }, [slotData, mode, activeHostname]);

  const filteredDomains = useMemo(() => {
    if (!slotData) return [];
    const q = mode === 'all' ? search.trim().toLowerCase() : '';
    const lsMap = slotData.local_storage;
    return modeDomainKeys
      .filter((domain) => !q || domain.toLowerCase().includes(q))
      .map((domain) => {
        const cookies = slotData.cookies?.[domain] || [];
        const localStorageEntry =
          lsMap && Object.prototype.hasOwnProperty.call(lsMap, domain) ? lsMap[domain] ?? null : null;
        return [domain, cookies, localStorageEntry] as const;
      });
  }, [slotData, modeDomainKeys, mode, search]);

  const matchedCookieCount = useMemo(
    () => filteredDomains.reduce((sum, [, cookies]) => sum + cookies.length, 0),
    [filteredDomains],
  );

  const matchedCookieDomainCount = useMemo(
    () => filteredDomains.filter(([, cookies]) => cookies.length > 0).length,
    [filteredDomains],
  );

  const activeSiteLocalStorage = useMemo(() => {
    if (mode === 'all' || !activeHostname || !slotData?.local_storage) return null;
    const map = slotData.local_storage;
    return Object.prototype.hasOwnProperty.call(map, activeHostname) ? map[activeHostname] ?? null : null;
  }, [mode, activeHostname, slotData]);

  const activeLocalStorageCount = activeSiteLocalStorage
    ? Object.keys(activeSiteLocalStorage.data).length
    : 0;

  const handleImportDomains = async (domains?: string[]) => {
    if (!slotData?.cookies || isSelfSlot) return;
    setImporting(true);
    setActionResult(null);
    setError(null);
    try {
      const res = await importCookies(slotData.cookies, domains);
      const scope =
        domains && domains.length <= 3
          ? domains.join(', ')
          : domains
            ? `${domains.length} domains`
            : 'all websites';
      setActionResult(
        `Imported ${res.imported} cookie(s) for ${scope}${res.failed > 0 ? ` (${res.failed} failed)` : ''}.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setImporting(false);
    }
  };

  const importActiveTabLocalStorage = async (data: Record<string, string>): Promise<number> => {
    const tabs = await browser.tabs.query({ active: true, currentWindow: true });
    const tab = tabs[0];
    if (!tab?.id || extractHostnameFromUrl(tab.url) !== activeHostname) {
      throw new Error('Active tab changed; open the target site tab to import localStorage.');
    }
    const res = (await browser.tabs.sendMessage(tab.id, {
      type: 'IMPORT_LOCAL_STORAGE',
      data,
    })) as { ok?: boolean; count?: number; error?: string } | undefined;
    if (!res?.ok) {
      throw new Error(
        res?.error || 'Failed to write localStorage to active tab (try reloading the page first).',
      );
    }
    return res.count ?? Object.keys(data).length;
  };

  const handleImportFilteredSite = async () => {
    if (!slotData || isSelfSlot) return;
    setImporting(true);
    setActionResult(null);
    setError(null);
    try {
      const parts: string[] = [];
      if (matchedCookieCount > 0 && slotData.cookies) {
        const res = await importCookies(slotData.cookies, modeDomainKeys);
        parts.push(
          `${res.imported} cookie(s)${res.failed > 0 ? ` (${res.failed} failed)` : ''}`,
        );
      }

      let lsError: string | null = null;
      if (activeSiteLocalStorage) {
        try {
          const lsCount = await importActiveTabLocalStorage(activeSiteLocalStorage.data);
          parts.push(`${lsCount} localStorage item(s)`);
        } catch (err) {
          lsError = err instanceof Error ? err.message : String(err);
        }
      }

      if (parts.length > 0) {
        setActionResult(`Imported ${parts.join(' and ')} for ${targetLabel || activeHostname}.`);
      }
      if (lsError) {
        setError(`localStorage import failed: ${lsError}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setImporting(false);
    }
  };

  const handleCopyLocalStorage = async (domain: string, data: Record<string, string>) => {
    setActionResult(null);
    setError(null);
    try {
      const json = JSON.stringify(data, null, 2);
      await copyTextToClipboard(json);
      const count = Object.keys(data).length;
      setActionResult(
        `Copied ${count} localStorage item${count === 1 ? '' : 's'} for ${domain} to clipboard.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleImportDomainRow = async (
    domain: string,
    hasCookies: boolean,
    localStorageData?: Record<string, string> | null,
  ) => {
    if (isSelfSlot) return;
    if (hasCookies) {
      await handleImportDomains([domain]);
      return;
    }
    if (localStorageData && domain === activeHostname) {
      setImporting(true);
      setActionResult(null);
      setError(null);
      try {
        const lsCount = await importActiveTabLocalStorage(localStorageData);
        setActionResult(`Imported ${lsCount} localStorage item(s) for ${domain}.`);
      } catch (err) {
        setError(`localStorage import failed: ${err instanceof Error ? err.message : String(err)}`);
      } finally {
        setImporting(false);
      }
    }
  };

  const handleCopyDomains = async (format: CookieExportFormat, domains?: string[]) => {
    if (!slotData?.cookies) return;
    setActionResult(null);
    setError(null);
    try {
      const cookies = collectCookiesForDomains(slotData.cookies, domains);
      const formatted = formatCookiesForExport(cookies, format);
      await copyTextToClipboard(formatted);
      const formatLabel = COOKIE_EXPORT_FORMATS.find((f) => f.id === format)?.label ?? format;
      setActionResult(
        `Copied ${cookies.length} cookie${cookies.length === 1 ? '' : 's'} as ${formatLabel} to clipboard.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const targetLabel =
    mode === 'base_domain' ? baseDomain : mode === 'domain' ? activeHostname : null;

  return (
    <div className="space-y-3">
      {/* Mode Switcher (Tab Bar on top) */}
      {visibleSlots.length > 0 && (
        <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-slate-200/80 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 text-xs font-medium">
          <button
            type="button"
            onClick={() => {
              setMode('base_domain');
              setOpenCopyMenuId(null);
            }}
            className={`py-1.5 px-2 rounded-md transition-colors ${
              mode === 'base_domain'
                ? 'bg-white dark:bg-slate-700 text-blue-600 dark:text-blue-300 shadow-sm font-semibold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Base Domain
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('domain');
              setOpenCopyMenuId(null);
            }}
            className={`py-1.5 px-2 rounded-md transition-colors ${
              mode === 'domain'
                ? 'bg-white dark:bg-slate-700 text-blue-600 dark:text-blue-300 shadow-sm font-semibold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            Domain
          </button>
          <button
            type="button"
            onClick={() => {
              setMode('all');
              setOpenCopyMenuId(null);
            }}
            className={`py-1.5 px-2 rounded-md transition-colors ${
              mode === 'all'
                ? 'bg-white dark:bg-slate-700 text-blue-600 dark:text-blue-300 shadow-sm font-semibold'
                : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200'
            }`}
          >
            All
          </button>
        </div>
      )}

      {/* Slot Bar below Tab Bar */}
      {visibleSlots.length === 0 ? (
        <div className="p-4 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 text-center text-xs text-slate-500 dark:text-slate-400">
          No browser slots found.
        </div>
      ) : displayedSlots.length === 0 ? (
        <div className="p-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 text-center text-xs text-slate-500 dark:text-slate-400">
          {!activeHostname
            ? 'Open an http(s) page to see slots with cookies or localStorage for this site, or switch to All.'
            : `No other slots have cookies or localStorage for ${targetLabel} yet.`}
        </div>
      ) : (
        <div className="flex flex-wrap gap-1.5">
          {displayedSlots.map((s) => {
            const active = selectedSlot === s.slot;
            const isSelf = s.slot === currentSlot;
            const hasData = isSelf || serverSlots.has(s.slot) || Boolean(cachedSlots[String(s.slot)]);
            const isLatest = s.slot === latestSlotId;
            return (
              <button
                key={s.slot}
                type="button"
                onClick={() => void loadSlot(s.slot)}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
                  active
                    ? 'bg-blue-600 text-white border-blue-600'
                    : 'bg-white dark:bg-slate-800 border-slate-300 dark:border-slate-600 hover:border-blue-400'
                } ${!hasData ? 'opacity-60' : ''}`}
              >
                <span>
                  #{s.slot} {s.name}
                </span>
                {isLatest && (
                  <span
                    className={`px-1 py-0.5 text-[10px] leading-none rounded font-semibold ${
                      active
                        ? 'bg-emerald-400/30 text-white'
                        : 'bg-emerald-100 dark:bg-emerald-900/60 text-emerald-700 dark:text-emerald-300'
                    }`}
                  >
                    latest
                  </span>
                )}
                {isSelf && (
                  <span
                    className={`px-1 py-0.5 text-[10px] leading-none rounded font-semibold ${
                      active
                        ? 'bg-blue-500 text-white'
                        : 'bg-slate-200 dark:bg-slate-700 text-slate-600 dark:text-slate-300'
                    }`}
                  >
                    self
                  </span>
                )}
              </button>
            );
          })}
        </div>
      )}

      {loading && (
        <div className="py-6 text-center text-xs text-slate-500 dark:text-slate-400">
          Fetching &amp; decrypting cookies...
        </div>
      )}

      {error && (
        <div className="p-2.5 rounded-lg bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-800 text-xs text-red-700 dark:text-red-200">
          {error}
        </div>
      )}

      {actionResult && (
        <div className="p-2.5 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800 text-xs text-emerald-800 dark:text-emerald-200 font-medium">
          {actionResult}
        </div>
      )}

      {slotData && !loading && (
        <div className="space-y-2.5">
          {mode !== 'all' ? (
            <>
              <div className="p-3 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <div className="text-xs font-semibold truncate">
                      {targetLabel ? (
                        <>
                          {mode === 'base_domain' ? 'Base: ' : 'Exact: '}
                          <span className="font-mono text-blue-600 dark:text-blue-400">
                            {targetLabel}
                          </span>
                        </>
                      ) : (
                        'No active website tab'
                      )}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">
                      {targetLabel
                        ? `${matchedCookieCount} cookie${matchedCookieCount === 1 ? '' : 's'} across ${matchedCookieDomainCount} domain${matchedCookieDomainCount === 1 ? '' : 's'}${activeSiteLocalStorage ? ` · ${activeLocalStorageCount} localStorage item${activeLocalStorageCount === 1 ? '' : 's'}` : ''}`
                        : 'Open a website tab or switch to All mode'}
                    </div>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {!isSelfSlot && (
                      <button
                        type="button"
                        disabled={importing || (matchedCookieCount === 0 && !activeSiteLocalStorage)}
                        onClick={() => void handleImportFilteredSite()}
                        className="shrink-0 px-3 py-1.5 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-50"
                      >
                        {importing
                          ? 'Importing...'
                          : `Import${matchedCookieCount > 0 ? ` (${matchedCookieCount})` : ''}`}
                      </button>
                    )}
                    <CopyCookieButton
                      menuId="summary-filtered"
                      openMenuId={openCopyMenuId}
                      onToggleMenu={setOpenCopyMenuId}
                      hasCookies={matchedCookieCount > 0}
                      disabled={matchedCookieCount === 0 && !activeSiteLocalStorage}
                      variant="primary"
                      onSelectFormat={(format) => void handleCopyDomains(format, modeDomainKeys)}
                      onCopyLocalStorage={
                        activeSiteLocalStorage && activeHostname
                          ? () => void handleCopyLocalStorage(activeHostname, activeSiteLocalStorage.data)
                          : undefined
                      }
                    />
                  </div>
                </div>
                <div className="text-[10px] text-slate-500 dark:text-slate-400">
                  {isSelfSlot ? 'Live' : 'Snapshot'}: {new Date(slotData.updated_at).toLocaleString()}
                </div>
              </div>

              {filteredDomains.length === 0 ? (
                <div className="p-4 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 text-center text-xs text-slate-500 dark:text-slate-400 space-y-2">
                  <p>
                    {targetLabel
                      ? `No cookies matching ${targetLabel} in this slot.`
                      : 'Current tab does not have an HTTP/HTTPS domain.'}
                  </p>
                  <button
                    type="button"
                    onClick={() => setMode('all')}
                    className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
                  >
                    Switch to All mode
                  </button>
                </div>
              ) : (
                <div className="max-h-48 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-800">
                  {filteredDomains.map(([domain, cookies, localStorageEntry]) => {
                    const rawDomains = Array.from(new Set(cookies.map((c) => c.domain))).join(', ');
                    const lsCount = localStorageEntry
                      ? Object.keys(localStorageEntry.data).length
                      : 0;
                    const canImportRow =
                      cookies.length > 0 || (Boolean(localStorageEntry) && domain === activeHostname);
                    return (
                      <div key={domain} className="flex items-center justify-between px-3 py-2 gap-2">
                        <div className="min-w-0">
                          <div className="text-xs font-medium truncate">{domain}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate">
                            {cookies.length > 0
                              ? `${cookies.length} cookie${cookies.length === 1 ? '' : 's'} (${rawDomains})${localStorageEntry ? ` · ${lsCount} localStorage item${lsCount === 1 ? '' : 's'}` : ''}`
                              : `${lsCount} localStorage item${lsCount === 1 ? '' : 's'}`}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {!isSelfSlot && (
                            <button
                              type="button"
                              disabled={importing || !canImportRow}
                              onClick={() =>
                                void handleImportDomainRow(
                                  domain,
                                  cookies.length > 0,
                                  localStorageEntry?.data,
                                )
                              }
                              className="shrink-0 px-2.5 py-1 text-xs font-medium rounded bg-slate-200 hover:bg-blue-600 hover:text-white dark:bg-slate-700 dark:hover:bg-blue-600 transition-colors disabled:opacity-60"
                            >
                              Import
                            </button>
                          )}
                          <CopyCookieButton
                            menuId={`domain:${domain}`}
                            openMenuId={openCopyMenuId}
                            onToggleMenu={setOpenCopyMenuId}
                            hasCookies={cookies.length > 0}
                            disabled={cookies.length === 0 && !localStorageEntry}
                            onSelectFormat={(format) => void handleCopyDomains(format, [domain])}
                            onCopyLocalStorage={
                              localStorageEntry
                                ? () => void handleCopyLocalStorage(domain, localStorageEntry.data)
                                : undefined
                            }
                          />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </>
          ) : (
            <>
              <div className="flex items-center justify-between gap-2 p-2.5 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700">
                <div className="text-xs min-w-0">
                  <div className="font-semibold">
                    {slotData.cookie_count} cookies · {slotData.domain_count} websites
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {isSelfSlot ? 'Live' : 'Snapshot'}: {new Date(slotData.updated_at).toLocaleString()}
                  </div>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  {!isSelfSlot && (
                    <button
                      type="button"
                      disabled={importing || slotData.cookie_count === 0}
                      onClick={() => void handleImportDomains(undefined)}
                      className="px-3 py-1.5 text-xs font-semibold rounded-md bg-blue-600 hover:bg-blue-700 text-white disabled:opacity-60"
                    >
                      {importing ? 'Importing...' : 'Import All'}
                    </button>
                  )}
                  <CopyCookieButton
                    menuId="summary-all"
                    openMenuId={openCopyMenuId}
                    onToggleMenu={setOpenCopyMenuId}
                    disabled={slotData.cookie_count === 0}
                    variant="primary"
                    onSelectFormat={(format) => void handleCopyDomains(format, undefined)}
                  />
                </div>
              </div>

              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter website domain (e.g. github.com)..."
                className="w-full px-3 py-1.5 text-xs rounded-lg border border-slate-300 dark:border-slate-600 bg-white dark:bg-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-500"
              />

              <div className="max-h-52 overflow-y-auto divide-y divide-slate-200 dark:divide-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-800">
                {filteredDomains.length === 0 ? (
                  <div className="p-3 text-center text-xs text-slate-500">No matching domains</div>
                ) : (
                  filteredDomains.map(([domain, cookies, localStorageEntry]) => {
                    const lsCount = localStorageEntry
                      ? Object.keys(localStorageEntry.data).length
                      : 0;
                    const canImportRow =
                      cookies.length > 0 || (Boolean(localStorageEntry) && domain === activeHostname);
                    return (
                      <div key={domain} className="flex items-center justify-between px-3 py-2 gap-2">
                        <div className="min-w-0">
                          <div className="text-xs font-medium truncate">{domain}</div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {cookies.length > 0
                              ? `${cookies.length} cookie${cookies.length === 1 ? '' : 's'}${localStorageEntry ? ` · ${lsCount} localStorage item${lsCount === 1 ? '' : 's'}` : ''}`
                              : `${lsCount} localStorage item${lsCount === 1 ? '' : 's'}`}
                          </div>
                        </div>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {!isSelfSlot && (
                            <button
                              type="button"
                              disabled={importing || !canImportRow}
                              onClick={() =>
                                void handleImportDomainRow(
                                  domain,
                                  cookies.length > 0,
                                  localStorageEntry?.data,
                                )
                              }
                              className="shrink-0 px-2.5 py-1 text-xs font-medium rounded bg-slate-200 hover:bg-blue-600 hover:text-white dark:bg-slate-700 dark:hover:bg-blue-600 transition-colors disabled:opacity-60"
                            >
                              Import
                            </button>
                          )}
                          <CopyCookieButton
                            menuId={`all-domain:${domain}`}
                            openMenuId={openCopyMenuId}
                            onToggleMenu={setOpenCopyMenuId}
                            hasCookies={cookies.length > 0}
                            disabled={cookies.length === 0 && !localStorageEntry}
                            onSelectFormat={(format) => void handleCopyDomains(format, [domain])}
                            onCopyLocalStorage={
                              localStorageEntry
                                ? () => void handleCopyLocalStorage(domain, localStorageEntry.data)
                                : undefined
                            }
                          />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
};

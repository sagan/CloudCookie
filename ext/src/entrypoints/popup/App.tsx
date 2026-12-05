import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import browser from 'webextension-polyfill';
import { ApiError, CloudCookieClient, normalizeServerUrl } from '../../lib/api';
import {
  getScopedCache,
  makeCacheScopeKey,
  removeCachedSlot,
  revalidateAllSlots,
  revalidateSingleSlot,
  serverSlotsListToMap,
  updateScopedCacheMeta,
  type CachedSlotEntry,
  type CachedSlotPayload,
} from '../../lib/cache';
import { extractHostnameFromUrl } from '../../lib/domains';
import { isValidRootKey } from '../../lib/crypto';
import {
  createNewSlot,
  renameSlot,
  updateLocalStorageDomainsWithVersion,
} from '../../lib/slots';
import { recordSyncedSlot0Version } from '../../lib/slot0Sync';
import {
  clearBookmarksUploadState,
  clearSlotBinding,
  getLocalState,
  getSyncSettings,
  saveLocalState,
  saveSyncSettings,
} from '../../lib/storage';
import {
  DEFAULT_LOCAL_STATE,
  type DeleteAllResult,
  type ListSlotEntry,
  type LocalState,
  type Slot0Payload,
  type SoftDeleteResult,
  type SyncSettings,
  type UploadResult,
} from '../../lib/types';
import { BookmarksView } from './components/BookmarksView';
import { ImportView } from './components/ImportView';
import { SettingsView } from './components/SettingsView';
import { SetupConnectView } from './components/SetupConnectView';
import { SlotSelectView } from './components/SlotSelectView';

type Screen = 'loading' | 'setup' | 'slot_select' | 'main';
type MainTab = 'import' | 'bookmarks' | 'settings';
type AuthStatus = 'idle' | 'checking' | 'pending' | 'unauthorized' | 'revoked' | 'error';

const App: React.FC = () => {
  const [screen, setScreen] = useState<Screen>('loading');
  const [tab, setTab] = useState<MainTab>('import');

  const [syncSettings, setSyncSettings] = useState<SyncSettings>({ server_url: '', root_key: '' });
  const [localState, setLocalState] = useState<LocalState>(DEFAULT_LOCAL_STATE);

  const [authStatus, setAuthStatus] = useState<AuthStatus>('idle');
  const [authMessage, setAuthMessage] = useState<string | null>(null);

  const [meta, setMeta] = useState<Slot0Payload>({
    schema_version: 1,
    type: 'meta',
    updated_at: 0,
    slots: {},
  });
  const [serverSlots, setServerSlots] = useState<Map<number, ListSlotEntry>>(new Map());
  const [cachedSlots, setCachedSlots] = useState<Record<string, CachedSlotEntry>>({});
  const [revalidating, setRevalidating] = useState(false);
  const [forceRefreshing, setForceRefreshing] = useState(false);
  const [syncError, setSyncError] = useState<string | null>(null);
  const [lastRevalidatedAt, setLastRevalidatedAt] = useState<number | null>(null);
  const revalidateSeqRef = useRef(0);
  const [uploading, setUploading] = useState(false);
  const [uploadBanner, setUploadBanner] = useState<string | null>(null);
  const [activeHostname, setActiveHostname] = useState<string | null>(null);

  const client = useMemo(() => {
    if (!syncSettings.server_url || !isValidRootKey(syncSettings.root_key)) return null;
    try {
      return new CloudCookieClient(syncSettings.server_url, syncSettings.root_key);
    } catch {
      return null;
    }
  }, [syncSettings]);

  const handleAuthApiError = useCallback((err: unknown): boolean => {
    if (err instanceof ApiError) {
      if (err.code === 'client_pending_approval') {
        setAuthStatus('pending');
        setAuthMessage(err.message);
        setScreen('setup');
        return true;
      }
      if (err.code === 'client_unauthorized') {
        setAuthStatus('unauthorized');
        setAuthMessage(err.message);
        setScreen('setup');
        return true;
      }
      if (err.code === 'client_revoked') {
        setAuthStatus('revoked');
        setAuthMessage(err.message);
        setScreen('setup');
        return true;
      }
    }
    return false;
  }, []);

  const revalidateFromServer = useCallback(
    async (
      targetClient: CloudCookieClient,
      usingSlot: number | null,
      options: { force: boolean; throwOnError?: boolean },
    ) => {
      const seq = ++revalidateSeqRef.current;
      setRevalidating(true);
      if (options.force) {
        setForceRefreshing(true);
      }
      setSyncError(null);
      try {
        const res = await revalidateAllSlots(targetClient, {
          excludeSlot: usingSlot,
          force: options.force,
        });
        if (seq !== revalidateSeqRef.current) return;

        setMeta(res.meta);
        setServerSlots(res.serverSlots);
        setCachedSlots(res.cache.slots);
        setLastRevalidatedAt(res.cache.lastRevalidatedAt);
        setAuthStatus('idle');
        setAuthMessage(null);

        const syncedLocalStorageDomains = res.meta.local_storage_domains ?? [];
        await saveLocalState({ local_storage_domains: syncedLocalStorageDomains });
        await recordSyncedSlot0Version(targetClient.serverUrl, targetClient.clientId, res.slot0Version);
        setLocalState((prev) => ({
          ...prev,
          local_storage_domains: syncedLocalStorageDomains,
        }));

        if (usingSlot) {
          const currentMetaEntry = res.meta.slots[String(usingSlot)];
          if (!currentMetaEntry || currentMetaEntry.deleted) {
            await clearSlotBinding();
            setLocalState(await getLocalState());
            setScreen('slot_select');
          } else {
            const latestLocal = await getLocalState();
            const currentScope = makeCacheScopeKey(targetClient.serverUrl, targetClient.clientId);
            if (latestLocal.using_slot === usingSlot && !latestLocal.using_slot_scope) {
              await saveLocalState({ using_slot_scope: currentScope });
              setLocalState(await getLocalState());
            }
          }
        }
      } catch (err) {
        if (seq !== revalidateSeqRef.current) return;
        if (handleAuthApiError(err)) {
          if (options.throwOnError) throw err;
          return;
        }
        const msg = err instanceof Error ? err.message : String(err);
        setSyncError(msg);
        if (options.throwOnError) {
          throw err;
        }
      } finally {
        if (seq === revalidateSeqRef.current) {
          setRevalidating(false);
          if (options.force) {
            setForceRefreshing(false);
          }
        }
      }
    },
    [handleAuthApiError],
  );

  const connectAndFetchSlots = useCallback(
    async (url: string, key: string, currentUsingSlot: number | null) => {
      setAuthStatus('checking');
      setAuthMessage(null);
      setSyncError(null);
      try {
        const c = new CloudCookieClient(url, key);
        const prevSync = await getSyncSettings();
        let prevNormalizedUrl = '';
        try {
          prevNormalizedUrl = prevSync.server_url ? normalizeServerUrl(prevSync.server_url) : '';
        } catch {
          prevNormalizedUrl = prevSync.server_url;
        }
        const connectionChanged =
          (prevNormalizedUrl !== '' && prevNormalizedUrl !== c.serverUrl) ||
          (prevSync.root_key !== '' && prevSync.root_key !== key);

        let effectiveUsingSlot = currentUsingSlot;
        if (connectionChanged) {
          await browser.runtime.sendMessage({ type: 'INVALIDATE_UPLOADS' }).catch(() => {});
          await clearSlotBinding();
          await clearBookmarksUploadState();
          setLocalState(await getLocalState());
          setUploadBanner(null);
          effectiveUsingSlot = null;
        }

        await saveSyncSettings({ server_url: c.serverUrl, root_key: key });
        setSyncSettings({ server_url: c.serverUrl, root_key: key });

        const res = await revalidateAllSlots(c, {
          excludeSlot: effectiveUsingSlot,
          force: true,
        });

        setMeta(res.meta);
        setServerSlots(res.serverSlots);
        setCachedSlots(res.cache.slots);
        setLastRevalidatedAt(res.cache.lastRevalidatedAt);
        setAuthStatus('idle');

        const syncedLocalStorageDomains = res.meta.local_storage_domains ?? [];
        await saveLocalState({ local_storage_domains: syncedLocalStorageDomains });
        await recordSyncedSlot0Version(c.serverUrl, c.clientId, res.slot0Version);
        setLocalState(await getLocalState());

        const currentMetaEntry = effectiveUsingSlot
          ? res.meta.slots[String(effectiveUsingSlot)]
          : undefined;

        if (effectiveUsingSlot && currentMetaEntry && !currentMetaEntry.deleted) {
          setScreen('main');
        } else {
          if (effectiveUsingSlot && currentMetaEntry?.deleted) {
            await clearSlotBinding();
            setLocalState(await getLocalState());
          }
          setScreen('slot_select');
        }
      } catch (err) {
        if (err instanceof ApiError) {
          if (err.code === 'client_pending_approval') {
            setAuthStatus('pending');
          } else if (err.code === 'client_unauthorized') {
            setAuthStatus('unauthorized');
          } else if (err.code === 'client_revoked') {
            setAuthStatus('revoked');
          } else {
            setAuthStatus('error');
          }
          setAuthMessage(err.message);
        } else {
          setAuthStatus('error');
          setAuthMessage(err instanceof Error ? err.message : String(err));
        }
        setScreen('setup');
      }
    },
    [],
  );

  useEffect(() => {
    browser.tabs
      .query({ active: true, currentWindow: true })
      .then((tabs) => {
        setActiveHostname(extractHostnameFromUrl(tabs[0]?.url));
      })
      .catch(() => {
        setActiveHostname(null);
      });

    const init = async () => {
      const [sync, local] = await Promise.all([getSyncSettings(), getLocalState()]);
      setSyncSettings(sync);
      setLocalState(local);

      if (!sync.server_url || !isValidRootKey(sync.root_key)) {
        setScreen('setup');
        return;
      }

      let c: CloudCookieClient;
      try {
        c = new CloudCookieClient(sync.server_url, sync.root_key);
      } catch (err) {
        setAuthStatus('error');
        setAuthMessage(err instanceof Error ? err.message : String(err));
        setScreen('setup');
        return;
      }

      const currentScope = makeCacheScopeKey(c.serverUrl, c.clientId);
      let effectiveUsingSlot = local.using_slot;
      if (effectiveUsingSlot && local.using_slot_scope && local.using_slot_scope !== currentScope) {
        await browser.runtime.sendMessage({ type: 'INVALIDATE_UPLOADS' }).catch(() => {});
        await clearSlotBinding();
        await clearBookmarksUploadState();
        setLocalState(await getLocalState());
        effectiveUsingSlot = null;
      }

      const cached = await getScopedCache(c.serverUrl, c.clientId);
      if (cached.meta) {
        setMeta(cached.meta);
        setServerSlots(serverSlotsListToMap(cached.serverSlots));
        setCachedSlots(cached.slots);
        setLastRevalidatedAt(cached.lastRevalidatedAt);
      }

      const currentMetaEntry = effectiveUsingSlot
        ? cached.meta?.slots[String(effectiveUsingSlot)]
        : undefined;

      if (effectiveUsingSlot && (!cached.meta || (currentMetaEntry && !currentMetaEntry.deleted))) {
        setScreen('main');
      } else {
        if (effectiveUsingSlot && cached.meta && (!currentMetaEntry || currentMetaEntry.deleted)) {
          await clearSlotBinding();
          setLocalState(await getLocalState());
        }
        setScreen('slot_select');
      }

      // Stale-while-revalidate in the background without blocking initial UI
      void revalidateFromServer(c, effectiveUsingSlot, { force: false });
    };
    void init();
  }, [revalidateFromServer]);

  const forceRefreshAll = useCallback(async () => {
    if (!client) return;
    await revalidateFromServer(client, localState.using_slot, {
      force: true,
      throwOnError: true,
    });
  }, [client, localState.using_slot, revalidateFromServer]);

  const revalidateSingleSlotFromServer = useCallback(
    async <T extends CachedSlotPayload = CachedSlotPayload>(
      slot: number,
    ): Promise<CachedSlotEntry<T> | null> => {
      if (!client) return null;
      try {
        const res = await revalidateSingleSlot<T>(client, slot, {
          excludeSlot: localState.using_slot,
        });
        setCachedSlots(res.cache.slots);
        setSyncError(null);
        return res.entry;
      } catch (err) {
        if (handleAuthApiError(err)) return null;
        throw err;
      }
    },
    [client, localState.using_slot, handleAuthApiError],
  );

  const triggerUploadNow = async () => {
    setUploading(true);
    setUploadBanner(null);
    try {
      const res = (await browser.runtime.sendMessage({ type: 'UPLOAD_NOW' })) as UploadResult;
      const updatedLocal = await getLocalState();
      setLocalState(updatedLocal);
      if (res?.ok) {
        setUploadBanner(
          `Uploaded ${res.cookieCount ?? 0} cookies (${res.domainCount ?? 0} domains) · v${res.version ?? '?'}`,
        );
      } else {
        setUploadBanner(`Upload failed: ${res?.error || 'Unknown error'}`);
      }
    } catch (err) {
      setUploadBanner(`Upload failed: ${err instanceof Error ? err.message : String(err)}`);
    } finally {
      setUploading(false);
    }
  };

  const handleSelectSlot = async (slot: number, name: string) => {
    const srv = serverSlots.get(slot);
    const highestSeen = client ? await client.getHighestSeenVersion(slot) : 0;
    if (srv !== undefined && srv.version < highestSeen) {
      throw new ApiError(
        200,
        'rollback_detected',
        `Rollback detected for slot ${slot}: server listed version ${srv.version}, which is lower than locally recorded version ${highestSeen}.`,
      );
    }
    await browser.runtime.sendMessage({ type: 'INVALIDATE_UPLOADS' }).catch(() => {});
    await saveLocalState({
      using_slot: slot,
      using_slot_name: name,
      using_slot_scope: client ? makeCacheScopeKey(client.serverUrl, client.clientId) : null,
      last_slot_version: Math.max(srv?.version ?? 0, highestSeen),
      last_upload_hash: null,
      last_upload_at: null,
      last_upload_status: null,
      last_upload_error: null,
      last_cookie_count: null,
      last_domain_count: null,
    });
    if (client) {
      const nextCache = await removeCachedSlot(client.serverUrl, client.clientId, slot);
      setCachedSlots(nextCache.slots);
    }
    setLocalState(await getLocalState());
    setUploadBanner(null);
    setScreen('main');
    void triggerUploadNow();
  };

  const handleCreateSlot = async (name: string, customSlotId?: number) => {
    if (!client) return;
    await browser.runtime.sendMessage({ type: 'INVALIDATE_UPLOADS' }).catch(() => {});
    const res = await createNewSlot(client, name, customSlotId);
    setMeta(res.meta);
    const nextCache = await updateScopedCacheMeta(client.serverUrl, client.clientId, {
      meta: res.meta,
      excludeSlot: res.slot,
    });
    setCachedSlots(nextCache.slots);
    await saveLocalState({
      using_slot: res.slot,
      using_slot_name: name,
      using_slot_scope: makeCacheScopeKey(client.serverUrl, client.clientId),
      last_slot_version: 0,
      last_upload_hash: null,
      last_upload_at: null,
      last_upload_status: null,
      last_upload_error: null,
      last_cookie_count: null,
      last_domain_count: null,
    });
    setLocalState(await getLocalState());
    setUploadBanner(null);
    setScreen('main');
    void triggerUploadNow();
  };

  const handleSaveLocalSettings = async (patch: Partial<LocalState>) => {
    await saveLocalState(patch);
    setLocalState(await getLocalState());
    await browser.runtime.sendMessage({ type: 'RESCHEDULE_ALARM' });
  };

  const handleSaveLocalStorageDomains = async (domains: string[]) => {
    if (!client) return;
    const { meta: updatedMeta, slot0Version } = await updateLocalStorageDomainsWithVersion(
      client,
      domains,
    );
    setMeta(updatedMeta);
    await updateScopedCacheMeta(client.serverUrl, client.clientId, {
      meta: updatedMeta,
      slot0Version,
    });
    await saveLocalState({ local_storage_domains: updatedMeta.local_storage_domains ?? [] });
    await recordSyncedSlot0Version(client.serverUrl, client.clientId, slot0Version);
    setLocalState(await getLocalState());
  };

  const handleRenameCurrentSlot = async (newName: string) => {
    if (!client || !localState.using_slot) return;
    const updatedMeta = await renameSlot(client, localState.using_slot, newName);
    setMeta(updatedMeta);
    await updateScopedCacheMeta(client.serverUrl, client.clientId, { meta: updatedMeta });
    await saveLocalState({ using_slot_name: newName });
    setLocalState(await getLocalState());
  };

  const handleSoftDeleteSlot = async (slot: number) => {
    if (!client) return;
    const res = (await browser.runtime.sendMessage({
      type: 'SOFT_DELETE_SLOT',
      slot,
    })) as SoftDeleteResult;
    if (!res?.ok || !res.meta) {
      throw new Error(res?.error || 'Failed to soft delete slot');
    }
    setMeta(res.meta);

    const refreshedSlots = await client.listSlots();
    const nextServerSlots = new Map<number, ListSlotEntry>();
    for (const entry of refreshedSlots) {
      nextServerSlots.set(entry.slot, entry);
    }
    setServerSlots(nextServerSlots);

    await removeCachedSlot(client.serverUrl, client.clientId, slot);
    const nextCache = await updateScopedCacheMeta(client.serverUrl, client.clientId, {
      meta: res.meta,
      serverSlots: refreshedSlots,
      excludeSlot: localState.using_slot === slot ? null : localState.using_slot,
    });
    setCachedSlots(nextCache.slots);

    if (localState.using_slot === slot) {
      setLocalState(await getLocalState());
      setUploadBanner(null);
      setScreen('slot_select');
    }
  };

  const handlePurgeTombstoneSlot = async (slot: number) => {
    if (!client) return;
    const res = (await browser.runtime.sendMessage({
      type: 'PURGE_TOMBSTONE_SLOT',
      slot,
    })) as SoftDeleteResult;
    if (!res?.ok || !res.meta) {
      throw new Error(res?.error || 'Failed to purge deleted slot');
    }
    setMeta(res.meta);

    const refreshedSlots = await client.listSlots();
    const nextServerSlots = new Map<number, ListSlotEntry>();
    for (const entry of refreshedSlots) {
      nextServerSlots.set(entry.slot, entry);
    }
    setServerSlots(nextServerSlots);

    await removeCachedSlot(client.serverUrl, client.clientId, slot);
    const nextCache = await updateScopedCacheMeta(client.serverUrl, client.clientId, {
      meta: res.meta,
      serverSlots: refreshedSlots,
      excludeSlot: localState.using_slot,
    });
    setCachedSlots(nextCache.slots);
  };

  const handleDeleteAllData = async () => {
    if (!client) return;
    const res = (await browser.runtime.sendMessage({
      type: 'DELETE_ALL_DATA',
    })) as DeleteAllResult;
    if (!res?.ok) {
      throw new Error(res?.error || 'Failed to delete all data');
    }
    setSyncSettings({ server_url: '', root_key: '' });
    setLocalState(DEFAULT_LOCAL_STATE);
    setMeta({ schema_version: 1, type: 'meta', updated_at: 0, slots: {} });
    setServerSlots(new Map());
    setCachedSlots({});
    setLastRevalidatedAt(null);
    setSyncError(null);
    setAuthStatus('idle');
    setAuthMessage(null);
    setUploadBanner(null);
    setScreen('setup');
  };

  return (
    <div className="min-h-[480px] flex flex-col bg-slate-50 dark:bg-slate-900 text-slate-900 dark:text-slate-100">
      <header className="px-4 py-3 bg-white dark:bg-slate-800 border-b border-slate-200 dark:border-slate-700 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <img src="/icon/logo.svg" alt="CloudCookie" className="w-6 h-6" />
          <div>
            <h1 className="text-sm font-bold leading-tight">CloudCookie</h1>
            <p className="text-[10px] text-slate-500 dark:text-slate-400">
              E2E Encrypted Multi-Slot Sync
            </p>
          </div>
        </div>
        {screen === 'main' && localState.using_slot && (
          <div className="flex items-center gap-1.5 min-w-0">
            <button
              type="button"
              disabled={forceRefreshing}
              onClick={() => void forceRefreshAll().catch(() => {})}
              title={
                lastRevalidatedAt
                  ? `Force sync from server (last synced ${new Date(lastRevalidatedAt).toLocaleTimeString()})`
                  : 'Force sync from server'
              }
              className="px-2 py-1 text-[11px] font-medium rounded-md border border-slate-300 dark:border-slate-600 bg-slate-50 dark:bg-slate-700/70 hover:bg-slate-100 dark:hover:bg-slate-700 text-slate-700 dark:text-slate-200 disabled:opacity-60 shrink-0"
            >
              {forceRefreshing ? 'Syncing...' : revalidating ? 'Updating...' : 'Force Refresh'}
            </button>
            <span className="text-xs px-2 py-0.5 rounded-full bg-blue-100 text-blue-800 dark:bg-blue-900/60 dark:text-blue-200 font-medium truncate max-w-[130px]">
              #{localState.using_slot} {localState.using_slot_name}
            </span>
          </div>
        )}
      </header>

      <main className="flex-1 p-4 space-y-4">
        {syncError && (screen === 'main' || screen === 'slot_select') && (
          <div className="p-2.5 rounded-lg bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 text-[11px] text-amber-800 dark:text-amber-200 flex items-center justify-between gap-2">
            <span className="truncate">Sync warning (showing cached): {syncError}</span>
            <button
              type="button"
              disabled={forceRefreshing}
              onClick={() => void forceRefreshAll().catch(() => {})}
              className="shrink-0 font-semibold underline hover:no-underline"
            >
              Retry
            </button>
          </div>
        )}

        {screen === 'loading' && (
          <div className="py-16 text-center text-xs text-slate-500">Loading...</div>
        )}

        {screen === 'setup' && (
          <SetupConnectView
            initialServerUrl={syncSettings.server_url}
            initialRootKey={syncSettings.root_key}
            authStatus={authStatus}
            authMessage={authMessage}
            onConnect={(url, key) => connectAndFetchSlots(url, key, localState.using_slot)}
            onCancel={
              client && localState.using_slot ? () => setScreen('main') : undefined
            }
          />
        )}

        {screen === 'slot_select' && client && (
          <SlotSelectView
            serverUrl={client.serverUrl}
            clientId={client.clientId}
            meta={meta}
            serverSlots={serverSlots}
            currentSlot={localState.using_slot}
            onSelectSlot={handleSelectSlot}
            onCreateSlot={handleCreateSlot}
            onSoftDeleteSlot={handleSoftDeleteSlot}
            onPurgeTombstoneSlot={handlePurgeTombstoneSlot}
            onRefresh={forceRefreshAll}
            onChangeServer={() => setScreen('setup')}
            onCancel={localState.using_slot ? () => setScreen('main') : undefined}
          />
        )}

        {screen === 'main' && client && localState.using_slot && (
          <>
            <div className="p-3 rounded-xl bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 shadow-sm space-y-2">
              <div className="flex items-center justify-between">
                <div>
                  <div className="text-xs font-semibold text-slate-800 dark:text-slate-100">
                    Auto-Upload {localState.auto_upload_enabled ? 'Active' : 'Paused'}
                  </div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400">
                    {localState.last_upload_at
                      ? `Last: ${new Date(localState.last_upload_at).toLocaleTimeString()} · ${localState.last_cookie_count ?? 0} cookies`
                      : 'Not uploaded yet'}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={uploading}
                  onClick={() => void triggerUploadNow()}
                  className="px-3 py-1.5 text-xs font-semibold rounded-lg bg-emerald-600 hover:bg-emerald-700 text-white disabled:opacity-60"
                >
                  {uploading ? 'Uploading...' : 'Upload Now'}
                </button>
              </div>
              {uploadBanner && (
                <div className="text-[11px] px-2.5 py-1.5 rounded bg-slate-100 dark:bg-slate-700/70 text-slate-700 dark:text-slate-200">
                  {uploadBanner}
                </div>
              )}
              {localState.last_upload_status === 'error' && localState.last_upload_error && (
                <div className="text-[11px] px-2.5 py-1.5 rounded bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-200">
                  Last error: {localState.last_upload_error}
                </div>
              )}
            </div>

            <div className="flex border-b border-slate-200 dark:border-slate-700 text-xs font-semibold">
              <button
                type="button"
                onClick={() => setTab('import')}
                className={`flex-1 py-2 border-b-2 transition-colors ${
                  tab === 'import'
                    ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                    : 'border-transparent text-slate-500 hover:text-slate-700'
                }`}
              >
                Import Cookies
              </button>
              <button
                type="button"
                onClick={() => setTab('bookmarks')}
                className={`flex-1 py-2 border-b-2 transition-colors ${
                  tab === 'bookmarks'
                    ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                    : 'border-transparent text-slate-500 hover:text-slate-700'
                }`}
              >
                Bookmarks
              </button>
              <button
                type="button"
                onClick={() => setTab('settings')}
                className={`flex-1 py-2 border-b-2 transition-colors ${
                  tab === 'settings'
                    ? 'border-blue-600 text-blue-600 dark:text-blue-400'
                    : 'border-transparent text-slate-500 hover:text-slate-700'
                }`}
              >
                Settings
              </button>
            </div>

            {tab === 'import' && (
              <ImportView
                client={client}
                meta={meta}
                serverSlots={serverSlots}
                cachedSlots={cachedSlots}
                currentSlot={localState.using_slot}
                activeHostname={activeHostname}
                blacklistDomains={localState.blacklist_domains}
                onRevalidateSlot={(slot) =>
                  slot === localState.using_slot
                    ? Promise.resolve(null)
                    : revalidateSingleSlotFromServer(slot)
                }
              />
            )}

            {tab === 'bookmarks' && (
              <BookmarksView
                client={client}
                meta={meta}
                localState={localState}
                cachedSlots={cachedSlots}
                forceRefreshing={forceRefreshing}
                onRevalidateBookmarks={(slot) => revalidateSingleSlotFromServer(slot)}
                onForceRefresh={forceRefreshAll}
                onBookmarksUploaded={async () => {
                  setLocalState(await getLocalState());
                  await forceRefreshAll();
                }}
                onOpenSettings={() => setTab('settings')}
              />
            )}

            {tab === 'settings' && (
              <SettingsView
                syncSettings={syncSettings}
                localState={localState}
                localStorageDomains={meta.local_storage_domains ?? localState.local_storage_domains}
                clientId={client.clientId}
                onSaveLocalSettings={handleSaveLocalSettings}
                onSaveLocalStorageDomains={handleSaveLocalStorageDomains}
                onRenameCurrentSlot={handleRenameCurrentSlot}
                onSoftDeleteCurrentSlot={() => handleSoftDeleteSlot(localState.using_slot!)}
                onDeleteAllData={handleDeleteAllData}
                onEditConnection={() => setScreen('setup')}
                onSwitchSlot={() => setScreen('slot_select')}
              />
            )}
          </>
        )}
      </main>

      <footer className="px-4 py-2 border-t border-slate-200 dark:border-slate-800 text-[11px] text-slate-500 dark:text-slate-400 flex items-center justify-between">
        <span>Self-host your own server:</span>
        <a
          href="https://github.com/sagan/CloudCookie"
          target="_blank"
          rel="noopener noreferrer"
          className="text-blue-600 dark:text-blue-400 hover:underline font-medium"
        >
          github.com/sagan/CloudCookie
        </a>
      </footer>
    </div>
  );
};

export default App;

import browser from 'webextension-polyfill';
import { CloudCookieClient } from '../lib/api';
import { makeCacheScopeKey } from '../lib/cache';
import { isValidRootKey } from '../lib/crypto';
import {
  hasSyncedSlot0VersionMismatch,
  SYNC_SLOT0_VERSIONS_KEY,
  syncSlot0FromServer,
  type SyncSlot0Result,
} from '../lib/slot0Sync';
import {
  clearBookmarksUploadState,
  clearSlotBinding,
  getLocalState,
  getSyncSettings,
  saveLocalState,
} from '../lib/storage';
import {
  invalidateUploads,
  performBookmarksUpload,
  performDeleteAllData,
  performPurgeTombstoneSlot,
  performSoftDeleteSlot,
  performUpload,
} from '../lib/sync';
import type { BackgroundMessage } from '../lib/types';

const ALARM_NAME = 'cloudcookie_auto_upload';
const BOOKMARKS_DEBOUNCE_MS = 5000;

let bookmarksDebounceTimer: ReturnType<typeof setTimeout> | null = null;
let bookmarksImportInProgress = false;

async function scheduleBookmarksUploadFromEvent(): Promise<void> {
  const local = await getLocalState();
  if (!local.bookmarks_upload_enabled) return;

  await saveLocalState({ bookmarks_dirty: true });
  if (bookmarksImportInProgress) return;

  if (bookmarksDebounceTimer !== null) {
    clearTimeout(bookmarksDebounceTimer);
  }
  bookmarksDebounceTimer = setTimeout(() => {
    bookmarksDebounceTimer = null;
    void performBookmarksUpload({ force: false });
  }, BOOKMARKS_DEBOUNCE_MS);
}

async function ensureAlarm(): Promise<void> {
  const existing = await browser.alarms.get(ALARM_NAME);
  if (!existing) {
    await browser.alarms.create(ALARM_NAME, {
      delayInMinutes: 1,
      periodInMinutes: 1,
    });
  }
}

function tryGetScope(serverUrl: unknown, rootKey: unknown): string | null {
  if (typeof serverUrl !== 'string' || !serverUrl || typeof rootKey !== 'string' || !isValidRootKey(rootKey)) {
    return null;
  }
  try {
    const client = new CloudCookieClient(serverUrl, rootKey);
    return makeCacheScopeKey(client.serverUrl, client.clientId);
  } catch {
    return null;
  }
}

async function clearStaleSlotBinding(): Promise<void> {
  invalidateUploads();
  await clearSlotBinding();
  await clearBookmarksUploadState();
}

async function reconcileConnectionAndSlot0(): Promise<SyncSlot0Result | null> {
  const slot0Res = await syncSlot0FromServer().catch(() => null);
  const [sync, local] = await Promise.all([getSyncSettings(), getLocalState()]);
  if (!local.using_slot) {
    return slot0Res;
  }

  const currentScope = tryGetScope(sync.server_url, sync.root_key);
  if (!currentScope) {
    if (local.using_slot_scope !== null) {
      await clearStaleSlotBinding();
    }
    return slot0Res;
  }

  if (local.using_slot_scope && local.using_slot_scope !== currentScope) {
    await clearStaleSlotBinding();
    return slot0Res;
  }

  if (slot0Res?.meta) {
    const entry = slot0Res.meta.slots[String(local.using_slot)];
    if (!entry || entry.deleted) {
      await clearStaleSlotBinding();
    } else if (!local.using_slot_scope) {
      await saveLocalState({ using_slot_scope: currentScope });
    }
  }

  return slot0Res;
}

export default defineBackground(() => {
  browser.runtime.onInstalled.addListener(() => {
    void ensureAlarm();
    void reconcileConnectionAndSlot0().catch(() => {});
  });

  browser.runtime.onStartup.addListener(() => {
    void ensureAlarm();
    void reconcileConnectionAndSlot0().catch(() => {});
  });

  void ensureAlarm();

  browser.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'sync') return;

    if (changes.server_url || changes.root_key) {
      void (async () => {
        const [sync, local] = await Promise.all([getSyncSettings(), getLocalState()]);
        const nextScope = tryGetScope(sync.server_url, sync.root_key);
        const oldUrl = changes.server_url ? changes.server_url.oldValue : sync.server_url;
        const oldKey = changes.root_key ? changes.root_key.oldValue : sync.root_key;
        const prevScope = local.using_slot_scope ?? tryGetScope(oldUrl, oldKey);

        if (local.using_slot && (nextScope === null || (prevScope !== null && prevScope !== nextScope))) {
          await clearStaleSlotBinding();
        }
        if (nextScope) {
          await reconcileConnectionAndSlot0().catch(() => {});
        }
      })().catch(() => {});
    }

    if (changes[SYNC_SLOT0_VERSIONS_KEY]) {
      const newSyncVersions = changes[SYNC_SLOT0_VERSIONS_KEY].newValue;
      void (async () => {
        const sync = await getSyncSettings();
        if (!sync.server_url || !isValidRootKey(sync.root_key)) return;
        const client = new CloudCookieClient(sync.server_url, sync.root_key);
        const mismatch = await hasSyncedSlot0VersionMismatch(
          client.serverUrl,
          client.clientId,
          newSyncVersions,
        );
        if (mismatch) {
          await reconcileConnectionAndSlot0();
        }
      })().catch(() => {});
    }
  });

  const onBookmarkChange = () => {
    void scheduleBookmarksUploadFromEvent();
  };
  const bookmarksApi = browser.bookmarks as typeof browser.bookmarks & {
    onChildrenReordered?: { addListener: (cb: () => void) => void };
    onImportBegan?: { addListener: (cb: () => void) => void };
    onImportEnded?: { addListener: (cb: () => void) => void };
  };
  bookmarksApi?.onCreated?.addListener(onBookmarkChange);
  bookmarksApi?.onRemoved?.addListener(onBookmarkChange);
  bookmarksApi?.onChanged?.addListener(onBookmarkChange);
  bookmarksApi?.onMoved?.addListener(onBookmarkChange);
  bookmarksApi?.onChildrenReordered?.addListener(onBookmarkChange);
  bookmarksApi?.onImportBegan?.addListener(() => {
    bookmarksImportInProgress = true;
  });
  bookmarksApi?.onImportEnded?.addListener(() => {
    bookmarksImportInProgress = false;
    void scheduleBookmarksUploadFromEvent();
  });

  browser.alarms.onAlarm.addListener(async (alarm) => {
    if (alarm.name !== ALARM_NAME) return;

    await reconcileConnectionAndSlot0().catch(() => {});

    const local = await getLocalState();
    const intervalMs = Math.max(1, local.upload_interval_minutes) * 60 * 1000;

    if (local.auto_upload_enabled && local.using_slot && local.using_slot >= 1) {
      const elapsed = local.last_upload_at ? Date.now() - local.last_upload_at : Infinity;
      if (elapsed >= intervalMs) {
        await performUpload({ force: false });
      }
    }

    // Bookmarks are event-driven; the alarm only retries if dirty or never uploaded yet.
    if (
      local.auto_upload_enabled &&
      local.bookmarks_upload_enabled &&
      (local.bookmarks_dirty || local.last_bookmarks_upload_at === null)
    ) {
      await performBookmarksUpload({ force: false });
    }
  });

  browser.runtime.onMessage.addListener((message: unknown) => {
    const msg = message as BackgroundMessage | undefined;
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'UPLOAD_NOW') {
      return reconcileConnectionAndSlot0()
        .catch(() => {})
        .then(() => performUpload({ force: true }));
    }
    if (msg.type === 'UPLOAD_BOOKMARKS_NOW') {
      return performBookmarksUpload({ force: true });
    }
    if (msg.type === 'GET_STATUS') {
      return getLocalState();
    }
    if (msg.type === 'RESCHEDULE_ALARM') {
      return ensureAlarm().then(() => ({ ok: true }));
    }
    if (msg.type === 'INVALIDATE_UPLOADS') {
      invalidateUploads();
      return Promise.resolve({ ok: true });
    }
    if (msg.type === 'SOFT_DELETE_SLOT') {
      return performSoftDeleteSlot(msg.slot);
    }
    if (msg.type === 'PURGE_TOMBSTONE_SLOT') {
      return performPurgeTombstoneSlot(msg.slot);
    }
    if (msg.type === 'DELETE_ALL_DATA') {
      return performDeleteAllData();
    }
  });
});

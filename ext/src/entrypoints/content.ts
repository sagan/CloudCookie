import browser from 'webextension-polyfill';
import {
  isDomainInLocalStorageWhitelist,
  mergeCollectedLocalStorage,
} from '../lib/localStorageSync';
import type { LocalStorageCacheEntry } from '../lib/types';

interface ImportLocalStorageMessage {
  type: 'IMPORT_LOCAL_STORAGE';
  data: Record<string, string>;
}

const POLL_INTERVAL_MS = 3000;

function readWindowLocalStorage(): Record<string, string> {
  const out: Record<string, string> = {};
  try {
    const storage = window.localStorage;
    for (let i = 0; i < storage.length; i++) {
      const key = storage.key(i);
      if (key === null) continue;
      const val = storage.getItem(key);
      if (val !== null) {
        out[key] = val;
      }
    }
  } catch {
    // Ignore SecurityError on restricted origins
  }
  return out;
}

export default defineContentScript({
  matches: ['<all_urls>'],
  main() {
    const host = window.location.hostname.trim().toLowerCase();
    if (!host) return;

    let whitelisted = false;
    let pollTimer: ReturnType<typeof setInterval> | null = null;
    let syncQueue: Promise<void> = Promise.resolve();

    const syncNow = (): Promise<void> => {
      syncQueue = syncQueue
        .then(async () => {
          if (!whitelisted) return;
          const rawData = readWindowLocalStorage();
          const stored = await browser.storage.local.get(['local_storage_cache']);
          const cache =
            stored.local_storage_cache && typeof stored.local_storage_cache === 'object'
              ? (stored.local_storage_cache as Record<string, LocalStorageCacheEntry>)
              : {};
          const prev = Object.prototype.hasOwnProperty.call(cache, host) ? cache[host] : undefined;

          if (!prev && Object.keys(rawData).length === 0) {
            return;
          }

          const next = mergeCollectedLocalStorage(prev, rawData);
          if (next === prev) {
            return;
          }

          await browser.storage.local.set({
            local_storage_cache: {
              ...cache,
              [host]: next,
            },
          });
        })
        .catch(() => {});
      return syncQueue;
    };

    const startPolling = () => {
      if (pollTimer !== null) return;
      pollTimer = setInterval(() => {
        if (whitelisted && document.visibilityState === 'visible') {
          void syncNow();
        }
      }, POLL_INTERVAL_MS);
    };

    const stopPolling = () => {
      if (pollTimer !== null) {
        clearInterval(pollTimer);
        pollTimer = null;
      }
    };

    const updateWhitelistState = (domains: unknown) => {
      const list = Array.isArray(domains)
        ? domains.filter((d): d is string => typeof d === 'string')
        : [];
      const nextWhitelisted = isDomainInLocalStorageWhitelist(host, list);
      if (nextWhitelisted === whitelisted) return;
      whitelisted = nextWhitelisted;
      if (whitelisted) {
        void syncNow();
        startPolling();
      } else {
        stopPolling();
      }
    };

    void browser.storage.local
      .get(['local_storage_domains'])
      .then((res) => {
        updateWhitelistState(res.local_storage_domains);
      })
      .catch(() => {});

    browser.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      if (changes.local_storage_domains) {
        updateWhitelistState(changes.local_storage_domains.newValue);
      }
    });

    if (document.readyState === 'complete') {
      void syncNow();
    } else {
      window.addEventListener('load', () => {
        void syncNow();
      });
    }

    window.addEventListener('storage', () => {
      void syncNow();
    });

    document.addEventListener('visibilitychange', () => {
      void syncNow();
    });

    window.addEventListener('pagehide', () => {
      void syncNow();
    });

    browser.runtime.onMessage.addListener((message: unknown) => {
      const msg = message as ImportLocalStorageMessage | undefined;
      if (!msg || msg.type !== 'IMPORT_LOCAL_STORAGE') return;

      return (async () => {
        try {
          if (!msg.data || typeof msg.data !== 'object' || Array.isArray(msg.data)) {
            return { ok: false, error: 'Invalid localStorage payload' };
          }
          window.localStorage.clear();
          const entries = Object.entries(msg.data);
          for (const [key, value] of entries) {
            window.localStorage.setItem(key, String(value));
          }
          if (whitelisted) {
            await syncNow();
          }
          return { ok: true, count: entries.length };
        } catch (err) {
          return {
            ok: false,
            error: err instanceof Error ? err.message : String(err),
          };
        }
      })();
    });
  },
});

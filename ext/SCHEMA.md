# CloudCookie Extension Slot & Storage Schema

## Browser Storage Separation

- **`browser.storage.sync`** (synced across Chrome profiles signed into the same account):
  - `server_url`: string (origin only, e.g. `https://cookie.example.com`)
  - `root_key`: string (64-char lowercase hex `K_root`)

- **`browser.storage.local`** (strictly local to each browser instance):
  - `using_slot`: `number | null` (the slot index `>= 1` owned by this browser instance)
  - `using_slot_name`: `string | null` (cached display name of the slot)
  - `auto_upload_enabled`: `boolean` (default `true`)
  - `upload_interval_minutes`: `number` (default `5`)
  - `blacklist_domains`: `string[]`
  - `last_upload_hash`, `last_upload_at`, `last_upload_status`, `last_upload_error`, `last_slot_version`, `last_cookie_count`, `last_domain_count`
  - `bookmarks_upload_enabled`: `boolean` (default `false`; opt-in because Chrome/Firefox accounts usually sync bookmarks automatically)
  - `last_bookmarks_upload_hash`, `last_bookmarks_upload_at`, `last_bookmarks_upload_status`, `last_bookmarks_upload_error`, `last_bookmarks_slot_version`, `last_bookmarks_count`, `last_bookmarks_folder_count`
  - `local_storage_domains`: `string[]` (cached mirror of `Slot0Payload.local_storage_domains` for content scripts)
  - `local_storage_cache`: `Record<string, { updated_at: number; serialized: string; data: Record<string, string> }>` (per-origin `localStorage` snapshots collected by the content script)

---

## Slot 0 Schema (Encrypted Meta Slot, `slot = 0`)

Encrypted with XAES-256-GCM (`AAD = cloudcookie-v1:<client_id>:0:<version>`):

```json
{
  "schema_version": 1,
  "type": "meta",
  "updated_at": 1795692095000,
  "bookmarks_slot": 42,
  "local_storage_domains": ["app.example.com"],
  "slots": {
    "1": {
      "slot": 1,
      "name": "Work MacBook Chrome",
      "type": "cookies",
      "created_at": 1795690000000,
      "updated_at": 1795692095000
    },
    "2": {
      "slot": 2,
      "name": "Home Linux Desktop",
      "type": "cookies",
      "created_at": 1795691000000,
      "updated_at": 1795691500000
    },
    "42": {
      "slot": 42,
      "name": "Bookmarks",
      "type": "bookmarks",
      "created_at": 1795691800000,
      "updated_at": 1795692095000
    }
  }
}
```

- Slot 0 is updated using optimistic concurrency control (`expected_version`) when creating, renaming, deleting a slot, or updating `local_storage_domains`, with automatic retry on `409 version_conflict`.
- `local_storage_domains` (optional `string[]`) is global to the `client_id` and specifies exact hostnames (no subdomains) opted into `localStorage` collection and upload.
- All slot payloads include a root-level `"type"` field (`"meta"`, `"cookies"`, or `"bookmarks"`) for self-describing deserialization; readers treat `"type"` as optional for backwards compatibility with legacy payloads.
- Routine cookie uploads only update Slot `1+` and do not touch Slot 0.
- **Note on `slots[id].updated_at`**: Each entry's `updated_at` in Slot 0 only records when that slot's **metadata** in Slot 0 was last modified (e.g., created, renamed, or soft-deleted); it is **not** updated by routine cookie or bookmark uploads. Consumers must use the server `list` response's `updated_at` or the decrypted Slot `1+` payload's `updated_at` to determine when a slot's data was last uploaded.

---

## Slot 1+ Schema (Encrypted Cookie Data Slot, `slot >= 1`)

Encrypted with XAES-256-GCM (`AAD = cloudcookie-v1:<client_id>:<slot>:<version>`):

```json
{
  "schema_version": 1,
  "type": "cookies",
  "slot": 1,
  "instance_name": "Work MacBook Chrome",
  "updated_at": 1795692095000,
  "cookie_count": 42,
  "domain_count": 5,
  "meta": {
    "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "user_agent_data": {
      "brands": [
        { "brand": "Google Chrome", "version": "131" }
      ],
      "mobile": false,
      "platform": "macOS"
    },
    "platform": "MacIntel",
    "language": "en-US",
    "languages": ["en-US", "en"],
    "timezone": "America/Los_Angeles",
    "extension_version": "1.1.0"
  },
  "cookies": {
    "github.com": [
      {
        "name": "user_session",
        "value": "...",
        "domain": ".github.com",
        "path": "/",
        "secure": true,
        "httpOnly": true,
        "sameSite": "lax",
        "expirationDate": 1827228095,
        "hostOnly": false,
        "session": false,
        "storeId": "0",
        "partitionKey": null
      }
    ]
  },
  "local_storage": {
    "app.example.com": {
      "updated_at": 1795692095000,
      "data": {
        "auth_token": "...",
        "theme": "dark"
      }
    }
  }
}
```

- `cookies` is keyed by normalized domain (`domain.replace(/^\.+/, '').toLowerCase()`), while each cookie object preserves its original `domain` and `hostOnly` flag for accurate restoration via `browser.cookies.set()`.
- **Incognito & Container Isolation (`storeId`)**:
  - The extension manifest sets `"incognito": "not_allowed"`, and cookie collection excludes private/incognito cookie stores so incognito cookies are never uploaded into a normal slot.
  - Default store IDs (`"0"`, `"firefox-default"`, or omitted) omit `storeId` on import so cookies sync seamlessly between Chrome and Firefox default stores.
  - Non-default `storeId` values (such as Firefox containers `firefox-container-*`) are preserved on import **only** when the matching `storeId` exists in `browser.cookies.getAllCookieStores()`; otherwise, the cookie is skipped rather than downgraded into the default store.
- **Per-Site Opt-In `local_storage`** (optional `Record<string, { updated_at: number; data: Record<string, string> }>`):
  - Keyed by exact hostname matching `Slot0Payload.local_storage_domains` (subdomains are not included).
  - Collected and monitored on whitelisted pages via the injected content script; keys are canonicalized alphabetically before JSON comparison, and `updated_at` is preserved if the serialized snapshot is unchanged.
  - Included in the same Slot `1+` payload as `cookies`. On import in `Base Domain` or `Domain` mode, if `local_storage[activeHostname]` exists, it is immediately written to the active tab via the content script (overwriting existing `window.localStorage`). `All` mode imports cookies only and does not import `local_storage`.

---

## Bookmarks Slot Schema (Encrypted Bookmarks Data Slot, `slot = bookmarks_slot`)

Stored in a dedicated slot allocated from `1..1023` (tracked via `Slot0Payload.bookmarks_slot` and `slots[id].type = "bookmarks"`), separate from cookie slots so routine cookie syncs do not re-upload bookmarks.

Encrypted with XAES-256-GCM (`AAD = cloudcookie-v1:<client_id>:<slot>:<version>`):

```json
{
  "schema_version": 1,
  "type": "bookmarks",
  "slot": 42,
  "instance_name": "Work MacBook Chrome",
  "updated_at": 1795692095000,
  "bookmark_count": 2,
  "folder_count": 2,
  "roots": [
    {
      "title": "Bookmarks bar",
      "children": [
        {
          "title": "GitHub",
          "url": "https://github.com",
          "dateAdded": 1795690000000
        }
      ]
    }
  ]
}
```

# Privacy Policy for CloudCookie

**Last Updated:** December 4, 2026

This Privacy Policy describes how the **CloudCookie** browser extension ("CloudCookie", "we", "our") accesses, processes, stores, and transmits user data. CloudCookie is an open-source, end-to-end encrypted synchronization extension for browser cookies, optional `localStorage`, and optional bookmarks.

Source code is publicly available at [https://github.com/sagan/CloudCookie](https://github.com/sagan/CloudCookie).

---

## 1. Summary

- **Zero-Knowledge End-to-End Encryption:** All synced browser data is encrypted locally on your device before transmission. Your root encryption key (`e2e_key`) never leaves your browser.
- **No Telemetry or Tracking:** CloudCookie contains no analytics, advertising, tracking pixels, or third-party SDKs.
- **User-Controlled Destination:** Data is sent **only** to the sync server URL you explicitly configure (your own self-hosted server or the optional official demo server).
- **No Sale or Third-Party Sharing:** We do not sell, rent, or transfer user data to third parties.

---

## 2. Data Accessed and Collected

CloudCookie accesses only the data required to provide its synchronization features:

### 2.1 Browser Cookies
- When cookie synchronization is configured and active, CloudCookie reads cookies from your browser (excluding any domains you add to your domain blacklist) and can write cookies back to your browser when you trigger an import.

### 2.2 Website `localStorage` (Opt-In Per Domain)
- `localStorage` synchronization is **disabled by default** for all websites.
- Although the extension registers a content script to support this feature, it only reads or writes `window.localStorage` on **exact hostnames** you explicitly add to your `localStorage` domain whitelist in Settings. Non-whitelisted websites are never read or cached.

### 2.3 Bookmarks (Opt-In)
- Bookmark synchronization is **disabled by default** (`bookmarks_upload_enabled: false`).
- If you explicitly enable bookmark sync, CloudCookie reads your browser bookmarks tree to encrypt and sync it, and writes bookmarks only when you trigger a bookmark import.

### 2.4 Browser Environment Metadata
- When uploading a cookie slot, CloudCookie includes basic browser environment metadata inside the encrypted slot payload (`user_agent`, `user_agent_data`, `platform`, `language`, `languages`, `timezone`, and `extension_version`) to help identify the browser profile/environment across devices.

### 2.5 Configuration and Sync State
- **Server URL & Root Key:** Your configured `server_url` and 256-bit `root_key` (`e2e_key`) are stored in `browser.storage.sync` (so your browser account can optionally sync your connection settings across profiles).
- **Local State:** Your assigned slot index, slot name, sync interval, domain blacklist, opt-in `localStorage` cache, and last sync status/timestamps are stored strictly locally in `browser.storage.local`.

---

## 3. How Data Is Encrypted and Transmitted

1. **Client-Side Encryption:** Before any cookies, `localStorage` snapshots, bookmarks, or slot metadata leave your browser, CloudCookie derives keys locally using HKDF-SHA256 from your `root_key` and encrypts the payload using **XAES-256-GCM**.
2. **Server Authentication:** Requests to the sync server are authenticated using a derived `client_id` and stateless **Ed25519** signatures. The server never receives your `root_key` or encryption keys and cannot decrypt your stored payloads.
3. **Destination:** Encrypted blobs are transmitted solely via HTTPS/HTTP to the `server_url` you configure:
   - **Self-Hosted Server:** If you run your own `cloudcookie-server`, all encrypted data stays on infrastructure you control.
   - **Official Demo Server (`https://cloudcookie.sagan.me`):** Offered optionally in the server dropdown strictly for demonstration, evaluation, and testing. The server stores only opaque encrypted blobs, derived `client_id` values, slot numbers, version numbers, timestamps, and transient IP addresses in memory for rate limiting. Stored data on the demo server may be deleted or flushed at any time without prior notice.

---

## 4. Browser Permissions Explained

CloudCookie requests the minimum permissions necessary to function:

| Permission | Purpose |
| --- | --- |
| `cookies` | Read browser cookies for encrypted backup/sync and write cookies when you import a slot. |
| `bookmarks` | Read and import bookmarks only when you opt in to bookmark synchronization. |
| `storage` & `unlimitedStorage` | Store extension configuration, sync state, and cached opt-in `localStorage` snapshots locally. |
| `alarms` | Schedule periodic background uploads at your configured interval. |
| `activeTab` | Identify the active tab's domain/URL when you choose to import or copy cookies/`localStorage` for the current site. |
| `clipboardWrite` | Copy exported cookies or `localStorage` JSON to your clipboard when you click a copy button. |
| `<all_urls>` | Allow cookie management across domains you visit and allow the opt-in `localStorage` content script to operate on whitelisted hostnames. |

CloudCookie is explicitly configured with `incognito: "not_allowed"` and does not run in Incognito/Private browsing windows.

---

## 5. Chrome Web Store Limited Use Disclosure

CloudCookie's use of information received from Google/Chrome APIs adheres to the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/user-data-privacy), including the Limited Use requirements:

- Data is used solely to provide and maintain the user-facing synchronization features of CloudCookie.
- Data is never sold, used for advertising, or used to determine creditworthiness or for lending purposes.
- Data is not transferred to any third party other than the sync server explicitly selected by the user, and only in end-to-end encrypted form.

---

## 6. Data Retention and Your Choices

- **Local Data:** You can clear all local extension data at any time by clearing extension storage or uninstalling CloudCookie.
- **Selective Sync:** You can disable automatic background uploads, blacklist specific domains from cookie sync, remove domains from the `localStorage` whitelist, or leave bookmark sync disabled.
- **Server Data:** You can delete individual slots from within the extension. If you self-host `cloudcookie-server`, you control all data retention and deletion directly on your server. Do not store sensitive production data on the public demo server.

---

## 7. Changes to This Policy

If this Privacy Policy is updated, the revised version and updated "Last Updated" date will be published in the project repository at [https://github.com/sagan/CloudCookie/blob/main/PRIVACY.md](https://github.com/sagan/CloudCookie/blob/main/PRIVACY.md).

---

## 8. Contact

If you have questions or concerns about this Privacy Policy or CloudCookie's privacy practices, please open an issue on GitHub:
[https://github.com/sagan/CloudCookie/issues](https://github.com/sagan/CloudCookie/issues)

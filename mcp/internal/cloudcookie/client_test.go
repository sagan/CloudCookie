package cloudcookie

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func encryptForTest(t *testing.T, encKey [32]byte, clientID string, slot uint32, version uint64, plaintext []byte) string {
	t.Helper()
	var nonce [24]byte
	for i := range nonce {
		nonce[i] = byte(i + 1)
	}
	kx, n2, err := xaesDeriveSubkey(encKey, nonce[:])
	if err != nil {
		t.Fatalf("xaesDeriveSubkey: %v", err)
	}
	block, err := aes.NewCipher(kx[:])
	if err != nil {
		t.Fatalf("aes.NewCipher: %v", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatalf("cipher.NewGCM: %v", err)
	}
	aad := fmt.Sprintf("cloudcookie-v1:%s:%d:%d", clientID, slot, version)
	ct := aead.Seal(nil, n2[:], plaintext, []byte(aad))
	out := append(nonce[:], ct...)
	return base64.StdEncoding.EncodeToString(out)
}

func TestClientSyncCacheAndClockOffset(t *testing.T) {
	const rootKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rk, _ := ParseRootKey(rootKeyHex)
	keys, _ := DeriveKeys(rk)

	slot0JSON, _ := json.Marshal(Slot0Payload{
		SchemaVersion: 1,
		UpdatedAt:     1795692095000,
		Slots: map[string]SlotMetaEntry{
			"1": {Slot: 1, Name: "Dev Chrome", CreatedAt: 1795690000000, UpdatedAt: 1795692095000},
		},
	})
	slot1JSON, _ := json.Marshal(SlotDataPayload{
		SchemaVersion: 1,
		Slot:          1,
		InstanceName:  "Dev Chrome",
		CookieCount:   1,
		DomainCount:   1,
		Meta: &BrowserMeta{
			UserAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0",
			Platform:  "MacIntel",
			Language:  "en-US",
			Timezone:  "America/Los_Angeles",
		},
		Cookies: map[string][]SerializedCookie{
			"example.org": {{Name: "tok", Value: "v1", Domain: "example.org", Path: "/", HostOnly: true}},
		},
	})

	enc0 := encryptForTest(t, keys.EncKey, keys.ClientID, 0, 1, slot0JSON)
	enc1 := encryptForTest(t, keys.EncKey, keys.ClientID, 1, 2, slot1JSON)

	var reqCount atomic.Int32
	var forceSkewOnce atomic.Bool
	forceSkewOnce.Store(true)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		var req SyncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}

		// Verify Ed25519 signature
		slotOrAll := "-"
		if req.Slot != nil {
			slotOrAll = fmt.Sprintf("%d", *req.Slot)
		}
		msg := fmt.Sprintf("cloudcookie-v1:%s:%s:%s:-:%d:%s:%s",
			req.Action, req.ClientID, slotOrAll, req.Timestamp, req.Nonce, emptySHA256Hex)
		sigBytes, _ := hex.DecodeString(req.Signature)
		if !ed25519.Verify(keys.PublicKey, []byte(msg), sigBytes) {
			http.Error(w, "bad sig", http.StatusUnauthorized)
			return
		}

		// Simulate clock skew on very first request
		if forceSkewOnce.Swap(false) {
			serverNow := time.Now().Unix() + 600
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(SyncResponse{
				OK:         false,
				Error:      "timestamp_expired",
				Message:    "clock skew",
				ServerTime: &serverNow,
			})
			return
		}

		w.Header().Set("Content-Type", "application/json")
		switch req.Action {
		case "list":
			_ = json.NewEncoder(w).Encode(SyncResponse{
				OK:       true,
				Action:   "list",
				ClientID: req.ClientID,
				Slots: []ListSlotEntry{
					{Slot: 0, Version: 1, UpdatedAt: "2026-11-28T00:00:00Z", SizeBytes: 100},
					{Slot: 1, Version: 2, UpdatedAt: "2026-11-28T00:00:00Z", SizeBytes: 200},
				},
			})
		case "get":
			if req.Slot == nil {
				http.Error(w, "missing slot", http.StatusBadRequest)
				return
			}
			if *req.Slot == 0 {
				_ = json.NewEncoder(w).Encode(SyncResponse{
					OK:        true,
					Action:    "get",
					ClientID:  req.ClientID,
					Slot:      req.Slot,
					Version:   1,
					Encrypted: enc0,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(SyncResponse{
				OK:        true,
				Action:    "get",
				ClientID:  req.ClientID,
				Slot:      req.Slot,
				Version:   2,
				Encrypted: enc1,
			})
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ServerURL: srv.URL,
		E2EKey:    rootKeyHex,
		CacheTTL:  30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx := context.Background()
	slotID, err := client.ResolveSlot(ctx, nil, false)
	if err != nil {
		t.Fatalf("ResolveSlot: %v", err)
	}
	if slotID != 1 {
		t.Fatalf("expected slot 1, got %d", slotID)
	}

	data, ver, err := client.GetSlotData(ctx, slotID, false)
	if err != nil {
		t.Fatalf("GetSlotData: %v", err)
	}
	if ver != 2 || data.InstanceName != "Dev Chrome" {
		t.Fatalf("unexpected slot data: ver=%d, data=%+v", ver, data)
	}
	if data.Meta == nil || data.Meta.UserAgent != "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/131.0.0.0" {
		t.Fatalf("expected decrypted browser meta in slot data, got: %+v", data.Meta)
	}

	// Second call should hit cache without hitting server
	beforeCount := reqCount.Load()
	_, _, err = client.GetSlotData(ctx, slotID, false)
	if err != nil {
		t.Fatalf("GetSlotData cached: %v", err)
	}
	if reqCount.Load() != beforeCount {
		t.Fatalf("expected cache hit, but server request count increased")
	}
}

func TestListSlotsUsesDataTimestampNotSlot0Metadata(t *testing.T) {
	const rootKeyHex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rk, _ := ParseRootKey(rootKeyHex)
	keys, _ := DeriveKeys(rk)

	// Slot 1 was created earlier and never renamed (Slot 0 updated_at = 1000),
	// while Slot 2 was renamed later (Slot 0 updated_at = 5000),
	// and Slot 3 exists only in Slot 0 with no uploaded data yet (Slot 0 updated_at = 9000).
	slot0JSON, _ := json.Marshal(Slot0Payload{
		SchemaVersion: 1,
		UpdatedAt:     9000,
		Slots: map[string]SlotMetaEntry{
			"1": {Slot: 1, Name: "Primary", CreatedAt: 1000, UpdatedAt: 1000},
			"2": {Slot: 2, Name: "Renamed", CreatedAt: 2000, UpdatedAt: 5000},
			"3": {Slot: 3, Name: "Empty", CreatedAt: 9000, UpdatedAt: 9000},
		},
	})
	slot1JSON, _ := json.Marshal(SlotDataPayload{
		SchemaVersion: 1,
		Slot:          1,
		InstanceName:  "Primary",
		UpdatedAt:     1795700000123,
		CookieCount:   1,
		DomainCount:   1,
		Cookies: map[string][]SerializedCookie{
			"example.org": {{Name: "tok", Value: "v1", Domain: "example.org", Path: "/", HostOnly: true}},
		},
	})

	enc0 := encryptForTest(t, keys.EncKey, keys.ClientID, 0, 1, slot0JSON)
	enc1 := encryptForTest(t, keys.EncKey, keys.ClientID, 1, 5, slot1JSON)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req SyncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Action {
		case "list":
			_ = json.NewEncoder(w).Encode(SyncResponse{
				OK:       true,
				Action:   "list",
				ClientID: req.ClientID,
				Slots: []ListSlotEntry{
					{Slot: 0, Version: 1, UpdatedAt: "2026-11-28T00:00:00Z", SizeBytes: 100},
					{Slot: 1, Version: 5, UpdatedAt: "2026-12-02T12:00:00Z", SizeBytes: 250},
					{Slot: 2, Version: 2, UpdatedAt: "2026-12-01T12:00:00Z", SizeBytes: 150},
				},
			})
		case "get":
			if req.Slot != nil && *req.Slot == 0 {
				_ = json.NewEncoder(w).Encode(SyncResponse{
					OK:        true,
					Action:    "get",
					ClientID:  req.ClientID,
					Slot:      req.Slot,
					Version:   1,
					Encrypted: enc0,
				})
				return
			}
			_ = json.NewEncoder(w).Encode(SyncResponse{
				OK:        true,
				Action:    "get",
				ClientID:  req.ClientID,
				Slot:      req.Slot,
				Version:   5,
				Encrypted: enc1,
			})
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ServerURL: srv.URL,
		E2EKey:    rootKeyHex,
		CacheTTL:  30 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ctx := context.Background()
	slots, err := client.ListSlots(ctx, false)
	if err != nil {
		t.Fatalf("ListSlots: %v", err)
	}
	if len(slots) != 3 {
		t.Fatalf("expected 3 slots, got %d", len(slots))
	}

	wantSlot1TS, _ := time.Parse(time.RFC3339, "2026-12-02T12:00:00Z")
	wantSlot2TS, _ := time.Parse(time.RFC3339, "2026-12-01T12:00:00Z")

	if slots[0].Slot != 1 || slots[0].UpdatedAt != wantSlot1TS.UnixMilli() {
		t.Fatalf("slot 1 UpdatedAt = %d, want %d (server list timestamp, not Slot 0 metadata 1000)", slots[0].UpdatedAt, wantSlot1TS.UnixMilli())
	}
	if slots[1].Slot != 2 || slots[1].UpdatedAt != wantSlot2TS.UnixMilli() {
		t.Fatalf("slot 2 UpdatedAt = %d, want %d (server list timestamp, not Slot 0 metadata 5000)", slots[1].UpdatedAt, wantSlot2TS.UnixMilli())
	}
	if slots[2].Slot != 3 || slots[2].UpdatedAt != 0 {
		t.Fatalf("slot 3 (no uploaded data) UpdatedAt = %d, want 0", slots[2].UpdatedAt)
	}

	// ResolveSlot should pick Slot 1 (newest uploaded data), not Slot 2 or empty Slot 3.
	resolved, err := client.ResolveSlot(ctx, nil, false)
	if err != nil {
		t.Fatalf("ResolveSlot: %v", err)
	}
	if resolved != 1 {
		t.Fatalf("ResolveSlot = %d, want 1", resolved)
	}

	// Once Slot 1 is cached at the matching version, ListSlots should prefer the authenticated Slot 1 payload timestamp.
	if _, _, err := client.GetSlotData(ctx, 1, false); err != nil {
		t.Fatalf("GetSlotData: %v", err)
	}
	slots, err = client.ListSlots(ctx, false)
	if err != nil {
		t.Fatalf("ListSlots after cache: %v", err)
	}
	if slots[0].UpdatedAt != 1795700000123 {
		t.Fatalf("slot 1 UpdatedAt after cache = %d, want 1795700000123", slots[0].UpdatedAt)
	}
}

func TestClientBinaryFrameGet(t *testing.T) {
	rootKeyHex := "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	rootKey, err := ParseRootKey(rootKeyHex)
	if err != nil {
		t.Fatalf("ParseRootKey: %v", err)
	}
	keys, err := DeriveKeys(rootKey)
	if err != nil {
		t.Fatalf("DeriveKeys: %v", err)
	}

	slot1JSON, _ := json.Marshal(SlotDataPayload{
		SchemaVersion: 1,
		Slot:          1,
		InstanceName:  "BinarySlot",
		UpdatedAt:     1795700000999,
		CookieCount:   1,
		DomainCount:   1,
		Cookies: map[string][]SerializedCookie{
			"bin.example.org": {{Name: "sid", Value: "abc", Domain: "bin.example.org", Path: "/", HostOnly: true}},
		},
	})
	encB64 := encryptForTest(t, keys.EncKey, keys.ClientID, 1, 2, slot1JSON)
	encRaw, err := base64.StdEncoding.DecodeString(encB64)
	if err != nil {
		t.Fatalf("decode base64: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept"), BinaryMIME) {
			t.Fatalf("Accept header %q missing %s", r.Header.Get("Accept"), BinaryMIME)
		}
		var req SyncRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		metaBytes, _ := json.Marshal(SyncResponse{
			OK:       true,
			Action:   "get",
			ClientID: req.ClientID,
			Slot:     req.Slot,
			Version:  2,
		})
		frame := make([]byte, 8+len(metaBytes)+len(encRaw))
		copy(frame[:4], "CC01")
		binary.BigEndian.PutUint32(frame[4:8], uint32(len(metaBytes)))
		copy(frame[8:8+len(metaBytes)], metaBytes)
		copy(frame[8+len(metaBytes):], encRaw)

		w.Header().Set("Content-Type", BinaryMIME)
		_, _ = w.Write(frame)
	}))
	defer srv.Close()

	client, err := NewClient(Config{
		ServerURL: srv.URL,
		E2EKey:    rootKeyHex,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	data, ver, err := client.GetSlotData(context.Background(), 1, false)
	if err != nil {
		t.Fatalf("GetSlotData: %v", err)
	}
	if ver != 2 {
		t.Fatalf("version = %d, want 2", ver)
	}
	if data.InstanceName != "BinarySlot" || len(data.Cookies["bin.example.org"]) != 1 {
		t.Fatalf("unexpected decrypted data: %+v", data)
	}
}

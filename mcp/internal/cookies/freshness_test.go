package cookies

import (
	"testing"

	"github.com/sagan/cloudcookie-mcp/internal/cloudcookie"
)

func float64Ptr(v float64) *float64 {
	return &v
}

func TestIsCdnCookieName(t *testing.T) {
	cdnNames := []string{"cf_clearance", "CF_CLEARANCE", "__cf_bm", "cf_chl_2", "cf_chl_custom", "ak_bmsc", "_abck"}
	for _, name := range cdnNames {
		if !IsCdnCookieName(name) {
			t.Errorf("expected %q to be identified as CDN cookie", name)
		}
	}
	nonCdnNames := []string{"session_id", "user_session", "auth_token", "csrftoken"}
	for _, name := range nonCdnNames {
		if IsCdnCookieName(name) {
			t.Errorf("expected %q NOT to be identified as CDN cookie", name)
		}
	}
}

func TestScoreAndCompareFreshnessDesc(t *testing.T) {
	// Slot A has only CDN cookie with huge expirationDate
	scoreA, ok := ScoreCookies([]cloudcookie.SerializedCookie{
		{Name: "cf_clearance", ExpirationDate: float64Ptr(999999)},
	}, 5000)
	if !ok {
		t.Fatal("expected ok=true for non-empty cookies")
	}

	// Slot B has non-CDN cookie with smaller expirationDate
	scoreB, ok := ScoreCookies([]cloudcookie.SerializedCookie{
		{Name: "sid", ExpirationDate: float64Ptr(1000)},
	}, 2000)
	if !ok {
		t.Fatal("expected ok=true for non-empty cookies")
	}

	if CompareFreshnessDesc(scoreA, scoreB) <= 0 {
		t.Fatalf("expected non-CDN cookie (scoreB) to beat CDN-only cookie (scoreA)")
	}

	// Slot C has non-CDN cookie with larger expirationDate than B, even though it also has a smaller CDN cookie
	scoreC, _ := ScoreCookies([]cloudcookie.SerializedCookie{
		{Name: "cf_clearance", ExpirationDate: float64Ptr(500)},
		{Name: "auth", ExpirationDate: float64Ptr(3000)},
	}, 1000)
	if CompareFreshnessDesc(scoreB, scoreC) <= 0 {
		t.Fatalf("expected larger non-CDN expirationDate (scoreC) to beat smaller one (scoreB)")
	}

	// Session cookies (no expirationDate -> 0) tie on exp and fall back to slotUpdatedAt
	sessOld, _ := ScoreCookies([]cloudcookie.SerializedCookie{{Name: "sess"}}, 1000)
	sessNew, _ := ScoreCookies([]cloudcookie.SerializedCookie{{Name: "sess"}}, 2000)
	if CompareFreshnessDesc(sessOld, sessNew) <= 0 {
		t.Fatalf("expected newer slotUpdatedAt to win when expirationDates tie")
	}
}

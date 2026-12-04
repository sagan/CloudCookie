package cookies

import (
	"math"
	"strings"

	"github.com/sagan/cloudcookie-mcp/internal/cloudcookie"
)

var cdnCookieExactNames = map[string]bool{
	"cf_clearance":  true,
	"__cf_bm":       true,
	"_cfuvid":       true,
	"cf_ob_info":    true,
	"cf_use_ob":     true,
	"__cfruid":      true,
	"__cflb":        true,
	"_cf_chl_rc_i":  true,
	"_cf_chl_rc_ni": true,
	"cf_chl_2":      true,
	"cf_chl_prog":   true,
	"ak_bmsc":       true,
	"bm_sz":         true,
	"_abck":         true,
}

// IsCdnCookieName reports whether name is a known CDN/bot-protection cookie
// (e.g. Cloudflare or Akamai) that should be deprioritized when comparing cookie freshness.
func IsCdnCookieName(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	return cdnCookieExactNames[lower] || strings.HasPrefix(lower, "cf_chl_")
}

// FreshnessScore summarizes how fresh a slot's matched cookies are for a target site.
type FreshnessScore struct {
	HasNonCdn     bool
	NonCdnMaxExp  float64
	CdnMaxExp     float64
	SlotUpdatedAt int64
}

// ScoreCookies computes the FreshnessScore for a slice of matched cookies from a slot.
// Returns (score, false) if matched is empty.
func ScoreCookies(matched []cloudcookie.SerializedCookie, slotUpdatedAt int64) (FreshnessScore, bool) {
	if len(matched) == 0 {
		return FreshnessScore{}, false
	}

	score := FreshnessScore{
		NonCdnMaxExp:  math.Inf(-1),
		CdnMaxExp:     math.Inf(-1),
		SlotUpdatedAt: slotUpdatedAt,
	}

	for _, c := range matched {
		exp := 0.0
		if c.ExpirationDate != nil && !math.IsNaN(*c.ExpirationDate) && !math.IsInf(*c.ExpirationDate, 0) {
			exp = *c.ExpirationDate
		}
		if IsCdnCookieName(c.Name) {
			if exp > score.CdnMaxExp {
				score.CdnMaxExp = exp
			}
		} else {
			score.HasNonCdn = true
			if exp > score.NonCdnMaxExp {
				score.NonCdnMaxExp = exp
			}
		}
	}

	return score, true
}

// CompareFreshnessDesc compares two FreshnessScores in descending order of freshness:
// returns < 0 if a is fresher than b, > 0 if b is fresher than a, and 0 if tied.
func CompareFreshnessDesc(a, b FreshnessScore) int {
	if a.HasNonCdn != b.HasNonCdn {
		if a.HasNonCdn {
			return -1
		}
		return 1
	}
	if a.NonCdnMaxExp != b.NonCdnMaxExp {
		if b.NonCdnMaxExp > a.NonCdnMaxExp {
			return 1
		}
		return -1
	}
	if a.CdnMaxExp != b.CdnMaxExp {
		if b.CdnMaxExp > a.CdnMaxExp {
			return 1
		}
		return -1
	}
	if a.SlotUpdatedAt != b.SlotUpdatedAt {
		if b.SlotUpdatedAt > a.SlotUpdatedAt {
			return 1
		}
		return -1
	}
	return 0
}

package models

import (
	"fmt"
	"math"
	"strings"
)

const (
	TrafficModeBoth = "both" // Bidirectional: upload + download (default)
	TrafficModeDown = "down" // Unidirectional: download only (proxy -> client)
	TrafficModeUp   = "up"   // Unidirectional: upload only (client -> proxy)
)

func parseTrafficMode(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case TrafficModeBoth:
		return TrafficModeBoth, true
	case TrafficModeDown:
		return TrafficModeDown, true
	case TrafficModeUp:
		return TrafficModeUp, true
	default:
		return "", false
	}
}

// NormalizePlanTrafficMode validates and normalizes a plan's traffic accounting
// mode. Empty defaults to TrafficModeBoth.
func NormalizePlanTrafficMode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return TrafficModeBoth, nil
	}
	if mode, ok := parseTrafficMode(trimmed); ok {
		return mode, nil
	}
	return "", fmt.Errorf("traffic_mode must be both, down, or up")
}

// NormalizeUserTrafficMode validates and normalizes a user's traffic accounting
// override. Empty means inherit from the user's assigned plan (or default both).
func NormalizeUserTrafficMode(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if mode, ok := parseTrafficMode(trimmed); ok {
		return mode, nil
	}
	return "", fmt.Errorf("traffic_mode must be empty, both, down, or up")
}

// EffectivePlanTrafficMode returns the concrete mode for a plan (default both).
func EffectivePlanTrafficMode(raw string) string {
	if mode, ok := parseTrafficMode(raw); ok {
		return mode
	}
	return TrafficModeBoth
}

// EffectiveUserTrafficMode resolves the effective mode for a user: an explicit
// user-level setting overrides the plan-level setting; otherwise the plan mode
// applies (defaulting to both).
func EffectiveUserTrafficMode(userMode, planMode string) string {
	if mode, ok := parseTrafficMode(userMode); ok {
		return mode
	}
	return EffectivePlanTrafficMode(planMode)
}

// SatAddInt64 adds two non-negative int64 values, saturating at math.MaxInt64.
func SatAddInt64(a, b int64) int64 {
	if a <= 0 {
		if b <= 0 {
			return 0
		}
		return b
	}
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// ResolveUserUsage computes a user's mode-effective used bytes and the
// Subscription-Userinfo (upload, download) components from its stored
// directional and legacy unsplit counters.
//
// When directional and legacy counters are all zero (e.g. a legacy row not yet
// backfilled or populated directly with used_bytes), it falls back to usedBytes.
// Invariant: subUpload + subDownload == effectiveUsed (up to int64 saturation).
func ResolveUserUsage(mode string, usedBytes, upBytes, downBytes, legacyBytes int64) (effectiveUsed, subUpload, subDownload int64) {
	up := max(upBytes, 0)
	down := max(downBytes, 0)
	leg := max(legacyBytes, 0)
	if up == 0 && down == 0 && leg == 0 {
		used := max(usedBytes, 0)
		if EffectivePlanTrafficMode(mode) == TrafficModeUp {
			return used, used, 0
		}
		return used, 0, used
	}
	switch EffectivePlanTrafficMode(mode) {
	case TrafficModeDown:
		eff := SatAddInt64(down, leg)
		return eff, 0, eff
	case TrafficModeUp:
		eff := SatAddInt64(up, leg)
		return eff, eff, 0
	default:
		downTotal := SatAddInt64(down, leg)
		eff := SatAddInt64(up, downTotal)
		return eff, up, downTotal
	}
}

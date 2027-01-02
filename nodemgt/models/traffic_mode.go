package models

import (
	"fmt"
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

package models

import (
	"fmt"
	"math"
)

const MaxTrafficMultiplier = 100.0

// NormalizeTrafficMultiplier validates and normalizes an optional traffic
// multiplier. nil or 1.0 normalizes to nil (the default 1x billing rate),
// while explicit 0.0 is preserved as non-nil to represent 0x (free) billing.
func NormalizeTrafficMultiplier(raw *float64) (*float64, error) {
	if raw == nil {
		return nil, nil
	}
	v := *raw
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 || v > MaxTrafficMultiplier {
		return nil, fmt.Errorf("traffic_multiplier must be between 0 and %.0f", MaxTrafficMultiplier)
	}
	rounded := math.Round(v*100) / 100
	if v > 0 && rounded == 0 {
		return nil, fmt.Errorf("traffic_multiplier must be 0 or at least 0.01")
	}
	if rounded == 0 {
		rounded = 0 // clear negative zero
	}
	if rounded == 1 {
		return nil, nil
	}
	return &rounded, nil
}

func EffectiveTrafficMultiplier(raw *float64) float64 {
	if raw == nil {
		return 1
	}
	v := *raw
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 1
	}
	if v > MaxTrafficMultiplier {
		return MaxTrafficMultiplier
	}
	rounded := math.Round(v*100) / 100
	if rounded == 0 {
		if v > 0 {
			return 0.01
		}
		return 0
	}
	return rounded
}

func CombineTrafficMultipliers(nodeMult, userMult float64) float64 {
	n := EffectiveTrafficMultiplier(&nodeMult)
	u := EffectiveTrafficMultiplier(&userMult)
	if n == 0 || u == 0 {
		return 0
	}
	if n == 1 {
		return u
	}
	if u == 1 {
		return n
	}
	return math.Round(n*u*10000) / 10000
}

func ScaleTrafficBytes(raw int64, multiplier float64) int64 {
	if raw <= 0 {
		return 0
	}
	if math.IsNaN(multiplier) || math.IsInf(multiplier, 0) {
		return raw
	}
	if multiplier <= 0 {
		return 0
	}
	if multiplier == 1 {
		return raw
	}
	scaled := math.Round(float64(raw) * multiplier)
	if scaled >= float64(math.MaxInt64) {
		return math.MaxInt64
	}
	if scaled <= 0 {
		return 0
	}
	return int64(scaled)
}

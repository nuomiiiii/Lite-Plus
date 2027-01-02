package models

import (
	"math"
	"testing"
)

func TestResolveUserUsage(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		used      int64
		up        int64
		down      int64
		legacy    int64
		wantEff   int64
		wantSubUp int64
		wantSubDn int64
	}{
		{
			name: "split both",
			mode: TrafficModeBoth, used: 1000, up: 300, down: 700, legacy: 0,
			wantEff: 1000, wantSubUp: 300, wantSubDn: 700,
		},
		{
			name: "split down ignores upload",
			mode: TrafficModeDown, used: 1000, up: 300, down: 700, legacy: 0,
			wantEff: 700, wantSubUp: 0, wantSubDn: 700,
		},
		{
			name: "split up ignores download",
			mode: TrafficModeUp, used: 1000, up: 300, down: 700, legacy: 0,
			wantEff: 300, wantSubUp: 300, wantSubDn: 0,
		},
		{
			name: "upload only in down mode bills zero",
			mode: TrafficModeDown, used: 0, up: 500, down: 0, legacy: 0,
			wantEff: 0, wantSubUp: 0, wantSubDn: 0,
		},
		{
			name: "upload only switched to both bills upload",
			mode: TrafficModeBoth, used: 0, up: 500, down: 0, legacy: 0,
			wantEff: 500, wantSubUp: 500, wantSubDn: 0,
		},
		{
			name: "mixed with legacy in both",
			mode: TrafficModeBoth, used: 0, up: 300, down: 700, legacy: 1000,
			wantEff: 2000, wantSubUp: 300, wantSubDn: 1700,
		},
		{
			name: "mixed with legacy in down",
			mode: TrafficModeDown, used: 0, up: 300, down: 700, legacy: 1000,
			wantEff: 1700, wantSubUp: 0, wantSubDn: 1700,
		},
		{
			name: "mixed with legacy in up",
			mode: TrafficModeUp, used: 0, up: 300, down: 700, legacy: 1000,
			wantEff: 1300, wantSubUp: 1300, wantSubDn: 0,
		},
		{
			name: "unmigrated legacy fallback both",
			mode: TrafficModeBoth, used: 1234, up: 0, down: 0, legacy: 0,
			wantEff: 1234, wantSubUp: 0, wantSubDn: 1234,
		},
		{
			name: "unmigrated legacy fallback down",
			mode: TrafficModeDown, used: 1234, up: 0, down: 0, legacy: 0,
			wantEff: 1234, wantSubUp: 0, wantSubDn: 1234,
		},
		{
			name: "unmigrated legacy fallback up",
			mode: TrafficModeUp, used: 1234, up: 0, down: 0, legacy: 0,
			wantEff: 1234, wantSubUp: 1234, wantSubDn: 0,
		},
		{
			name: "negative inputs clamped to zero",
			mode: TrafficModeBoth, used: -5, up: -1, down: -2, legacy: -3,
			wantEff: 0, wantSubUp: 0, wantSubDn: 0,
		},
		{
			name: "overflow saturates at MaxInt64",
			mode: TrafficModeBoth, used: 0, up: math.MaxInt64 - 10, down: 50, legacy: 0,
			wantEff: math.MaxInt64, wantSubUp: math.MaxInt64 - 10, wantSubDn: 50,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			eff, subUp, subDn := ResolveUserUsage(tc.mode, tc.used, tc.up, tc.down, tc.legacy)
			if eff != tc.wantEff || subUp != tc.wantSubUp || subDn != tc.wantSubDn {
				t.Fatalf("ResolveUserUsage(%q, %d, %d, %d, %d) = (%d, %d, %d), want (%d, %d, %d)",
					tc.mode, tc.used, tc.up, tc.down, tc.legacy,
					eff, subUp, subDn, tc.wantEff, tc.wantSubUp, tc.wantSubDn)
			}
			if tc.name != "overflow saturates at MaxInt64" && subUp+subDn != eff {
				t.Fatalf("invariant broken: subUp(%d) + subDn(%d) != eff(%d)", subUp, subDn, eff)
			}
		})
	}
}

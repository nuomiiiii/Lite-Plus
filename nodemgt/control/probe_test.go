package control

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nuomiiiii/lite/nodemgt/store"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
)

func TestProbeOutboundLifecycleAndSpoofProtection(t *testing.T) {
	prevOnline := probeIsAgentOnline
	prevDispatch := probeDispatchEvent
	defer func() {
		probeIsAgentOnline = prevOnline
		probeDispatchEvent = prevDispatch
	}()

	// Offline node fails immediately.
	probeIsAgentOnline = func(string) bool { return false }
	res := ProbeOutbound(context.Background(), "node-a", "sing-box", "ob-1", 2*time.Second)
	if res.OK || res.Error != "node offline" {
		t.Fatalf("expected node offline, got %+v", res)
	}

	// Online node: reject cross-node spoof, then accept real node result.
	probeIsAgentOnline = func(uuid string) bool { return uuid == "node-a" }
	probeDispatchEvent = func(nodeUUID, method string, params any) bool {
		if method != v2.MethodNodemgtProbe {
			t.Errorf("expected probe to use %q (not nodemgt.control), got %q", v2.MethodNodemgtProbe, method)
		}
		m, _ := params.(map[string]any)
		opID, _ := m["operation_id"].(string)
		go func() {
			handled, err := CompleteProbe("node-b", opID, "applied", "", 1, 204, "")
			if !handled || !errors.Is(err, store.ErrForbidden) {
				t.Errorf("expected cross-node spoof rejection, got handled=%v err=%v", handled, err)
			}
			handled, err = CompleteProbe("", opID, "applied", "", 1, 204, "")
			if !handled || !errors.Is(err, store.ErrForbidden) {
				t.Errorf("expected empty-node spoof rejection, got handled=%v err=%v", handled, err)
			}
			handled, err = CompleteProbe("node-a", opID, "applied", "", 73, 204, "")
			if !handled || err != nil {
				t.Errorf("expected legitimate probe completion, got handled=%v err=%v", handled, err)
			}
		}()
		return true
	}

	res = ProbeOutbound(context.Background(), "node-a", "sing-box", "ob-1", 3*time.Second)
	if !res.OK || res.LatencyMS != 73 || res.StatusCode != 204 || res.Error != "" {
		t.Fatalf("unexpected probe result: %+v", res)
	}

	// Unknown operation ID is not handled by CompleteProbe.
	handled, err := CompleteProbe("node-a", "not-a-probe", "applied", "", 10, 204, "")
	if handled || err != nil {
		t.Fatalf("expected unknown opID to pass through, got handled=%v err=%v", handled, err)
	}

	// Empty applied reply (latency=0, status_code=0) must not be treated as OK.
	probeDispatchEvent = func(nodeUUID, method string, params any) bool {
		m, _ := params.(map[string]any)
		opID, _ := m["operation_id"].(string)
		go func() {
			_, _ = CompleteProbe("node-a", opID, "applied", "", 0, 0, "")
		}()
		return true
	}
	res = ProbeOutbound(context.Background(), "node-a", "sing-box", "ob-1", 3*time.Second)
	if res.OK || res.Error == "" {
		t.Fatalf("expected empty probe result to fail, got %+v", res)
	}
}

func TestReverseProbeRequiresObservedPublicIP(t *testing.T) {
	prevOnline, prevDispatch := probeIsAgentOnline, probeDispatchEvent
	t.Cleanup(func() { probeIsAgentOnline, probeDispatchEvent = prevOnline, prevDispatch })
	probeIsAgentOnline = func(node string) bool { return node == "portal" }
	for _, test := range []struct {
		ip string
		ok bool
	}{
		{ip: "203.0.113.5", ok: true},
		{ip: "2001:db8::5", ok: true},
		{ip: "fe80::5"},
		{ip: ""},
		{ip: "192.168.0.1"},
		{ip: "100.64.1.1"},
	} {
		t.Run(test.ip, func(t *testing.T) {
			probeDispatchEvent = func(node, method string, params any) bool {
				body := params.(map[string]any)
				payload := body["payload"].(map[string]any)
				if node != "portal" || method != v2.MethodNodemgtProbe || body["kind"] != v2.ProbeVLESSReverse ||
					payload["chain_id"] != "reverse-1" || payload["revision"] != "current" {
					t.Fatalf("unexpected reverse probe target: %s %s %+v", node, method, params)
				}
				handled, err := CompleteProbe(node, body["operation_id"].(string), "applied", "", 10, 200, test.ip)
				if !handled || err != nil {
					t.Fatalf("failed to complete reverse probe: %v", err)
				}
				return true
			}
			result := ProbeReverse(context.Background(), "portal", "reverse-1", "current", time.Second)
			if result.OK != test.ok || (result.OK && result.ExitIP != test.ip) || (!result.OK && result.ExitIP != "") {
				t.Fatalf("unexpected result: %+v", result)
			}
		})
	}
}

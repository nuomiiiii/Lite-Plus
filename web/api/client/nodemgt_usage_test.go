package client

import (
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/nuomiiiii/lite/database/dbcore"
	nmmodels "github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
)

func TestHandleV2RPCNodemgtUsageIgnoresUnownedAndHonorsResetGen(t *testing.T) {
	ensurePresenceTestDB(t)
	st := store.New(dbcore.GetDBInstance())
	if err := st.Migrate(); err != nil {
		t.Fatalf("migrate nodemgt tables: %v", err)
	}

	inbound := &nmmodels.Inbound{
		ID:       "in-usage-rpc-1",
		NodeUUID: "node-usage-rpc-1",
		Name:     "vless-1",
		Protocol: "vless",
		Port:     443,
		Enabled:  true,
	}
	if err := st.UpsertInbound(inbound); err != nil {
		t.Fatalf("upsert inbound: %v", err)
	}
	user := &nmmodels.NodeUser{
		ID:              "user-usage-rpc-1",
		Username:        "rpc-usage-user",
		Status:          nmmodels.UserActive,
		TrafficResetGen: 2,
	}
	if err := st.UpsertUser(user); err != nil {
		t.Fatalf("upsert user: %v", err)
	}
	if err := st.EnsureGrant(user.ID, inbound.ID); err != nil {
		t.Fatalf("ensure grant: %v", err)
	}

	// 1. Unowned node -> ErrForbidden internally, but RPC returns success{status: "ignored"}
	// so older and newer agents never wedge their pending-usage queue.
	resp := handleV2RPC("node-other-unowned", v2.Request{
		JSONRPC: v2.Version,
		ID:      "u-forbid",
		Method:  v2.MethodNodemgtUsage,
		Params: map[string]any{
			"user_id":  user.ID,
			"bytes":    1024,
			"batch_id": "b-forbid",
		},
	}, false)
	if resp.Error != nil {
		t.Fatalf("expected ignored success for unowned node, got error: %+v", resp.Error)
	}
	if m, ok := resp.Result.(gin.H); !ok || m["status"] != "ignored" {
		t.Fatalf("expected status=ignored for unowned node, got %#v", resp.Result)
	}

	// 2. Unknown / deleted user -> ErrNotFound internally, returns status="ignored".
	resp = handleV2RPC(inbound.NodeUUID, v2.Request{
		JSONRPC: v2.Version,
		ID:      "u-missing",
		Method:  v2.MethodNodemgtUsage,
		Params: map[string]any{
			"user_id":  "user-does-not-exist",
			"bytes":    1024,
			"batch_id": "b-missing",
		},
	}, false)
	if resp.Error != nil {
		t.Fatalf("expected ignored success for missing user, got error: %+v", resp.Error)
	}
	if m, ok := resp.Result.(gin.H); !ok || m["status"] != "ignored" {
		t.Fatalf("expected status=ignored for missing user, got %#v", resp.Result)
	}

	// 3. Stale reset_gen (< user.TrafficResetGen) -> accepted without mutating used_bytes.
	resp = handleV2RPC(inbound.NodeUUID, v2.Request{
		JSONRPC: v2.Version,
		ID:      "u-stale",
		Method:  v2.MethodNodemgtUsage,
		Params: map[string]any{
			"user_id":   user.ID,
			"bytes":     2048,
			"batch_id":  "b-stale",
			"reset_gen": 1,
		},
	}, false)
	if resp.Error != nil {
		t.Fatalf("unexpected error for stale reset_gen: %+v", resp.Error)
	}
	got, err := st.GetUser(user.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if got.UsedBytes != 0 {
		t.Fatalf("stale reset_gen must not add usage, got %d", got.UsedBytes)
	}

	// 4. Current reset_gen (== user.TrafficResetGen) -> recorded normally.
	resp = handleV2RPC(inbound.NodeUUID, v2.Request{
		JSONRPC: v2.Version,
		ID:      "u-current",
		Method:  v2.MethodNodemgtUsage,
		Params: map[string]any{
			"user_id":   user.ID,
			"bytes":     4096,
			"batch_id":  "b-current",
			"reset_gen": 2,
		},
	}, false)
	if resp.Error != nil {
		t.Fatalf("unexpected error for current reset_gen: %+v", resp.Error)
	}
	got, err = st.GetUser(user.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if got.UsedBytes != 4096 {
		t.Fatalf("expected used_bytes=4096, got %d", got.UsedBytes)
	}

	// 5. Split directional usage on a down-only user: upload-only batch (bytes=0,
	// up_bytes=1000) records upload without incrementing billed used_bytes.
	user.TrafficMode = nmmodels.TrafficModeDown
	if err := st.SaveUserProfileWithOptions(user, false, true); err != nil {
		t.Fatalf("set traffic_mode=down: %v", err)
	}
	resp = handleV2RPC(inbound.NodeUUID, v2.Request{
		JSONRPC: v2.Version,
		ID:      "u-split-up-only",
		Method:  v2.MethodNodemgtUsage,
		Params: map[string]any{
			"user_id":   user.ID,
			"bytes":     0,
			"up_bytes":  1000,
			"batch_id":  "b-split-up",
			"reset_gen": 2,
		},
	}, false)
	if resp.Error != nil {
		t.Fatalf("unexpected error for upload-only split batch: %+v", resp.Error)
	}
	got, err = st.GetUser(user.ID)
	if err != nil {
		t.Fatalf("get user: %v", err)
	}
	if got.UsedUpBytes != 1000 || got.UsedDownBytes != 0 || got.UsedLegacyBytes != 4096 || got.UsedBytes != 4096 {
		t.Fatalf("unexpected counters after upload-only batch: up=%d down=%d legacy=%d used=%d",
			got.UsedUpBytes, got.UsedDownBytes, got.UsedLegacyBytes, got.UsedBytes)
	}

	// 6. Negative split bytes are rejected with JSON-RPC InvalidParams (-32602).
	resp = handleV2RPC(inbound.NodeUUID, v2.Request{
		JSONRPC: v2.Version,
		ID:      "u-neg",
		Method:  v2.MethodNodemgtUsage,
		Params: map[string]any{
			"user_id":  user.ID,
			"bytes":    0,
			"up_bytes": -10,
			"batch_id": "b-neg",
		},
	}, false)
	if resp.Error == nil || resp.Error.Code != -32602 {
		t.Fatalf("expected RPC error -32602 for negative up_bytes, got err=%+v result=%#v", resp.Error, resp.Result)
	}
}

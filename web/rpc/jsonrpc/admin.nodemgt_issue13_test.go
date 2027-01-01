package jsonrpc

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func TestUserReorderSyncsSubscriptionListAndMultiplierUpsert(t *testing.T) {
	st := nodemgtST()
	nodeUUID := uuid.NewString()
	u1 := &models.NodeUser{NodeUUID: nodeUUID, Username: "sort-a-" + uuid.NewString()[:6]}
	u2 := &models.NodeUser{NodeUUID: nodeUUID, Username: "sort-b-" + uuid.NewString()[:6]}
	require.NoError(t, st.UpsertUser(u1))
	require.NoError(t, st.UpsertUser(u2))
	t.Cleanup(func() {
		_ = st.DeleteUser(u1.ID)
		_ = st.DeleteUser(u2.ID)
	})

	ctx := rpc.NewContextWithMeta(context.Background(), &rpc.ContextMeta{
		Principal:    rpc.NewUserPrincipal("admin-1"),
		Permission:   rpc.RoleAdmin,
		UserUUID:     "admin-1",
		SessionToken: "test-session",
	})

	_, rpcErr := nodemgtUserReorder(ctx, &rpc.JsonRpcRequest{
		Params: map[string]any{"ids": []string{u2.ID, u1.ID}},
	})
	require.Nil(t, rpcErr)

	subRes, rpcErr := nodemgtSubList(ctx, &rpc.JsonRpcRequest{})
	require.Nil(t, rpcErr)
	subRows := subRes.([]map[string]any)
	idx1, idx2 := -1, -1
	for i, row := range subRows {
		if row["user_id"] == u1.ID {
			idx1 = i
		}
		if row["user_id"] == u2.ID {
			idx2 = i
		}
	}
	require.NotEqual(t, -1, idx1)
	require.NotEqual(t, -1, idx2)
	require.Less(t, idx2, idx1, "subscription list must follow reordered user list")

	// Set traffic multiplier to 2.5 via upsert, then keep when omitted, then set 0, then reset to 1.
	_, rpcErr = nodemgtUserUpsert(ctx, &rpc.JsonRpcRequest{
		Params: map[string]any{"id": u1.ID, "username": u1.Username, "traffic_multiplier": 2.5},
	})
	require.Nil(t, rpcErr)
	got, err := st.GetUser(u1.ID)
	require.NoError(t, err)
	require.NotNil(t, got.TrafficMultiplier)
	require.Equal(t, 2.5, *got.TrafficMultiplier)

	// Omitting traffic_multiplier preserves existing value.
	_, rpcErr = nodemgtUserUpsert(ctx, &rpc.JsonRpcRequest{
		Params: map[string]any{"id": u1.ID, "username": u1.Username},
	})
	require.Nil(t, rpcErr)
	got, _ = st.GetUser(u1.ID)
	require.NotNil(t, got.TrafficMultiplier)
	require.Equal(t, 2.5, *got.TrafficMultiplier)

	// Explicit 0x multiplier is preserved.
	_, rpcErr = nodemgtUserUpsert(ctx, &rpc.JsonRpcRequest{
		Params: map[string]any{"id": u1.ID, "username": u1.Username, "traffic_multiplier": 0},
	})
	require.Nil(t, rpcErr)
	got, _ = st.GetUser(u1.ID)
	require.NotNil(t, got.TrafficMultiplier)
	require.Equal(t, 0.0, *got.TrafficMultiplier)

	// Resetting to 1 normalizes to nil (default 1x).
	_, rpcErr = nodemgtUserUpsert(ctx, &rpc.JsonRpcRequest{
		Params: map[string]any{"id": u1.ID, "username": u1.Username, "traffic_multiplier": 1},
	})
	require.Nil(t, rpcErr)
	got, _ = st.GetUser(u1.ID)
	require.Nil(t, got.TrafficMultiplier)

	// Negative multiplier rejected.
	_, rpcErr = nodemgtUserUpsert(ctx, &rpc.JsonRpcRequest{
		Params: map[string]any{"id": u1.ID, "username": u1.Username, "traffic_multiplier": -1},
	})
	require.NotNil(t, rpcErr)
}

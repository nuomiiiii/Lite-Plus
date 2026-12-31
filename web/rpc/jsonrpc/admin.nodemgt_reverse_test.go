package jsonrpc

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/pkg/rpc"
	"github.com/stretchr/testify/require"
)

func TestReverseChainRequiresCapableAgents(t *testing.T) {
	st := nodemgtST()
	source := &models.Inbound{
		NodeUUID: uuid.NewString(), Core: models.CoreXray, Name: "entry", Protocol: "vless",
		Listen: "127.0.0.1", Port: 18443, Enabled: true,
		SettingsJSON: `{"share_strategy":"other","public_host":"203.0.113.4","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`,
	}
	require.NoError(t, st.UpsertInbound(source))
	t.Cleanup(func() { _ = st.DeleteInbound(source.ID) })
	for _, tc := range []struct {
		mode string
		ids  []string
		want string
	}{
		{"reverse", []string{source.ID}, "chain_reverse_agent_required"},
		{" reverse ", []string{source.ID}, "chain_reverse_agent_required"},
		{"reverse", []string{source.ID, source.ID}, "chain_reverse_endpoints"},
	} {
		_, err := nodemgtChainUpsert(context.Background(), &rpc.JsonRpcRequest{
			Params: map[string]any{
				"mode": tc.mode, "home_node_uuid": uuid.NewString(),
				"source_inbound_ids": tc.ids, "enabled": true,
			},
		})
		require.NotNil(t, err)
		require.Contains(t, err.Message, tc.want)
	}
}

func TestReverseDeliveryKeepsLatestConfigResult(t *testing.T) {
	st := nodemgtST()
	node := uuid.NewString()
	t.Cleanup(func() { st.DB().Where("node_uuid = ?", node).Delete(&models.ControlCommand{}) })
	start := time.Now().UTC()
	for i, command := range []models.ControlCommand{
		{Kind: "applyConfig", Status: models.CmdApplied},
		{Kind: "applyConfig", Status: models.CmdFailed, LastError: "config failed"},
		{Kind: "needCSR", Status: models.CmdApplied},
	} {
		command.NodeUUID, command.CreatedAt = node, start.Add(time.Duration(i)*time.Second)
		require.NoError(t, st.EnqueueCommand(&command))
	}
	for _, include := range []bool{false, true} {
		result, err := nodemgtControlStatus(context.Background(), &rpc.JsonRpcRequest{
			Params: map[string]any{"include_config": include},
		})
		require.Nil(t, err)
		var found map[string]any
		for _, row := range result.([]map[string]any) {
			if row["node_uuid"] == node {
				found = row
			}
		}
		require.Equal(t, "needCSR", found["kind"])
		require.Equal(t, "applied", found["status"])
		if !include {
			require.NotContains(t, found, "latest_config")
			continue
		}
		config, ok := found["latest_config"].(map[string]any)
		require.True(t, ok)
		require.Equal(t, "applyConfig", config["kind"])
		require.Equal(t, "failed", config["status"])
		require.Equal(t, "config failed", config["last_error"])
		require.NotContains(t, config, "payload_json")
	}
}

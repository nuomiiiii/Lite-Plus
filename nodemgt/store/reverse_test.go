package store

import (
	"encoding/json"
	"testing"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/secretcrypt"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/stretchr/testify/require"
)

func TestReverseForwardSnapshotsAndLifecycle(t *testing.T) {
	st := testDB(t)
	source := testInbound("portal", "Return home", "vless", "203.0.113.4", 8443)
	source.SettingsJSON = `{"share_strategy":"other","public_host":"203.0.113.4","public_port":443,"transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com","reality_short_id":"ab,cd","flow":"xtls-rprx-vision"}`
	require.NoError(t, st.UpsertInbound(source))
	in := ChainUpsert{Mode: "reverse", HomeNodeUUID: "home", SourceInboundIDs: []string{source.ID}}
	row, nodes, err := st.UpsertChain(in)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"portal", "home"}, nodes)
	require.Len(t, row.Sources, 1)
	require.Empty(t, row.Landings)
	require.Contains(t, row.ReverseSecret, secretcrypt.Prefix)
	detail, err := json.Marshal(row)
	require.NoError(t, err)
	require.NotContains(t, string(detail), row.ReverseSecret)
	portal, err := st.NodeSnapshot("portal")
	require.NoError(t, err)
	home, err := st.NodeSnapshot("home")
	require.NoError(t, err)
	publicSide := portal["reverse_forwards"].([]v2.ReverseForward)[0]
	homeSide := home["reverse_forwards"].([]v2.ReverseForward)[0]
	require.Equal(t, publicSide.UUID, homeSide.UUID)
	require.Equal(t, source.ID, publicSide.InboundID)
	require.Empty(t, publicSide.Address)
	require.Equal(t, "203.0.113.4", homeSide.Address)
	require.Equal(t, 443, homeSide.Port)
	require.Equal(t, "ab", homeSide.ShortID)
	require.Empty(t, home["inbounds"])
	require.Empty(t, portal["users"])
	require.Equal(t, "block", routeRuleOutboundID(portal["routes"].([]models.Route)[0].RuleJSON))

	in.ID, in.HomeNodeUUID = row.ID, "new-home"
	_, nodes, err = st.UpsertChain(in)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"portal", "home", "new-home"}, nodes)
	home, err = st.NodeSnapshot("home")
	require.NoError(t, err)
	require.NotContains(t, home, "reverse_forwards")
	portal, err = st.NodeSnapshot("portal")
	require.NoError(t, err)
	require.NotEqual(t, publicSide.UUID, portal["reverse_forwards"].([]v2.ReverseForward)[0].UUID)

	in.Enabled = ptrBool(false)
	_, _, err = st.UpsertChain(in)
	require.NoError(t, err)
	portal, err = st.NodeSnapshot("portal")
	require.NoError(t, err)
	disabled := portal["reverse_forwards"].([]v2.ReverseForward)[0]
	require.False(t, disabled.Enabled)
	require.Empty(t, disabled.UUID)
	home, err = st.NodeSnapshot("new-home")
	require.NoError(t, err)
	require.NotContains(t, home, "reverse_forwards")

	nodes, err = st.DeleteChain(row.ID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"portal", "new-home"}, nodes)
	after, err := st.GetInbound(source.ID)
	require.NoError(t, err)
	require.False(t, after.Enabled)
}

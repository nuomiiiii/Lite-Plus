package store

import (
	"encoding/json"
	"testing"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/stretchr/testify/require"
)

func testInbound(node, name, proto, host string, port int) *models.Inbound {
	settings, _ := json.Marshal(map[string]any{
		"share_strategy": "other",
		"public_host":    host,
		"transport":      "tcp",
		"security":       "none",
	})
	return &models.Inbound{
		NodeUUID:     node,
		Core:         models.CoreXray,
		Name:         name,
		Protocol:     proto,
		Listen:       "0.0.0.0",
		Port:         port,
		SettingsJSON: string(settings),
		Enabled:      true,
	}
}

func ptrBool(v bool) *bool { return &v }

func TestForwardChainManyToOne(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA := testInbound("front-a", "HK-A", "vless", "a.example.com", 8443)
	frontB := testInbound("front-b", "JP-B", "vmess", "b.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))

	view, nodes, err := st.UpsertChain(ChainUpsert{
		Name:              "US exit",
		Strategy:          chainStrategyNone,
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.Equal(t, chainStrategyNone, view.Strategy)
	require.False(t, view.BackupDirect)
	require.False(t, view.FallbackDirect)
	require.Len(t, view.Sources, 2)
	require.Len(t, view.Landings, 1)
	require.ElementsMatch(t, []string{"front-a", "front-b", "land"}, nodes)

	users, err := st.ListUserViews("")
	require.NoError(t, err)
	require.Empty(t, users)
	relay, err := st.relayUserForInbound(landing.ID)
	require.NoError(t, err)
	require.Equal(t, models.UserKindRelay, relay.Kind)
	require.Equal(t, models.RelayUsernamePrefix, relay.Username)

	outbounds, err := st.ListOutbounds("")
	require.NoError(t, err)
	require.Len(t, outbounds, 2)
	routes, err := st.ListRoutes("")
	require.NoError(t, err)
	require.Len(t, routes, 2)
	for _, row := range outbounds {
		require.True(t, settingsFlag(row.SettingsJSON, "chain_managed"))
		require.Equal(t, "land.example.com", settingsString(row.SettingsJSON, "address"))
		require.Equal(t, landing.ID, settingsString(row.SettingsJSON, "landing_inbound_id"))
	}
}

func TestForwardChainOnlyPushesTouchedLineNodes(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA := testInbound("front-a", "HK-A", "vless", "a.example.com", 8443)
	frontB := testInbound("front-b", "JP-B", "vmess", "b.example.com", 8443)
	frontC := testInbound("front-c", "SG-C", "vless", "c.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))
	require.NoError(t, st.UpsertInbound(frontC))

	view, nodes, err := st.UpsertChain(ChainUpsert{
		Name:              "US exit",
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"front-a", "front-b", "land"}, nodes)

	_, nodes, err = st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		Name:              "US exit",
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.Empty(t, nodes)

	_, nodes, err = st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		Name:              "US exit",
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID, frontC.ID},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"front-c"}, nodes)

	_, nodes, err = st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		Name:              "US exit",
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontB.ID, frontC.ID},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"front-a"}, nodes)
}

func TestForwardChainChangeLandingPushesSources(t *testing.T) {
	st := testDB(t)
	landA := testInbound("land-a", "US-A", "vless", "a.example.com", 443)
	landB := testInbound("land-b", "US-B", "vless", "b.example.com", 443)
	frontA := testInbound("front-a", "HK-A", "vless", "a.example.com", 8443)
	frontB := testInbound("front-b", "JP-B", "vless", "b.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landA))
	require.NoError(t, st.UpsertInbound(landB))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))

	view, _, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landA.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)

	_, nodes, err := st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		LandingInboundIDs: []string{landB.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"front-a", "front-b", "land-b"}, nodes)
}

func TestSyncSourceInboundDoesNotPushSiblingLines(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA := testInbound("front-a", "HK-A", "vless", "a.example.com", 8443)
	frontB := testInbound("front-b", "JP-B", "vless", "b.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))
	_, _, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)

	frontA.Port = 9443
	require.NoError(t, st.UpsertInbound(frontA))
	nodes, err := st.SyncChainsForLanding(frontA.ID)
	require.NoError(t, err)
	require.Empty(t, nodes)
}

func TestForwardChainToggleEnabledPushesSourcesOnly(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA := testInbound("front-a", "HK-A", "vless", "a.example.com", 8443)
	frontB := testInbound("front-b", "JP-B", "vless", "b.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))
	view, _, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	off := false
	_, nodes, err := st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
		Enabled:           &off,
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"front-a", "front-b"}, nodes)
}

func TestForwardChainSameNodeAddLinePushesOnlyNewNode(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA1 := testInbound("front-a", "HK-1", "vless", "a1.example.com", 8443)
	frontA2 := testInbound("front-a", "HK-2", "vless", "a2.example.com", 8444)
	frontB := testInbound("front-b", "JP-B", "vless", "b.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA1))
	require.NoError(t, st.UpsertInbound(frontA2))
	require.NoError(t, st.UpsertInbound(frontB))
	view, nodes, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA1.ID, frontA2.ID},
	})
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"front-a", "land"}, nodes)
	_, nodes, err = st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA1.ID, frontA2.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"front-b"}, nodes)
}

func TestForwardChainConsolidatingRelayPushesLanding(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA := testInbound("front-a", "HK-A", "vless", "a.example.com", 8443)
	frontB := testInbound("front-b", "JP-B", "vless", "b.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))
	view, _, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	extra := &models.NodeUser{Username: "__relay__old", Kind: models.UserKindRelay, Status: models.UserActive, DisplayName: "old"}
	require.NoError(t, st.UpsertUser(extra))
	require.NoError(t, st.EnsureGrant(extra.ID, landing.ID))
	_, nodes, err := st.UpsertChain(ChainUpsert{
		ID:                view.ID,
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"land"}, nodes)
	_, err = st.GetUser(extra.ID)
	require.Error(t, err)
}

func TestForwardChainSharesOneRelayUser(t *testing.T) {
	st := testDB(t)
	landA := testInbound("land-a", "US-A", "vless", "a.example.com", 443)
	landB := testInbound("land-b", "US-B", "vless", "b.example.com", 443)
	front := testInbound("front", "HK", "vless", "hk.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landA))
	require.NoError(t, st.UpsertInbound(landB))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{
		Strategy:          chainStrategyURLTest,
		LandingInboundIDs: []string{landA.ID, landB.ID},
		SourceInboundIDs:  []string{front.ID},
	})
	require.NoError(t, err)
	a, err := st.relayUserForInbound(landA.ID)
	require.NoError(t, err)
	b, err := st.relayUserForInbound(landB.ID)
	require.NoError(t, err)
	require.Equal(t, a.ID, b.ID)
	require.Equal(t, models.RelayUsernamePrefix, a.Username)
	views, err := st.ListUserViews("")
	require.NoError(t, err)
	require.Empty(t, views)
	_, err = st.EnsureSubscription(a.ID)
	require.Error(t, err)
	require.NoError(t, st.UpsertSubscription(&models.Subscription{UserID: a.ID, Format: "xray", Enabled: true}))
	require.NoError(t, st.HideRelaySubscriptions())
	subs, err := st.ListSubscriptions()
	require.NoError(t, err)
	for _, row := range subs {
		require.NotEqual(t, a.ID, row.UserID)
	}
}

func TestForwardChainSharesOutboundOnSameNode(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	frontA := testInbound("front", "HK-1", "vless", "a.example.com", 8443)
	frontB := testInbound("front", "HK-2", "vless", "a.example.com", 8444)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(frontA))
	require.NoError(t, st.UpsertInbound(frontB))

	view, _, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{frontA.ID, frontB.ID},
	})
	require.NoError(t, err)
	require.Len(t, view.Sources, 2)
	require.Equal(t, view.Sources[0].OutboundID, view.Sources[1].OutboundID)
	require.NotEqual(t, view.Sources[0].RouteID, view.Sources[1].RouteID)
	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
}

func TestForwardChainRejectsXrayHy2(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "hysteria2", "land.example.com", 443)
	landing.Core = models.CoreSingBox
	landing.SettingsJSON = `{"share_strategy":"other","public_host":"land.example.com","transport":"quic","security":"tls"}`
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_core_mismatch")
}

func TestForwardChainRejectsCycleAndBusySource(t *testing.T) {
	st := testDB(t)
	a := testInbound("n1", "A", "vless", "a.example.com", 443)
	b := testInbound("n2", "B", "vless", "b.example.com", 443)
	c := testInbound("n3", "C", "vless", "c.example.com", 443)
	require.NoError(t, st.UpsertInbound(a))
	require.NoError(t, st.UpsertInbound(b))
	require.NoError(t, st.UpsertInbound(c))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{b.ID}, SourceInboundIDs: []string{a.ID}})
	require.NoError(t, err)
	_, _, err = st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{a.ID}, SourceInboundIDs: []string{b.ID}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_cycle")
	_, _, err = st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{c.ID}, SourceInboundIDs: []string{a.ID}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_source_in_use")
}

func TestForwardChainSyncsLandingAddress(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "old.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{front.ID},
	})
	require.NoError(t, err)
	landing.SettingsJSON = `{"share_strategy":"other","public_host":"new.example.com","transport":"tcp","security":"none"}`
	require.NoError(t, st.UpsertInbound(landing))
	nodes, err := st.SyncChainsForLanding(landing.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"front"}, nodes)
	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Equal(t, "new.example.com", settingsString(outbounds[0].SettingsJSON, "address"))
}

func TestForwardChainDeleteCleansManagedRows(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	view, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	_, err = st.DeleteChain(view.ID)
	require.NoError(t, err)
	outbounds, err := st.ListOutbounds("")
	require.NoError(t, err)
	require.Empty(t, outbounds)
	routes, err := st.ListRoutes("")
	require.NoError(t, err)
	require.Empty(t, routes)
	require.Error(t, st.DeleteOutbound("missing"))
}

func TestDeleteInboundRemovesChain(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	require.NoError(t, st.DeleteInbound(front.ID))
	views, err := st.ListChainViews("")
	require.NoError(t, err)
	require.Empty(t, views)
	outbounds, err := st.ListOutbounds("")
	require.NoError(t, err)
	require.Empty(t, outbounds)
}

func TestChainManagedOutboundCannotDeleteDirectly(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	view, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	err = st.DeleteOutbound(view.Sources[0].OutboundID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_managed")
	err = st.DeleteRoute(view.Sources[0].RouteID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_managed")
}

func TestForwardChainMultiLandingFailover(t *testing.T) {
	st := testDB(t)
	landA := testInbound("land-a", "US", "vless", "a.example.com", 443)
	landB := testInbound("land-b", "JP", "vless", "b.example.com", 443)
	front := testInbound("front", "HK", "vless", "hk.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landA))
	require.NoError(t, st.UpsertInbound(landB))
	require.NoError(t, st.UpsertInbound(front))

	view, _, err := st.UpsertChain(ChainUpsert{
		Name:              "exit pool",
		Strategy:          chainStrategyFailover,
		LandingInboundIDs: []string{landA.ID, landB.ID},
		SourceInboundIDs:  []string{front.ID},
		FallbackDirect:    ptrBool(true),
	})
	require.NoError(t, err)
	require.Equal(t, chainStrategyFailover, view.Strategy)
	require.True(t, view.FallbackDirect)
	require.Len(t, view.Landings, 2)
	require.Equal(t, landA.ID, view.Landings[0].LandingInboundID)
	require.Equal(t, landB.ID, view.Landings[1].LandingInboundID)

	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 3)
	var group *models.Outbound
	hops := 0
	for i := range outbounds {
		if settingsFlag(outbounds[i].SettingsJSON, "chain_group") {
			group = &outbounds[i]
			continue
		}
		hops++
	}
	require.Equal(t, 2, hops)
	require.NotNil(t, group)
	require.Equal(t, "failover", group.Protocol)
	require.Equal(t, view.Sources[0].OutboundID, group.ID)
	require.Len(t, settingsStringList(group.SettingsJSON, "member_ids"), 2)
	require.True(t, settingsFlag(group.SettingsJSON, "fallback_direct"))
	require.False(t, settingsFlag(group.SettingsJSON, "backup_direct"))
}

func TestForwardChainPlainOneHopHasNoGroup(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	view, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	require.Equal(t, chainStrategyNone, view.Strategy)
	require.False(t, view.BackupDirect)
	require.False(t, view.FallbackDirect)
	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.False(t, settingsFlag(outbounds[0].SettingsJSON, "chain_group"))
	require.Equal(t, view.Sources[0].OutboundID, outbounds[0].ID)
}

func TestForwardChainFailoverBackupDirect(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	view, _, err := st.UpsertChain(ChainUpsert{
		Strategy:          chainStrategyFailover,
		BackupDirect:      ptrBool(true),
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{front.ID},
	})
	require.NoError(t, err)
	require.True(t, view.BackupDirect)
	require.False(t, view.FallbackDirect)
	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 2)
	var group *models.Outbound
	for i := range outbounds {
		if settingsFlag(outbounds[i].SettingsJSON, "chain_group") {
			group = &outbounds[i]
		}
	}
	require.NotNil(t, group)
	require.Equal(t, "failover", group.Protocol)
	require.True(t, settingsFlag(group.SettingsJSON, "backup_direct"))
	require.Len(t, settingsStringList(group.SettingsJSON, "member_ids"), 1)
}

func TestForwardChainURLTestWithoutDirect(t *testing.T) {
	st := testDB(t)
	landA := testInbound("land-a", "US", "vless", "a.example.com", 443)
	landB := testInbound("land-b", "JP", "vless", "b.example.com", 443)
	front := testInbound("front", "HK", "vless", "hk.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landA))
	require.NoError(t, st.UpsertInbound(landB))
	require.NoError(t, st.UpsertInbound(front))

	view, _, err := st.UpsertChain(ChainUpsert{
		Strategy:          chainStrategyURLTest,
		LandingInboundIDs: []string{landA.ID, landB.ID},
		SourceInboundIDs:  []string{front.ID},
		FallbackDirect:    ptrBool(false),
	})
	require.NoError(t, err)
	require.Equal(t, chainStrategyURLTest, view.Strategy)
	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 3)
	var group *models.Outbound
	for i := range outbounds {
		if settingsFlag(outbounds[i].SettingsJSON, "chain_group") {
			group = &outbounds[i]
		}
	}
	require.NotNil(t, group)
	require.Equal(t, "urltest", group.Protocol)
	require.False(t, settingsFlag(group.SettingsJSON, "fallback_direct"))
}

func TestPlusTablesMigratedIncludesChains(t *testing.T) {
	st := testDB(t)
	require.True(t, st.DB().Migrator().HasTable(&models.ForwardChain{}))
	require.True(t, st.DB().Migrator().HasTable(&models.ForwardLink{}))
	require.True(t, st.DB().Migrator().HasTable(&models.ForwardLanding{}))
}

func TestForwardChainRejectsManualRouteInbound(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	require.NoError(t, st.UpsertRoute(&models.Route{
		NodeUUID: "front",
		Name:     "manual",
		Enabled:  true,
		RuleJSON: `{"inbound_id":"` + front.ID + `","outbound_id":"direct"}`,
	}))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_route_in_use")
}

func TestManualRouteRejectsChainInbound(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	err = st.UpsertRoute(&models.Route{
		NodeUUID: "front",
		Name:     "manual",
		Enabled:  true,
		RuleJSON: `{"inbound_id":"` + front.ID + `","outbound_id":"direct"}`,
	})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_in_use")
}

func TestManualRouteAllowsChainLanding(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	require.NoError(t, st.UpsertRoute(&models.Route{
		NodeUUID: "land",
		Name:     "next-hop",
		Enabled:  true,
		RuleJSON: `{"inbound_id":"` + landing.ID + `","outbound_id":"direct"}`,
	}))
}

func TestForwardChainRejectsManualOutboundInbound(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	require.NoError(t, st.UpsertOutbound(&models.Outbound{
		NodeUUID:     "front",
		Name:         "copy-front",
		Protocol:     "vless",
		Enabled:      true,
		SettingsJSON: `{"source_inbound_id":"` + front.ID + `","address":"a.example.com","port":8443}`,
	}))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.Error(t, err)
	require.Contains(t, err.Error(), "chain_outbound_in_use")
}

func TestManualOutboundAllowsChainLanding(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	require.NoError(t, st.UpsertOutbound(&models.Outbound{
		NodeUUID:     "land",
		Name:         "copy-land",
		Protocol:     "vless",
		Enabled:      true,
		SettingsJSON: `{"source_inbound_id":"` + landing.ID + `","address":"land.example.com","port":443}`,
	}))
}

func TestForwardChainCopiesLandingSSNetwork(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "shadowsocks", "land.example.com", 8388)
	landing.SettingsJSON = `{"share_strategy":"other","public_host":"land.example.com","transport":"tcp","ss_network":"tcp,udp","ss_method":"aes-128-gcm","security":"none"}`
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
	outbounds, err := st.ListOutbounds("front")
	require.NoError(t, err)
	require.Len(t, outbounds, 1)
	require.Equal(t, "tcp,udp", settingsString(outbounds[0].SettingsJSON, "ss_network"))
	require.Equal(t, "tcp", settingsString(outbounds[0].SettingsJSON, "transport"))

	tcpOnly := testInbound("land-tcp", "US-TCP", "shadowsocks", "tcp.example.com", 8389)
	tcpOnly.SettingsJSON = `{"share_strategy":"other","public_host":"tcp.example.com","transport":"tcp","ss_network":"tcp","ss_method":"aes-128-gcm","security":"none"}`
	frontTCP := testInbound("front-tcp", "HK-TCP", "vless", "b.example.com", 8444)
	require.NoError(t, st.UpsertInbound(tcpOnly))
	require.NoError(t, st.UpsertInbound(frontTCP))
	_, _, err = st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{tcpOnly.ID}, SourceInboundIDs: []string{frontTCP.ID}})
	require.NoError(t, err)
	got, err := st.ListOutbounds("front-tcp")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "tcp", settingsString(got[0].SettingsJSON, "ss_network"))

	legacy := testInbound("land-legacy", "US-L", "shadowsocks", "legacy.example.com", 8390)
	frontLegacy := testInbound("front-legacy", "HK-L", "vless", "c.example.com", 8445)
	require.NoError(t, st.UpsertInbound(legacy))
	require.NoError(t, st.UpsertInbound(frontLegacy))
	_, _, err = st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{legacy.ID}, SourceInboundIDs: []string{frontLegacy.ID}})
	require.NoError(t, err)
	got, err = st.ListOutbounds("front-legacy")
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, "tcp,udp", settingsString(got[0].SettingsJSON, "ss_network"))
}

func TestForwardChainAllowsLandingWithManualRoute(t *testing.T) {
	st := testDB(t)
	landing := testInbound("land", "US", "vless", "land.example.com", 443)
	front := testInbound("front", "HK", "vless", "a.example.com", 8443)
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(front))
	require.NoError(t, st.UpsertRoute(&models.Route{
		NodeUUID: "land",
		Name:     "next-hop",
		Enabled:  true,
		RuleJSON: `{"inbound_id":"` + landing.ID + `","outbound_id":"direct"}`,
	}))
	_, _, err := st.UpsertChain(ChainUpsert{LandingInboundIDs: []string{landing.ID}, SourceInboundIDs: []string{front.ID}})
	require.NoError(t, err)
}

func TestForwardChainHysteria2ToHysteria2OmitsUTLSAndInheritsCertSNIAndALPN(t *testing.T) {
	st := testDB(t)
	certRow := &models.Certificate{
		NodeUUID:    "land-hy2",
		Domain:      "*.example.com",
		ShareDomain: "hk.example.com",
		Source:      "root",
		Status:      models.CertIssued,
	}
	require.NoError(t, st.UpsertCert(certRow))

	landingSettings, _ := json.Marshal(map[string]any{
		"share_strategy": "other",
		"public_host":    "203.0.113.88",
		"transport":      "quic",
		"security":       "tls",
		"cert_id":        certRow.ID,
		"alpn":           "h3",
		"fingerprint":    "edge",
	})
	landing := &models.Inbound{
		NodeUUID:     "land-hy2",
		Core:         models.CoreSingBox,
		Name:         "Landing-HY2",
		Protocol:     "hysteria2",
		Listen:       "0.0.0.0",
		Port:         8443,
		SettingsJSON: string(landingSettings),
		Enabled:      true,
	}
	source := &models.Inbound{
		NodeUUID:     "src-hy2",
		Core:         models.CoreSingBox,
		Name:         "Source-HY2",
		Protocol:     "hysteria2",
		Listen:       "0.0.0.0",
		Port:         9443,
		SettingsJSON: `{"transport":"quic","security":"tls","sni":"src.example.com"}`,
		Enabled:      true,
	}
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(source))

	_, _, err := st.UpsertChain(ChainUpsert{
		Name:              "HY2 Relay",
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{source.ID},
	})
	require.NoError(t, err)

	outs, err := st.ListOutbounds("src-hy2")
	require.NoError(t, err)
	require.Len(t, outs, 1)
	require.Equal(t, "hysteria2", outs[0].Protocol)
	require.Equal(t, "203.0.113.88", settingsString(outs[0].SettingsJSON, "address"))
	require.Equal(t, "hk.example.com", settingsString(outs[0].SettingsJSON, "sni"))
	require.Equal(t, "h3", settingsString(outs[0].SettingsJSON, "alpn"))
	require.Equal(t, "", settingsString(outs[0].SettingsJSON, "fingerprint"))
}

func TestForwardChainHysteria2PropagatesSalamanderObfs(t *testing.T) {
	st := testDB(t)
	landing := &models.Inbound{
		NodeUUID:     "land-hy2",
		Core:         models.CoreSingBox,
		Name:         "Landing-HY2-Obfs",
		Protocol:     "hysteria2",
		Listen:       "0.0.0.0",
		Port:         8443,
		SettingsJSON: `{"share_strategy":"other","public_host":"203.0.113.89","transport":"quic","security":"tls","sni":"land.example.com","obfs_type":"salamander","obfs_password":"chain-obfs-v1"}`,
		Enabled:      true,
	}
	source := &models.Inbound{
		NodeUUID:     "src-hy2",
		Core:         models.CoreSingBox,
		Name:         "Source-HY2-Obfs",
		Protocol:     "hysteria2",
		Listen:       "0.0.0.0",
		Port:         9443,
		SettingsJSON: `{"transport":"quic","security":"tls","sni":"src.example.com"}`,
		Enabled:      true,
	}
	require.NoError(t, st.UpsertInbound(landing))
	require.NoError(t, st.UpsertInbound(source))

	_, _, err := st.UpsertChain(ChainUpsert{
		Name:              "HY2 Salamander Relay",
		LandingInboundIDs: []string{landing.ID},
		SourceInboundIDs:  []string{source.ID},
	})
	require.NoError(t, err)

	outs, err := st.ListOutbounds("src-hy2")
	require.NoError(t, err)
	require.Len(t, outs, 1)
	require.Equal(t, "salamander", settingsString(outs[0].SettingsJSON, "obfs_type"))
	require.Equal(t, "chain-obfs-v1", settingsString(outs[0].SettingsJSON, "obfs_password"))

	// Updating landing obfs password and syncing chain updates the managed outbound.
	landing.SettingsJSON = `{"share_strategy":"other","public_host":"203.0.113.89","transport":"quic","security":"tls","sni":"land.example.com","obfs_type":"salamander","obfs_password":"chain-obfs-v2"}`
	require.NoError(t, st.UpsertInbound(landing))
	nodes, err := st.SyncChainsForLanding(landing.ID)
	require.NoError(t, err)
	require.Contains(t, nodes, "src-hy2")

	outs, err = st.ListOutbounds("src-hy2")
	require.NoError(t, err)
	require.Len(t, outs, 1)
	require.Equal(t, "salamander", settingsString(outs[0].SettingsJSON, "obfs_type"))
	require.Equal(t, "chain-obfs-v2", settingsString(outs[0].SettingsJSON, "obfs_password"))
}

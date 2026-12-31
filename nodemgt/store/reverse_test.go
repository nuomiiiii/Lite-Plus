package store

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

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
	require.Nil(t, row.ReverseProbe)
	storedSource, err := st.GetInbound(source.ID)
	require.NoError(t, err)
	probe := models.ReverseProbeResult{OK: true, ExitIP: "203.0.113.5", LatencyMS: 43, CheckedAt: now()}
	saved, err := st.SaveReverseProbe(row, storedSource, probe)
	require.NoError(t, err)
	require.True(t, saved)
	later, err := st.GetChainView(row.ID)
	require.NoError(t, err)
	require.Equal(t, row.UpdatedAt, later.UpdatedAt)
	require.Equal(t, &probe, later.ReverseProbe)
	rows, err := st.ListChainViews("home")
	require.NoError(t, err)
	require.Len(t, rows, 1)
	require.Equal(t, &probe, rows[0].ReverseProbe)
	stale := models.ReverseProbeResult{Error: "offline", CheckedAt: probe.CheckedAt.Add(-time.Second)}
	saved, err = st.SaveReverseProbe(row, storedSource, stale)
	require.NoError(t, err)
	require.False(t, saved)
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
	updated, nodes, err := st.UpsertChain(in)
	require.NoError(t, err)
	require.Nil(t, updated.ReverseProbe)
	probe.CheckedAt = now()
	saved, err = st.SaveReverseProbe(row, storedSource, probe)
	require.NoError(t, err)
	require.False(t, saved)
	storedSource.Name = "Changed ingress"
	require.NoError(t, st.UpsertInbound(storedSource))
	saved, err = st.SaveReverseProbe(updated, source, probe)
	require.NoError(t, err)
	require.False(t, saved)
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
	require.NotContains(t, portal, "reverse_forwards")
	for _, route := range portal["routes"].([]models.Route) {
		require.NotEqual(t, row.ID, route.ID)
	}
	home, err = st.NodeSnapshot("new-home")
	require.NoError(t, err)
	require.NotContains(t, home, "reverse_forwards")

	nodes, err = st.DeleteChain(row.ID)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{"portal", "new-home"}, nodes)
	after, err := st.GetInbound(source.ID)
	require.NoError(t, err)
	require.True(t, after.Enabled)
}

func TestReverseDialUsesSourcePublicIPv6AndPort(t *testing.T) {
	st := testDB(t)
	inbound := testInbound("portal-v6", "IPv6 entry", "vless", "2001:db8::8", 8443)
	inbound.SettingsJSON = `{"stack":"ipv6","share_strategy":"other","public_host":"[2001:db8::8]","public_port":443,"transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`
	dial, err := st.reverseDial(*inbound)
	require.NoError(t, err)
	require.Equal(t, "2001:db8::8", dial.Address)
	require.Equal(t, 443, dial.Port)

	invalid := *inbound
	invalid.SettingsJSON = `{"stack":"ipv4","share_strategy":"other","public_host":"2001:db8::8","transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`
	_, err = st.reverseDial(invalid)
	require.ErrorIs(t, err, ErrInvalid)
}

func TestReverseDialUsesExplicitDomainAndRejectsPrivateNames(t *testing.T) {
	st := testDB(t)
	inbound := testInbound("portal-name", "Named entry", "vless", "203.0.113.4", 8443)
	inbound.SettingsJSON = `{"share_strategy":"other","public_host":"entry.example.com","public_port":443,"transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`
	dial, err := st.reverseDial(*inbound)
	require.NoError(t, err)
	require.Equal(t, "entry.example.com", dial.Address)
	require.Equal(t, 443, dial.Port)

	for _, host := range []string{"localhost", "10.1.1.1", "100.64.0.1", "node.local", "metadata.google.internal"} {
		bad := *inbound
		bad.SettingsJSON = fmt.Sprintf(`{"share_strategy":"other","public_host":"%s","public_port":443,"transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`, host)
		_, err = st.reverseDial(bad)
		require.ErrorIs(t, err, ErrInvalid)
	}
}

func TestReverseSnapshotSkipsBrokenCallback(t *testing.T) {
	st := testDB(t)
	source := testInbound("portal", "Return home", "vless", "203.0.113.4", 8443)
	source.SettingsJSON = `{"share_strategy":"other","public_host":"203.0.113.4","public_port":443,"transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com","reality_short_id":"ab","flow":"xtls-rprx-vision"}`
	require.NoError(t, st.UpsertInbound(source))
	view, _, err := st.UpsertChain(ChainUpsert{Mode: "reverse", HomeNodeUUID: "home", SourceInboundIDs: []string{source.ID}})
	require.NoError(t, err)
	require.NoError(t, st.DB().Model(&models.Inbound{}).Where("id = ?", source.ID).Update("settings_json", `{"share_strategy":"other","public_host":"10.1.1.1","public_port":443,"transport":"tcp","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`).Error)

	home, err := st.NodeSnapshot("home")
	require.NoError(t, err)
	require.Equal(t, "home", home["node_uuid"])
	require.NotContains(t, home, "reverse_forwards")

	portal, err := st.NodeSnapshot("portal")
	require.NoError(t, err)
	routes := portal["routes"].([]models.Route)
	require.NotEmpty(t, routes)
	require.Equal(t, view.ID, routes[0].ID)
}

func TestReverseDisableWithoutPublicAddress(t *testing.T) {
	st := testDB(t)
	require.NoError(t, st.DB().Exec("CREATE TABLE clients (uuid TEXT PRIMARY KEY, ipv4 TEXT, ipv6 TEXT)").Error)
	require.NoError(t, st.DB().Exec("INSERT INTO clients VALUES ('portal', '203.0.113.4', '')").Error)
	source := testInbound("portal", "Entry", "vless", "203.0.113.4", 8443)
	source.SettingsJSON = `{"share_strategy":"node","stack":"ipv4","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`
	require.NoError(t, st.UpsertInbound(source))
	in := ChainUpsert{Mode: "reverse", HomeNodeUUID: "home", SourceInboundIDs: []string{source.ID}}
	view, _, err := st.UpsertChain(in)
	require.NoError(t, err)
	require.NoError(t, st.DB().Exec("UPDATE clients SET ipv4 = '' WHERE uuid = 'portal'").Error)

	in.ID, in.Enabled = view.ID, ptrBool(false)
	disabled, nodes, err := st.UpsertChain(in)
	require.NoError(t, err)
	require.False(t, disabled.Enabled)
	require.ElementsMatch(t, []string{"portal", "home"}, nodes)
	in.Enabled = ptrBool(true)
	_, _, err = st.UpsertChain(in)
	require.ErrorIs(t, err, ErrInvalid)
	source.Enabled = false
	require.NoError(t, st.UpsertInbound(source))
	source.Enabled = true
	require.ErrorIs(t, st.UpsertInbound(source), ErrInvalid)
}

func TestReverseProbeTracksHomeProfile(t *testing.T) {
	st := testDB(t)
	source := testInbound("portal", "Entry", "vless", "203.0.113.4", 8443)
	source.SettingsJSON = `{"share_strategy":"other","public_host":"203.0.113.4","security":"reality","reality_public_key":"fixture","reality_server_names":"example.com"}`
	require.NoError(t, st.UpsertInbound(source))
	view, _, err := st.UpsertChain(ChainUpsert{Mode: "reverse", HomeNodeUUID: "home", SourceInboundIDs: []string{source.ID}})
	require.NoError(t, err)
	source, err = st.GetInbound(source.ID)
	require.NoError(t, err)
	doh := []string{"https://example.org/dns-query"}
	for _, step := range []struct {
		node, stack string
		doh         *[]string
		changed     bool
	}{
		{"other", "ipv6", nil, false},
		{"home", "dual", nil, false},
		{"home", "ipv6", nil, true},
		{"home", "ipv6", &doh, true},
		{"home", "ipv6", nil, false}, // older clients omit DoH
		{"home", "ipv6", &[]string{}, true},
	} {
		probe := models.ReverseProbeResult{OK: true, ExitIP: "203.0.113.5", CheckedAt: now()}
		saved, err := st.SaveReverseProbe(view, source, probe)
		require.NoError(t, err)
		require.True(t, saved)
		_, err = st.UpsertNodeProfile(step.node, step.stack, step.doh)
		require.NoError(t, err)
		current, err := st.GetChainView(view.ID)
		require.NoError(t, err)
		require.Equal(t, step.changed, current.ReverseProbe == nil)
		probe.CheckedAt = now()
		saved, err = st.SaveReverseProbe(view, source, probe)
		require.NoError(t, err)
		require.Equal(t, !step.changed, saved, "late report after %+v", step)
		view = current
	}
}

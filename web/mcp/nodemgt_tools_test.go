package mcp

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/nuomiiiii/lite/database/models"
	nmmodels "github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestToolDescriptorsIncludeNodemgtTools(t *testing.T) {
	names := map[string]bool{}
	for _, descriptor := range toolDescriptors() {
		if name, ok := descriptor["name"].(string); ok {
			names[name] = true
		}
	}
	for _, want := range []string{
		"nodemgt_overview",
		"nodemgt_inbounds",
		"nodemgt_outbounds",
		"nodemgt_routes",
		"nodemgt_chains",
		"nodemgt_users",
		"nodemgt_plans",
		"nodemgt_subscriptions",
		"nodemgt_certs",
		"nodemgt_sync",
	} {
		if !names[want] {
			t.Fatalf("missing MCP tool descriptor %q", want)
		}
	}
}

func TestMCPNodemgtEnforcesLeaseNodeAuthorization(t *testing.T) {
	dsn := fmt.Sprintf("file:mcp-nodemgt-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(
		&nmmodels.Inbound{},
		&nmmodels.ForwardChain{},
		&nmmodels.ForwardLanding{},
		&nmmodels.ForwardLink{},
		&nmmodels.Outbound{},
		&nmmodels.Route{},
		&nmmodels.Plan{},
		&nmmodels.ControlCommand{},
	); err != nil {
		t.Fatal(err)
	}
	prevDB := mcpNodemgtDB
	mcpNodemgtDB = func() *gorm.DB { return db }
	t.Cleanup(func() { mcpNodemgtDB = prevDB })

	prevLog := mcpNodemgtLogFn
	mcpNodemgtLogFn = nil
	t.Cleanup(func() { mcpNodemgtLogFn = prevLog })

	prevLookup := lookupAuthorizedNode
	lookupAuthorizedNode = func(lease models.MCPLease, uuid string) (models.Client, error) {
		if lease.AllNodes {
			return models.Client{UUID: uuid}, nil
		}
		for _, target := range parseTargetUUIDs(lease.TargetUUIDs) {
			if target == uuid {
				return models.Client{UUID: uuid}, nil
			}
		}
		return models.Client{}, errTool("node is not authorized by this MCP lease")
	}
	t.Cleanup(func() { lookupAuthorizedNode = prevLookup })

	st := store.New(db)
	inA := nmmodels.Inbound{NodeUUID: "node-a", Core: nmmodels.CoreSingBox, Name: "in-a", Protocol: "socks", Listen: "0.0.0.0", Port: 1080, Enabled: true}
	inB := nmmodels.Inbound{NodeUUID: "node-b", Core: nmmodels.CoreSingBox, Name: "in-b", Protocol: "socks", Listen: "0.0.0.0", Port: 1081, Enabled: true}
	if err := st.UpsertInbound(&inA); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertInbound(&inB); err != nil {
		t.Fatal(err)
	}

	scopedLease := models.MCPLease{ID: "lease-a", AllNodes: false, TargetUUIDs: `["node-a"]`}

	// Scoped lease can list only node-a's inbound.
	res, err := callNodemgtTool(nil, scopedLease, "nodemgt_inbounds", map[string]any{"action": "list"})
	if err != nil {
		t.Fatalf("scoped list failed: %v", err)
	}
	listMap := res.(gin.H)
	inbounds := listMap["inbounds"].([]nmmodels.Inbound)
	if len(inbounds) != 1 || inbounds[0].NodeUUID != "node-a" {
		t.Fatalf("expected only node-a inbound, got %+v", inbounds)
	}

	// Scoped lease cannot delete node-b's inbound.
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_inbounds", map[string]any{"action": "delete", "id": inB.ID}); err == nil || !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("expected unauthorized error deleting node-b inbound, got %v", err)
	}

	// Reverse chain linking authorized entry node-a to unauthorized home node-b
	// must NOT be visible or deletable by a lease scoped only to node-a.
	revChain := nmmodels.ForwardChain{ID: "rev-chain-ab", Name: "home-rev", Mode: "reverse", HomeNodeUUID: "node-b", Enabled: true}
	if err := db.Create(&revChain).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&nmmodels.ForwardLink{ID: "rev-link-ab", ChainID: revChain.ID, SourceInboundID: inA.ID}).Error; err != nil {
		t.Fatal(err)
	}
	chainRes, err := callNodemgtTool(nil, scopedLease, "nodemgt_chains", map[string]any{"action": "list"})
	if err != nil {
		t.Fatalf("scoped chain list failed: %v", err)
	}
	chains := chainRes.(gin.H)["chains"].([]store.ChainView)
	if len(chains) != 0 {
		t.Fatalf("scoped lease leaked reverse chain with unauthorized home_node_uuid: %+v", chains)
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_chains", map[string]any{"action": "delete", "id": revChain.ID}); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("expected unauthorized error deleting reverse chain with unauthorized home_node_uuid, got %v", err)
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_inbounds", map[string]any{"action": "delete", "id": inA.ID}); err == nil || !strings.Contains(err.Error(), "unauthorized") {
		t.Fatalf("expected unauthorized error deleting inbound attached to cross-node chain, got %v", err)
	}

	// Scoped lease on node-a cannot craft group_outbound_id to cascade-delete an outbound on node-b.
	outB := nmmodels.Outbound{NodeUUID: "node-b", Core: nmmodels.CoreXray, Name: "out-b", Protocol: "socks", Enabled: true}
	if err := st.UpsertOutbound(&outB); err != nil {
		t.Fatal(err)
	}
	outA := nmmodels.Outbound{NodeUUID: "node-a", Core: nmmodels.CoreXray, Name: "out-a", Protocol: "socks", Enabled: true}
	if err := st.UpsertOutbound(&outA); err != nil {
		t.Fatal(err)
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_routes", map[string]any{
		"action":    "upsert",
		"node_uuid": "node-a",
		"name":      "evil-cascade",
		"rule_json": fmt.Sprintf(`{"outbound_id":%q,"group_outbound_id":%q}`, outA.ID, outB.ID),
	}); err == nil {
		t.Fatal("expected error when MCP route sets managed field group_outbound_id")
	}
	// Even if a route in DB references a cross-node outbound as group_outbound_id, DeleteOutbound must not delete node-b's outbound.
	badRoute := nmmodels.Route{
		NodeUUID: "node-a",
		Name:     "legacy-cross-node",
		RuleJSON: fmt.Sprintf(`{"outbound_id":%q,"group_outbound_id":%q}`, outA.ID, outB.ID),
		Enabled:  true,
	}
	if err := st.UpsertRoute(&badRoute); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteOutbound(outA.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetOutbound(outB.ID); err != nil {
		t.Fatalf("node-b outbound was cascade-deleted via node-a route: %v", err)
	}

	// Managed outbound on node-a belonging to unauthorized cross-node chain must be hidden, immutable, and non-probeable.
	managedOutA := nmmodels.Outbound{
		NodeUUID:     "node-a",
		Core:         nmmodels.CoreXray,
		Name:         "chain-hop",
		Protocol:     "vless",
		SettingsJSON: fmt.Sprintf(`{"chain_managed":true,"chain_id":%q,"uuid":"secret-relay-uuid"}`, revChain.ID),
		Enabled:      true,
	}
	if err := st.UpsertOutbound(&managedOutA); err != nil {
		t.Fatal(err)
	}
	outListRes, err := callNodemgtTool(nil, scopedLease, "nodemgt_outbounds", map[string]any{"action": "list"})
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range outListRes.(gin.H)["outbounds"].([]nmmodels.Outbound) {
		if row.ID == managedOutA.ID {
			t.Fatal("scoped lease leaked chain_managed outbound belonging to unauthorized chain")
		}
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_outbounds", map[string]any{
		"action":        "upsert",
		"id":            managedOutA.ID,
		"settings_json": `{}`,
	}); err == nil {
		t.Fatal("scoped lease must not modify chain_managed outbound")
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_outbounds", map[string]any{
		"action": "test",
		"id":     managedOutA.ID,
	}); err == nil {
		t.Fatal("scoped lease must not probe unauthorized chain_managed outbound")
	}
	// Case-folded managed JSON keys and malformed JSON must be rejected.
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_outbounds", map[string]any{
		"action":        "upsert",
		"node_uuid":     "node-a",
		"name":          "sneaky-managed",
		"protocol":      "socks",
		"settings_json": `{"Chain_Managed":true,"Chain_ID":"x"}`,
	}); err == nil {
		t.Fatal("expected error for case-folded Chain_Managed key")
	}
	// Scoped lease cannot bind a route on node-a to a chain_managed outbound or cross-node chain inbound.
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_routes", map[string]any{
		"action":    "upsert",
		"node_uuid": "node-a",
		"name":      "bind-hidden-chain-out",
		"rule_json": fmt.Sprintf(`{"outbound_id":%q}`, managedOutA.ID),
	}); err == nil {
		t.Fatal("expected error binding route to chain_managed outbound")
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_routes", map[string]any{
		"action":    "upsert",
		"node_uuid": "node-a",
		"name":      "bind-chain-inbound",
		"rule_json": fmt.Sprintf(`{"inbound_id":%q,"outbound_id":"direct"}`, inA.ID),
	}); err == nil {
		t.Fatal("expected error binding route to inbound attached to unauthorized cross-node chain")
	}
	// Duplicate case-folded keys in route rule_json must not bypass validation.
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_routes", map[string]any{
		"action":    "upsert",
		"node_uuid": "node-a",
		"name":      "case-fold-bypass",
		"rule_json": fmt.Sprintf(`{"inbound_id":%q,"INBOUND_ID":"","outbound_id":"block"}`, inA.ID),
	}); err == nil {
		t.Fatal("expected error for duplicate case-folded inbound_id key in route rule_json")
	}
	// Scoped lease cannot create a chain referencing an inbound already bound to an unauthorized cross-node chain.
	inA2 := nmmodels.Inbound{NodeUUID: "node-a", Core: nmmodels.CoreSingBox, Name: "in-a2", Protocol: "socks", Listen: "0.0.0.0", Port: 1082, Enabled: true}
	if err := st.UpsertInbound(&inA2); err != nil {
		t.Fatal(err)
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_chains", map[string]any{
		"action":              "upsert",
		"name":                "hijack-chain",
		"source_inbound_ids":  []any{inA2.ID},
		"landing_inbound_ids": []any{inA.ID},
	}); err == nil {
		t.Fatal("expected error creating chain referencing inbound attached to unauthorized cross-node chain")
	}
	// Partial MCP update on an existing HA failover route (toggling enabled without passing rule_json) must succeed.
	outA1 := nmmodels.Outbound{NodeUUID: "node-a", Core: nmmodels.CoreXray, Name: "out-a1", Protocol: "socks", Enabled: true}
	outA2 := nmmodels.Outbound{NodeUUID: "node-a", Core: nmmodels.CoreXray, Name: "out-a2", Protocol: "socks", Enabled: true}
	if err := st.UpsertOutbound(&outA1); err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertOutbound(&outA2); err != nil {
		t.Fatal(err)
	}
	haRoute := nmmodels.Route{
		NodeUUID: "node-a",
		Name:     "ha-route",
		RuleJSON: fmt.Sprintf(`{"strategy":"failover","primary_outbound_id":%q,"backup_outbound_id":%q}`, outA1.ID, outA2.ID),
		Enabled:  true,
	}
	if err := st.UpsertUserRoute(&haRoute); err != nil {
		t.Fatal(err)
	}
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_routes", map[string]any{
		"action":  "upsert",
		"id":      haRoute.ID,
		"enabled": false,
	}); err != nil {
		t.Fatalf("partial MCP update on existing HA failover route should succeed: %v", err)
	}

	// Scoped lease cannot manage global users without AllNodes.
	if _, err := callNodemgtTool(nil, scopedLease, "nodemgt_users", map[string]any{"action": "list"}); err == nil || !strings.Contains(err.Error(), "all-nodes") {
		t.Fatalf("expected all-nodes error on nodemgt_users, got %v", err)
	}

	// AllNodes lease can manage global plans.
	allLease := models.MCPLease{ID: "lease-all", AllNodes: true}
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_plans", map[string]any{
		"action":        "upsert",
		"name":          "pro",
		"traffic_bytes": float64(1024),
		"duration_days": float64(30),
	}); err != nil {
		t.Fatalf("all-nodes plan upsert failed: %v", err)
	}
}

func TestMCPNodemgtRedactsSecretsAndPayloads(t *testing.T) {
	dsn := fmt.Sprintf("file:mcp-nodemgt-redact-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(
		&nmmodels.Inbound{},
		&nmmodels.ForwardChain{},
		&nmmodels.ForwardLanding{},
		&nmmodels.ForwardLink{},
		&nmmodels.Outbound{},
		&nmmodels.Subscription{},
		&nmmodels.NodeUser{},
		&nmmodels.Credential{},
		&nmmodels.Grant{},
		&nmmodels.Assignment{},
		&nmmodels.UserIP{},
		&nmmodels.UserExtraLink{},
		&nmmodels.Plan{},
		&nmmodels.ControlCommand{},
	); err != nil {
		t.Fatal(err)
	}
	prevDB := mcpNodemgtDB
	mcpNodemgtDB = func() *gorm.DB { return db }
	t.Cleanup(func() { mcpNodemgtDB = prevDB })

	prevLog := mcpNodemgtLogFn
	mcpNodemgtLogFn = nil
	t.Cleanup(func() { mcpNodemgtLogFn = prevLog })

	prevLookup := lookupAuthorizedNode
	lookupAuthorizedNode = func(_ models.MCPLease, uuid string) (models.Client, error) {
		return models.Client{UUID: uuid}, nil
	}
	t.Cleanup(func() { lookupAuthorizedNode = prevLookup })

	st := store.New(db)
	in := nmmodels.Inbound{
		NodeUUID:     "node-a",
		Core:         nmmodels.CoreSingBox,
		Name:         "vless-reality",
		Protocol:     "vless",
		Listen:       "0.0.0.0",
		Port:         443,
		SettingsJSON: `{"reality_private_key":"super-secret-priv","ss_password":"super-secret-ss","accounts":[{"user":"alice","pass":"super-secret-pass"}]}`,
		StreamJSON:   `{"network":"tcp","security":"reality","realitySettings":{"privateKey":"super-secret-stream-priv"}}`,
		Enabled:      true,
	}
	if err := st.UpsertInbound(&in); err != nil {
		t.Fatal(err)
	}
	out := nmmodels.Outbound{
		NodeUUID:     "node-a",
		Core:         nmmodels.CoreSingBox,
		Name:         "hy2-out",
		Protocol:     "hysteria2",
		SettingsJSON: `{"address":"1.2.3.4","port":443,"password":"super-secret-out-pass","uuid":"super-secret-relay-uuid"}`,
		Enabled:      true,
	}
	if err := st.UpsertOutbound(&out); err != nil {
		t.Fatal(err)
	}
	user := nmmodels.NodeUser{Username: "alice", Status: nmmodels.UserActive}
	if err := st.UpsertUser(&user); err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&nmmodels.Credential{
		ID:         "cred-1",
		UserID:     user.ID,
		Kind:       "uuid",
		SecretHash: "hash",
		UUID:       "super-secret-user-uuid",
		Enabled:    true,
	}).Error; err != nil {
		t.Fatal(err)
	}
	if err := db.Create(&nmmodels.UserExtraLink{
		ID:     "extra-1",
		UserID: user.ID,
		Kind:   "node",
		Value:  "vless://super-secret-extra-uuid@1.2.3.4:443#extra",
	}).Error; err != nil {
		t.Fatal(err)
	}
	sub := nmmodels.Subscription{
		UserID:    user.ID,
		Token:     "super-secret-sub-token",
		ExtraURLs: "https://sub.example.com/super-secret-extra-url",
		Format:    "sing-box",
		Enabled:   true,
	}
	if err := st.UpsertSubscription(&sub); err != nil {
		t.Fatal(err)
	}
	cmd := nmmodels.ControlCommand{
		OperationID: "op-1",
		NodeUUID:    "node-a",
		Kind:        "applyConfig",
		PayloadJSON: `{"secret":"never-expose-payload"}`,
		Status:      nmmodels.CmdApplied,
	}
	if err := st.EnqueueCommand(&cmd); err != nil {
		t.Fatal(err)
	}

	allLease := models.MCPLease{ID: "lease-all", AllNodes: true}

	inRes, err := callNodemgtTool(nil, allLease, "nodemgt_inbounds", map[string]any{"action": "list"})
	if err != nil {
		t.Fatal(err)
	}
	inRow := inRes.(gin.H)["inbounds"].([]nmmodels.Inbound)[0]
	if strings.Contains(inRow.SettingsJSON, "super-secret") || strings.Contains(inRow.StreamJSON, "super-secret") {
		t.Fatalf("inbound secrets leaked to MCP: settings=%s stream=%s", inRow.SettingsJSON, inRow.StreamJSON)
	}

	outRes, err := callNodemgtTool(nil, allLease, "nodemgt_outbounds", map[string]any{"action": "list"})
	if err != nil {
		t.Fatal(err)
	}
	outRow := outRes.(gin.H)["outbounds"].([]nmmodels.Outbound)[0]
	if strings.Contains(outRow.SettingsJSON, "super-secret") {
		t.Fatalf("outbound secrets leaked to MCP: %s", outRow.SettingsJSON)
	}

	userRes, err := callNodemgtTool(nil, allLease, "nodemgt_users", map[string]any{"action": "list"})
	if err != nil {
		t.Fatal(err)
	}
	userRow := userRes.(gin.H)["users"].([]store.UserView)[0]
	if userRow.UUID != mcpMaskedSecret {
		t.Fatalf("user UUID leaked to MCP: %q", userRow.UUID)
	}
	if len(userRow.ExtraLinks) != 1 || userRow.ExtraLinks[0].Value != mcpMaskedSecret {
		t.Fatalf("user extra link leaked to MCP: %+v", userRow.ExtraLinks)
	}

	subRes, err := callNodemgtTool(nil, allLease, "nodemgt_subscriptions", map[string]any{"action": "list"})
	if err != nil {
		t.Fatal(err)
	}
	subRow := subRes.(gin.H)["subscriptions"].([]nmmodels.Subscription)[0]
	if subRow.Token != mcpMaskedSecret || subRow.ExtraURLs != mcpMaskedSecret {
		t.Fatalf("subscription secrets leaked to MCP: token=%q extra_urls=%q", subRow.Token, subRow.ExtraURLs)
	}

	statusRes, err := callNodemgtTool(nil, allLease, "nodemgt_sync", map[string]any{"action": "status"})
	if err != nil {
		t.Fatal(err)
	}
	deliveries := statusRes.(gin.H)["delivery"].([]gin.H)
	if len(deliveries) != 1 {
		t.Fatalf("expected 1 delivery row, got %d", len(deliveries))
	}
	if _, hasPayload := deliveries[0]["payload_json"]; hasPayload {
		t.Fatalf("control command payload_json must not be exposed to MCP: %+v", deliveries[0])
	}
}

func TestMCPNodemgtRedactsAndPreservesHysteria2ObfsPassword(t *testing.T) {
	dsn := fmt.Sprintf("file:mcp-nodemgt-obfs-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(
		&nmmodels.Inbound{},
		&nmmodels.ForwardChain{},
		&nmmodels.ForwardLanding{},
		&nmmodels.ForwardLink{},
		&nmmodels.Outbound{},
		&nmmodels.Route{},
		&nmmodels.Subscription{},
		&nmmodels.NodeUser{},
		&nmmodels.Credential{},
		&nmmodels.Grant{},
		&nmmodels.Assignment{},
		&nmmodels.UserIP{},
		&nmmodels.UserExtraLink{},
		&nmmodels.Plan{},
		&nmmodels.Certificate{},
		&nmmodels.ControlCommand{},
	); err != nil {
		t.Fatal(err)
	}
	prevDB := mcpNodemgtDB
	mcpNodemgtDB = func() *gorm.DB { return db }
	t.Cleanup(func() { mcpNodemgtDB = prevDB })
	prevLog := mcpNodemgtLogFn
	mcpNodemgtLogFn = nil
	t.Cleanup(func() { mcpNodemgtLogFn = prevLog })
	prevLookup := lookupAuthorizedNode
	lookupAuthorizedNode = func(_ models.MCPLease, uuid string) (models.Client, error) {
		return models.Client{UUID: uuid}, nil
	}
	t.Cleanup(func() { lookupAuthorizedNode = prevLookup })

	st := store.New(db)
	allLease := models.MCPLease{ID: "lease-all", AllNodes: true}

	inRes, err := callNodemgtTool(nil, allLease, "nodemgt_inbounds", map[string]any{
		"action":        "upsert",
		"node_uuid":     "node-a",
		"core":          nmmodels.CoreSingBox,
		"name":          "hy2-obfs",
		"protocol":      "hysteria2",
		"port":          8443,
		"settings_json": `{"transport":"quic","security":"tls","obfs_type":"salamander","obfs_password":"top-secret-obfs-in"}`,
	})
	if err != nil {
		t.Fatalf("upsert hy2 inbound: %v", err)
	}
	inRow := inRes.(gin.H)["inbound"].(nmmodels.Inbound)
	if strings.Contains(inRow.SettingsJSON, "top-secret-obfs-in") || !strings.Contains(inRow.SettingsJSON, mcpMaskedSecret) {
		t.Fatalf("inbound obfs_password must be redacted in MCP response: %s", inRow.SettingsJSON)
	}

	// Updating with the masked placeholder must preserve the real secret in DB.
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_inbounds", map[string]any{
		"action":        "upsert",
		"id":            inRow.ID,
		"node_uuid":     "node-a",
		"name":          "hy2-obfs-renamed",
		"settings_json": `{"transport":"quic","security":"tls","obfs_type":"salamander","obfs_password":"********"}`,
	}); err != nil {
		t.Fatalf("update hy2 inbound with masked obfs_password: %v", err)
	}
	gotIn, err := st.GetInbound(inRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotIn.SettingsJSON, `"obfs_password":"top-secret-obfs-in"`) {
		t.Fatalf("expected preserved obfs_password, got %s", gotIn.SettingsJSON)
	}

	// Outbound redaction & preservation.
	outRes, err := callNodemgtTool(nil, allLease, "nodemgt_outbounds", map[string]any{
		"action":        "upsert",
		"node_uuid":     "node-a",
		"core":          nmmodels.CoreSingBox,
		"name":          "hy2-out-obfs",
		"protocol":      "hysteria2",
		"settings_json": `{"address":"1.2.3.4","port":8443,"password":"pw-out","obfs_type":"salamander","obfs_password":"top-secret-obfs-out"}`,
	})
	if err != nil {
		t.Fatalf("upsert hy2 outbound: %v", err)
	}
	outRow := outRes.(gin.H)["outbound"].(nmmodels.Outbound)
	if strings.Contains(outRow.SettingsJSON, "top-secret-obfs-out") || strings.Contains(outRow.SettingsJSON, "pw-out") {
		t.Fatalf("outbound secrets leaked to MCP: %s", outRow.SettingsJSON)
	}
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_outbounds", map[string]any{
		"action":        "upsert",
		"id":            outRow.ID,
		"node_uuid":     "node-a",
		"settings_json": `{"address":"1.2.3.4","port":8443,"password":"********","obfs_type":"salamander","obfs_password":"********"}`,
	}); err != nil {
		t.Fatalf("update hy2 outbound with masked secrets: %v", err)
	}
	gotOut, err := st.GetOutbound(outRow.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(gotOut.SettingsJSON, `"obfs_password":"top-secret-obfs-out"`) || !strings.Contains(gotOut.SettingsJSON, `"password":"pw-out"`) {
		t.Fatalf("expected preserved outbound secrets, got %s", gotOut.SettingsJSON)
	}

	// Invalid obfs_type must be rejected via MCP too.
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_inbounds", map[string]any{
		"action":        "upsert",
		"node_uuid":     "node-a",
		"core":          nmmodels.CoreSingBox,
		"name":          "hy2-bad-obfs",
		"protocol":      "hysteria2",
		"port":          8444,
		"settings_json": `{"obfs_type":"invalid","obfs_password":"abc"}`,
	}); err == nil {
		t.Fatal("expected invalid obfs_type to be rejected")
	}
}

func TestMCPNodemgtPlanDeleteUnassignsAndRecalculatesUsage(t *testing.T) {
	dsn := fmt.Sprintf("file:mcp-nodemgt-plandel-%d?mode=memory&cache=shared", time.Now().UnixNano())
	db, err := gorm.Open(sqlite.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	st := store.New(db)
	if err := st.Migrate(); err != nil {
		t.Fatal(err)
	}
	prevDB := mcpNodemgtDB
	mcpNodemgtDB = func() *gorm.DB { return db }
	t.Cleanup(func() { mcpNodemgtDB = prevDB })

	allLease := models.MCPLease{ID: "lease-all", AllNodes: true}
	plan := nmmodels.Plan{Name: "DownPlan", TrafficBytes: 10000, DurationDays: 30, TrafficMode: nmmodels.TrafficModeDown}
	if err := st.UpsertPlan(&plan); err != nil {
		t.Fatal(err)
	}
	user := nmmodels.NodeUser{
		NodeUUID:      "node-a",
		Username:      "mcp-alice",
		Status:        nmmodels.UserActive,
		QuotaBytes:    10000,
		UsedUpBytes:   400,
		UsedDownBytes: 600,
		UsedBytes:     600,
	}
	if err := st.UpsertUser(&user); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveAssignment(&nmmodels.Assignment{
		UserID: user.ID, PlanID: plan.ID, StartsAt: time.Now().UTC(), OperationID: "mcp-init-asg",
	}); err != nil {
		t.Fatal(err)
	}

	// Updating user traffic_mode via MCP must immediately recalculate used_bytes.
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_users", map[string]any{
		"action":       "upsert",
		"id":           user.ID,
		"traffic_mode": "up",
	}); err != nil {
		t.Fatalf("mcp user traffic_mode update failed: %v", err)
	}
	got, err := st.GetUser(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.UsedBytes != 400 {
		t.Fatalf("expected used_bytes=400 after switching to up, got %d", got.UsedBytes)
	}

	// Reset user back to inherit plan ("down") -> used_bytes=600.
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_users", map[string]any{
		"action":       "upsert",
		"id":           user.ID,
		"traffic_mode": "",
	}); err != nil {
		t.Fatalf("mcp user inherit traffic_mode failed: %v", err)
	}
	got, err = st.GetUser(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.UsedBytes != 600 {
		t.Fatalf("expected used_bytes=600 when inheriting down plan, got %d", got.UsedBytes)
	}

	// Deleting plan via MCP must unassign users, clear quota_bytes, and recalculate used_bytes to both (1000).
	if _, err := callNodemgtTool(nil, allLease, "nodemgt_plans", map[string]any{
		"action": "delete",
		"id":     plan.ID,
	}); err != nil {
		t.Fatalf("mcp plan delete failed: %v", err)
	}
	got, err = st.GetUser(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.QuotaBytes != 0 || got.UsedBytes != 1000 {
		t.Fatalf("expected quota_bytes=0 and used_bytes=1000 after plan delete, got quota=%d used=%d", got.QuotaBytes, got.UsedBytes)
	}
	asgs, err := st.ListAssignments(user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(asgs) != 0 {
		t.Fatalf("expected assignments cleared after MCP plan delete, got %d", len(asgs))
	}
}

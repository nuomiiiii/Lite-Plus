package firewall

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nuomiiiii/lite/cmd/flags"
	"github.com/nuomiiiii/lite/database/dbcore"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils/instancekey"
)

func TestMain(m *testing.M) {
	cleanupKey := instancekey.SetupTempFileForTest()
	tmpDir, err := os.MkdirTemp("", "lite-plus-fw-opt-*")
	if err != nil {
		panic(err)
	}
	flags.DatabaseType = flags.DatabaseTypeSQLite
	flags.DatabaseFile = filepath.Join(tmpDir, "fw-opt.db")
	_ = dbcore.GetDBInstance()
	code := m.Run()
	_ = dbcore.Close()
	_ = os.RemoveAll(tmpDir)
	cleanupKey()
	os.Exit(code)
}

func explainPlan(t *testing.T, query string, args ...any) string {
	t.Helper()
	type planRow struct {
		ID      int    `gorm:"column:id"`
		Parent  int    `gorm:"column:parent"`
		NotUsed int    `gorm:"column:notused"`
		Detail  string `gorm:"column:detail"`
	}
	var rows []planRow
	if err := dbcore.GetReadDBInstance().Raw("EXPLAIN QUERY PLAN "+query, args...).Scan(&rows).Error; err != nil {
		t.Fatalf("explain query plan failed: %v", err)
	}
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, r.Detail)
	}
	return strings.Join(parts, " | ")
}

func TestFirewallReadPoolAndDueIndex(t *testing.T) {
	if dbcore.GetReadDBInstance() == dbcore.GetDBInstance() {
		t.Fatalf("expected dedicated read-only pool for file-backed SQLite DB")
	}

	var idxCount int64
	if err := dbcore.GetReadDBInstance().Raw(
		"SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'idx_client_firewall_intents_due'",
	).Scan(&idxCount).Error; err != nil {
		t.Fatalf("query sqlite_master: %v", err)
	}
	if idxCount != 1 {
		t.Fatalf("expected idx_client_firewall_intents_due to exist, got %d", idxCount)
	}

	plan := explainPlan(
		t,
		"SELECT * FROM client_firewall_intents WHERE revision > 0 AND delivery_status IN ('pending', 'queued', 'sent', 'failed')",
	)
	if !strings.Contains(plan, "idx_client_firewall_intents_due") {
		t.Fatalf("expected DueApplies query to use idx_client_firewall_intents_due, got: %s", plan)
	}
}

func TestFirewallBatchedRulesAndAtomicCompleteApplyResult(t *testing.T) {
	c1 := "fw-opt-node-1"
	c2 := "fw-opt-node-2"
	c3 := "fw-opt-node-3"

	if _, err := EnsureRow(c3); err != nil {
		t.Fatalf("EnsureRow failed: %v", err)
	}
	if _, err := EnsureRow(c3); err != nil {
		t.Fatalf("EnsureRow second call must be idempotent: %v", err)
	}

	saved1, err := SaveIntent(c1, v2.FirewallIntent{
		DefaultDeny4: true,
		DefaultDeny6: true,
		Rules: []v2.FirewallRule{
			{ID: "r1", Origin: v2.FirewallOriginInbound, InboundID: "in-1", Protocol: "tcp", Port: "443", Action: "allow"},
		},
	})
	if err != nil {
		t.Fatalf("SaveIntent c1: %v", err)
	}
	if _, err := SaveIntent(c2, v2.FirewallIntent{
		Rules: []v2.FirewallRule{
			{ID: "r2", Origin: v2.FirewallOriginInbound, InboundID: "in-2", Protocol: "udp", Port: "8443", Action: "allow"},
		},
	}); err != nil {
		t.Fatalf("SaveIntent c2: %v", err)
	}

	due, err := DueApplies()
	if err != nil {
		t.Fatalf("DueApplies: %v", err)
	}
	if len(due) < 2 {
		t.Fatalf("expected at least 2 due applies, got %d", len(due))
	}

	rulesMap, err := GetRulesByClients([]string{c1, c2, c1, "", "missing-node"})
	if err != nil {
		t.Fatalf("GetRulesByClients: %v", err)
	}
	if len(rulesMap[c1]) != 1 || rulesMap[c1][0].InboundID != "in-1" {
		t.Fatalf("unexpected rules for c1: %+v", rulesMap[c1])
	}
	if len(rulesMap[c2]) != 1 || rulesMap[c2][0].InboundID != "in-2" {
		t.Fatalf("unexpected rules for c2: %+v", rulesMap[c2])
	}

	snap := v2.FirewallResultParams{
		Kind:     v2.FirewallKindApply,
		Status:   v2.FirewallStatusOK,
		Revision: saved1.Revision,
		Backend:  v2.FirewallBackendNFT,
	}
	if err := CompleteApplyResult(c1, DeliveryApplied, "", saved1.Revision, saved1.Revision, true, snap); err != nil {
		t.Fatalf("CompleteApplyResult: %v", err)
	}
	got1, err := Get(c1)
	if err != nil || got1 == nil {
		t.Fatalf("Get c1: %v", err)
	}
	if got1.DeliveryStatus != DeliveryApplied || got1.AppliedRevision != saved1.Revision {
		t.Fatalf("unexpected delivery state: status=%s applied=%d", got1.DeliveryStatus, got1.AppliedRevision)
	}
	if got1.DefaultDeny4 || got1.DefaultDeny6 {
		t.Fatalf("expected CompleteApplyResult to disable default deny atomically")
	}
	if parsedSnap := SnapshotFromRow(got1); parsedSnap == nil || parsedSnap.Backend != v2.FirewallBackendNFT {
		t.Fatalf("expected snapshot to be saved atomically, got %+v", parsedSnap)
	}

	// Verify HealPairedPolicy and DisableDefaultDeny update the actual GORM columns
	// (block_ping4/6, default_deny4/6) without SQLite "no such column" errors.
	if err := dbcore.GetDBInstance().Model(got1).Updates(map[string]any{
		"block_ping4":   true,
		"block_ping6":   false,
		"default_deny4": true,
		"default_deny6": false,
	}).Error; err != nil {
		t.Fatalf("seed mismatched paired policy: %v", err)
	}
	reloaded, err := Get(c1)
	if err != nil || reloaded == nil {
		t.Fatalf("reload c1: %v", err)
	}
	healed, err := HealPairedPolicy(reloaded)
	if err != nil || !healed {
		t.Fatalf("HealPairedPolicy: healed=%v err=%v", healed, err)
	}
	if !reloaded.BlockPing4 || !reloaded.BlockPing6 || !reloaded.DefaultDeny4 || !reloaded.DefaultDeny6 {
		t.Fatalf("expected paired policy healed on both stacks: %+v", reloaded)
	}
	if err := DisableDefaultDeny(c1); err != nil {
		t.Fatalf("DisableDefaultDeny: %v", err)
	}
	afterDisable, err := Get(c1)
	if err != nil || afterDisable == nil || afterDisable.DefaultDeny4 || afterDisable.DefaultDeny6 {
		t.Fatalf("expected default deny disabled on both stacks: %+v err=%v", afterDisable, err)
	}
}

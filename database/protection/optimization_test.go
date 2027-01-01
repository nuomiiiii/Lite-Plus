package protection

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func explainProtectionPlan(t *testing.T, query string, args ...any) string {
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

func TestProtectionIndexesAndExplainQueryPlan(t *testing.T) {
	expectedIndexes := []string{
		"idx_client_protection_configs_due",
		"idx_prot_member_client_group",
		"idx_prot_leaves_client",
		"idx_prot_bans_group_status_expires",
		"idx_prot_bans_status_expires",
		"idx_prot_bans_revoked_created",
		"idx_prot_bans_ip_status_group",
		"idx_prot_bans_source_created",
		"idx_prot_bans_created",
		"idx_prot_upgrade_ops_client_started",
		"idx_prot_upgrade_ops_finished_at",
		"idx_prot_revokes_reset_at",
		"idx_protection_bans_expires_at",
	}
	for _, name := range expectedIndexes {
		var count int64
		if err := dbcore.GetReadDBInstance().Raw(
			"SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?", name,
		).Scan(&count).Error; err != nil {
			t.Fatalf("sqlite_master lookup for %s: %v", name, err)
		}
		if count != 1 {
			t.Fatalf("expected index %s to exist", name)
		}
	}

	now := time.Now().UTC()
	cases := []struct {
		name      string
		query     string
		args      []any
		wantIndex string
	}{
		{
			name:      "due client configs partial index",
			query:     "SELECT client FROM client_protection_configs WHERE revision > 0 AND (applied_revision < revision OR delivery_status IN ('pending', 'queued', 'sent', 'failed', ''))",
			wantIndex: "idx_client_protection_configs_due",
		},
		{
			name:      "revoked ban prune partial index",
			query:     "SELECT ban_id FROM protection_bans WHERE status = 'revoked' AND created_at < ? LIMIT 5000",
			args:      []any{now},
			wantIndex: "idx_prot_bans_revoked_created",
		},
		{
			name:      "expired ban prune index",
			query:     "SELECT ban_id FROM protection_bans WHERE expires_at < ? LIMIT 5000",
			args:      []any{now},
			wantIndex: "idx_protection_bans_expires_at",
		},
		{
			name:      "list group bans composite index",
			query:     "SELECT * FROM protection_bans WHERE group_id = ? AND status = ? AND expires_at > ? ORDER BY expires_at DESC",
			args:      []any{"g1", v2.ProtectionBanActive, now},
			wantIndex: "idx_prot_bans_group_status_expires",
		},
		{
			name:      "active groups for ip index",
			query:     "SELECT DISTINCT group_id FROM protection_bans WHERE ip = ? AND status = ? AND group_id <> ''",
			args:      []any{"203.0.113.10", v2.ProtectionBanActive},
			wantIndex: "idx_prot_bans_ip_status_group",
		},
		{
			name:      "memberships by client index",
			query:     "SELECT * FROM protection_group_members WHERE client = ? ORDER BY group_id",
			args:      []any{"node-1"},
			wantIndex: "idx_prot_member_client_group",
		},
		{
			name:      "latest upgrade by client index",
			query:     "SELECT * FROM protection_upgrade_ops WHERE client = ? ORDER BY started_at DESC LIMIT 1",
			args:      []any{"node-1"},
			wantIndex: "idx_prot_upgrade_ops_client_started",
		},
	}

	for _, tc := range cases {
		plan := explainProtectionPlan(t, tc.query, tc.args...)
		if !strings.Contains(plan, tc.wantIndex) {
			t.Errorf("%s: expected index %s in plan, got: %s", tc.name, tc.wantIndex, plan)
		}
	}
}

func TestProtectionBatchedReadersAndSingleUpdateRevoke(t *testing.T) {
	now := time.Now().UTC()
	groupID := "prot-opt-group-1"
	c1 := "prot-opt-node-1"
	c2 := "prot-opt-node-2"

	if err := SaveGroup(&models.ProtectionGroup{ID: groupID, Name: "Opt Group", Enabled: true, Revision: 1}); err != nil {
		t.Fatalf("SaveGroup: %v", err)
	}
	if _, err := EnsureConfig(c1); err != nil {
		t.Fatalf("EnsureConfig c1: %v", err)
	}
	if _, err := EnsureConfig(c2); err != nil {
		t.Fatalf("EnsureConfig c2: %v", err)
	}
	if err := SaveCapability(c1, v2.ProtectionCapability{Linux: true, NftPresent: true, RuntimeReady: true}); err != nil {
		t.Fatalf("SaveCapability c1: %v", err)
	}
	if err := SaveCapability(c2, v2.ProtectionCapability{Linux: true, NftPresent: true, RuntimeReady: false}); err != nil {
		t.Fatalf("SaveCapability c2: %v", err)
	}

	// Duplicate UUIDs must be deduplicated cleanly inside the ReplaceMembers transaction.
	if err := ReplaceMembers(groupID, []string{c1, c2, c1, " " + c2 + " ", ""}); err != nil {
		t.Fatalf("ReplaceMembers: %v", err)
	}

	allMembers, err := ListAllMembers()
	if err != nil {
		t.Fatalf("ListAllMembers: %v", err)
	}
	foundMembers := 0
	for _, m := range allMembers {
		if m.GroupID == groupID {
			foundMembers++
		}
	}
	if foundMembers != 2 {
		t.Fatalf("expected 2 members in ListAllMembers for %s, got %d", groupID, foundMembers)
	}

	caps, err := GetCapabilitiesByClients([]string{c1, c2, c1, "missing"})
	if err != nil {
		t.Fatalf("GetCapabilitiesByClients: %v", err)
	}
	if caps[c1] == nil || !caps[c1].RuntimeReady {
		t.Fatalf("expected c1 RuntimeReady=true, got %+v", caps[c1])
	}
	if caps[c2] == nil || caps[c2].RuntimeReady {
		t.Fatalf("expected c2 RuntimeReady=false, got %+v", caps[c2])
	}

	inserted, err := UpsertBan(models.ProtectionBan{
		BanID:      "ban-opt-1",
		EventID:    "evt-opt-1",
		GroupID:    groupID,
		IP:         "198.51.100.77",
		Status:     v2.ProtectionBanActive,
		SourceNode: c1,
		CreatedAt:  now,
		ExpiresAt:  now.Add(time.Hour),
	})
	if err != nil || !inserted {
		t.Fatalf("UpsertBan: inserted=%v err=%v", inserted, err)
	}

	revNum, bans, revokes, err := LoadGroupSnapshot(groupID)
	if err != nil || revNum != 1 || len(bans) != 1 || len(revokes) != 0 {
		t.Fatalf("LoadGroupSnapshot: rev=%d bans=%d revokes=%d err=%v", revNum, len(bans), len(revokes), err)
	}

	newRev, err := RevokeGroupIP(groupID, "198.51.100.77", now.Add(time.Second))
	if err != nil || newRev != 2 {
		t.Fatalf("RevokeGroupIP: rev=%d err=%v", newRev, err)
	}
	rev, ok, err := GetRevoke(groupID, "198.51.100.77")
	if err != nil || !ok || rev == nil || rev.Revision != newRev {
		t.Fatalf("GetRevoke expected revoke record rev=%d, got rev=%+v ok=%v err=%v", newRev, rev, ok, err)
	}
	var banRow models.ProtectionBan
	if err := dbcore.GetReadDBInstance().Where("ban_id = ?", "ban-opt-1").Take(&banRow).Error; err != nil {
		t.Fatalf("load revoked ban: %v", err)
	}
	if banRow.Status != v2.ProtectionBanRevoked {
		t.Fatalf("expected ban status revoked, got %s", banRow.Status)
	}

	if err := DeleteClient(c2); err != nil {
		t.Fatalf("DeleteClient c2: %v", err)
	}
	remainingMembers, err := ListMembers(groupID)
	if err != nil {
		t.Fatalf("ListMembers: %v", err)
	}
	if len(remainingMembers) != 1 || remainingMembers[0].Client != c1 {
		t.Fatalf("expected only %s left after DeleteClient, got %+v", c1, remainingMembers)
	}
}

func TestProtectionReadQueriesOnStrictReadOnlySQLite(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "prot-ro.db")
	writeDSN := "file:" + filepath.ToSlash(dbPath) + "?_journal_mode=WAL&_busy_timeout=5000"
	writeDB, err := gorm.Open(sqlite.Open(writeDSN), &gorm.Config{
		Logger:                 logger.Default.LogMode(logger.Silent),
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("open write db: %v", err)
	}
	writeSQL, err := writeDB.DB()
	if err != nil {
		t.Fatalf("write sql db: %v", err)
	}
	defer writeSQL.Close()

	if err := writeDB.AutoMigrate(
		&models.ClientProtectionConfig{},
		&models.ProtectionGroup{},
		&models.ProtectionGroupMember{},
		&models.ProtectionGroupLeave{},
		&models.ProtectionBan{},
		&models.ProtectionRevoke{},
		&models.ProtectionUpgradeOp{},
	); err != nil {
		t.Fatalf("automigrate: %v", err)
	}

	now := time.Now().UTC()
	if err := writeDB.Create(&models.ClientProtectionConfig{
		Client:         "n-ro",
		Revision:       2,
		AppliedRevision: 1,
		DeliveryStatus: DeliveryPending,
		WhitelistJSON:  "[]",
		SourcesJSON:    "[]",
		PoliciesJSON:   "[]",
		CapabilityJSON: `{"linux":true,"nft_present":true,"runtime_ready":true}`,
		CreatedAt:      now,
		UpdatedAt:      now,
	}).Error; err != nil {
		t.Fatalf("seed config: %v", err)
	}
	if err := writeDB.Create(&models.ProtectionGroup{ID: "g-ro", Name: "RO Group", Enabled: true, Revision: 2, CreatedAt: now, UpdatedAt: now}).Error; err != nil {
		t.Fatalf("seed group: %v", err)
	}
	if err := writeDB.Create(&models.ProtectionGroupMember{GroupID: "g-ro", Client: "n-ro", UpdatedAt: now}).Error; err != nil {
		t.Fatalf("seed member: %v", err)
	}
	if err := writeDB.Create(&models.ProtectionGroupLeave{GroupID: "g-left", Client: "n-ro", Revision: 1, CreatedAt: now}).Error; err != nil {
		t.Fatalf("seed leave: %v", err)
	}
	if err := writeDB.Create(&models.ProtectionBan{
		BanID: "b-ro", EventID: "e-ro", GroupID: "g-ro", IP: "203.0.113.5",
		SourceNode: "n-ro", ReasonType: v2.ProtectionReasonSSHAuth, Status: v2.ProtectionBanActive, CreatedAt: now, ExpiresAt: now.Add(time.Hour),
	}).Error; err != nil {
		t.Fatalf("seed ban: %v", err)
	}
	if err := writeDB.Create(&models.ProtectionRevoke{GroupID: "g-ro", IP: "198.51.100.2", Revision: 1, ResetAt: now}).Error; err != nil {
		t.Fatalf("seed revoke: %v", err)
	}
	if err := writeDB.Create(&models.ProtectionUpgradeOp{ID: "up-ro", Client: "n-ro", Phase: v2.ProtectionUpgradePhaseInstall, StartedAt: now}).Error; err != nil {
		t.Fatalf("seed upgrade op: %v", err)
	}

	readDSN := "file:" + filepath.ToSlash(dbPath) + "?mode=ro&_query_only=1&_busy_timeout=5000"
	roDB, err := gorm.Open(sqlite.Open(readDSN), &gorm.Config{
		Logger:                 logger.Default.LogMode(logger.Silent),
		SkipDefaultTransaction: true,
	})
	if err != nil {
		t.Fatalf("open read-only db: %v", err)
	}
	readSQL, err := roDB.DB()
	if err != nil {
		t.Fatalf("read sql db: %v", err)
	}
	defer readSQL.Close()

	prevReadDB := readDB
	readDB = func() *gorm.DB { return roDB }
	t.Cleanup(func() { readDB = prevReadDB })

	// Directly exercise all exported read functions against the strict
	// mode=ro&_query_only=1 pool (any accidental write immediately fails with
	// SQLITE_READONLY).
	if cfg, err := GetConfig("n-ro"); err != nil || cfg == nil {
		t.Fatalf("GetConfig: cfg=%v err=%v", cfg, err)
	}
	if caps, err := GetCapabilitiesByClients([]string{"n-ro"}); err != nil || caps["n-ro"] == nil || !caps["n-ro"].RuntimeReady {
		t.Fatalf("GetCapabilitiesByClients: caps=%+v err=%v", caps, err)
	}
	if groups, err := ListGroups(); err != nil || len(groups) != 1 {
		t.Fatalf("ListGroups: len=%d err=%v", len(groups), err)
	}
	if grp, err := GetGroup("g-ro"); err != nil || grp == nil {
		t.Fatalf("GetGroup: grp=%v err=%v", grp, err)
	}
	if due, err := DueClientUUIDs(); err != nil || len(due) != 1 || due[0] != "n-ro" {
		t.Fatalf("DueClientUUIDs: due=%v err=%v", due, err)
	}
	if members, err := ListMembers("g-ro"); err != nil || len(members) != 1 {
		t.Fatalf("ListMembers: len=%d err=%v", len(members), err)
	}
	if allMembers, err := ListAllMembers(); err != nil || len(allMembers) != 1 {
		t.Fatalf("ListAllMembers: len=%d err=%v", len(allMembers), err)
	}
	if memberships, err := ListMemberships("n-ro"); err != nil || len(memberships) != 1 {
		t.Fatalf("ListMemberships: len=%d err=%v", len(memberships), err)
	}
	if !IsMember("g-ro", "n-ro") {
		t.Fatalf("IsMember expected true")
	}
	if leaves, err := ListPendingLeaves("n-ro"); err != nil || len(leaves) != 1 {
		t.Fatalf("ListPendingLeaves: len=%d err=%v", len(leaves), err)
	}
	if ban, err := GetBanByEvent("e-ro"); err != nil || ban == nil {
		t.Fatalf("GetBanByEvent: ban=%v err=%v", ban, err)
	}
	if bans, err := ListActiveBans("n-ro"); err != nil || len(bans) != 1 {
		t.Fatalf("ListActiveBans: len=%d err=%v", len(bans), err)
	}
	if bans, err := ListRecentBans("n-ro", 10); err != nil || len(bans) != 1 {
		t.Fatalf("ListRecentBans: len=%d err=%v", len(bans), err)
	}
	if bans, err := ListGroupBans("g-ro"); err != nil || len(bans) != 1 {
		t.Fatalf("ListGroupBans: len=%d err=%v", len(bans), err)
	}
	if rev, bans, revokes, err := LoadGroupSnapshot("g-ro"); err != nil || rev != 2 || len(bans) != 1 || len(revokes) != 1 {
		t.Fatalf("LoadGroupSnapshot: rev=%d bans=%d revokes=%d err=%v", rev, len(bans), len(revokes), err)
	}
	if !HasGroupedBan("n-ro", "203.0.113.5") {
		t.Fatalf("HasGroupedBan expected true")
	}
	if sources := LocalAutoSourceNodes("g-ro", "203.0.113.5"); !sources["n-ro"] {
		t.Fatalf("LocalAutoSourceNodes: %+v", sources)
	}
	if revokes, err := ListRevokes("g-ro"); err != nil || len(revokes) != 1 {
		t.Fatalf("ListRevokes: %+v err=%v", revokes, err)
	}
	if rev, ok, err := GetRevoke("g-ro", "198.51.100.2"); err != nil || !ok || rev == nil {
		t.Fatalf("GetRevoke: rev=%+v ok=%v err=%v", rev, ok, err)
	}
	if op, err := LatestUpgradeOp("n-ro"); err != nil || op == nil || op.ID != "up-ro" {
		t.Fatalf("LatestUpgradeOp: op=%+v err=%v", op, err)
	}
	if op, err := ActiveUpgradeOp("n-ro"); err != nil || op == nil || op.ID != "up-ro" {
		t.Fatalf("ActiveUpgradeOp: op=%+v err=%v", op, err)
	}
}

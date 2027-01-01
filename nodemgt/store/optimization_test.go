package store

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dbmodels "github.com/nuomiiiii/lite/database/models"
	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/secretcrypt"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func openFileBackedRWAndRO(t *testing.T) (*gorm.DB, *gorm.DB) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "nodemgt-opt.db")
	writeDSN := "file:" + filepath.ToSlash(dbPath) + "?_journal_mode=WAL&_busy_timeout=5000"
	writeDB, err := gorm.Open(sqlite.Open(writeDSN), &gorm.Config{
		Logger:                 logger.Default.LogMode(logger.Silent),
		SkipDefaultTransaction: true,
	})
	require.NoError(t, err)
	writeSQL, err := writeDB.DB()
	require.NoError(t, err)
	writeSQL.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = writeSQL.Close() })

	require.NoError(t, writeDB.AutoMigrate(&dbmodels.Client{}))
	require.NoError(t, New(writeDB).Migrate())

	readDSN := "file:" + filepath.ToSlash(dbPath) + "?mode=ro&_query_only=1&_busy_timeout=5000"
	readDB, err := gorm.Open(sqlite.Open(readDSN), &gorm.Config{
		Logger:                 logger.Default.LogMode(logger.Silent),
		SkipDefaultTransaction: true,
	})
	require.NoError(t, err)
	readSQL, err := readDB.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = readSQL.Close() })
	return writeDB, readDB
}

func explainNodemgtPlan(t *testing.T, db *gorm.DB, query string, args ...any) string {
	t.Helper()
	type planRow struct {
		ID      int    `gorm:"column:id"`
		Parent  int    `gorm:"column:parent"`
		NotUsed int    `gorm:"column:notused"`
		Detail  string `gorm:"column:detail"`
	}
	var rows []planRow
	require.NoError(t, db.Raw("EXPLAIN QUERY PLAN "+query, args...).Scan(&rows).Error)
	parts := make([]string, 0, len(rows))
	for _, r := range rows {
		parts = append(parts, r.Detail)
	}
	return strings.Join(parts, " | ")
}

func TestNodemgtIndexesAndExplainQueryPlan(t *testing.T) {
	_, readDB := openFileBackedRWAndRO(t)

	expectedIndexes := []string{
		"idx_nodemgt_cmd_active_dispatch",
		"idx_nodemgt_cmd_applycfg_node_created",
		"idx_nodemgt_cmd_finished_nonempty_payload",
		"idx_nodemgt_cmd_finished_updated",
		"idx_nodemgt_quota_ledger_reason_created",
		"idx_nodemgt_quota_ledger_dedup_user_created_op",
		"idx_nodemgt_node_users_monthly_reset",
		"idx_nodemgt_user_ips_user_seen",
		"idx_nodemgt_grants_inbound_user",
		"idx_nodemgt_grants_user_created_inbound",
		"idx_nodemgt_assignments_user_created",
		"idx_nodemgt_inbounds_node_sort",
		"idx_nodemgt_certs_node_created",
	}
	for _, name := range expectedIndexes {
		var cnt int64
		require.NoError(t, readDB.Raw(
			"SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = ?", name,
		).Scan(&cnt).Error)
		require.Equal(t, int64(1), cnt, "missing index %s", name)
	}

	ts := time.Now().UTC()
	cases := []struct {
		name      string
		query     string
		args      []any
		wantIndex string
	}{
		{
			name:      "DueCommands global dispatch",
			query:     "SELECT * FROM nodemgt_control_commands WHERE status IN ('pending', 'sent') AND (status = 'pending' OR updated_at <= ?) ORDER BY created_at ASC",
			args:      []any{ts},
			wantIndex: "idx_nodemgt_cmd_active_dispatch",
		},
		{
			name:      "DueCommands per-node dispatch",
			query:     "SELECT * FROM nodemgt_control_commands WHERE status IN ('pending', 'sent') AND (status = 'pending' OR updated_at <= ?) AND node_uuid = ? ORDER BY created_at ASC",
			args:      []any{ts, "n1"},
			wantIndex: "idx_nodemgt_cmd_active_dispatch",
		},
		{
			name:      "PendingCommands dispatch",
			query:     "SELECT * FROM nodemgt_control_commands WHERE status IN ('pending', 'sent') AND status = 'pending' AND node_uuid = ? ORDER BY created_at ASC",
			args:      []any{"n1"},
			wantIndex: "idx_nodemgt_cmd_active_dispatch",
		},
		{
			name:      "openNeedCSR active dispatch",
			query:     "SELECT * FROM nodemgt_control_commands WHERE status IN ('pending', 'sent') AND kind = 'needCSR'",
			wantIndex: "idx_nodemgt_cmd_active_dispatch",
		},
		{
			name:      "LatestConfigCommandForNode",
			query:     "SELECT id FROM nodemgt_control_commands WHERE node_uuid = ? AND kind = 'applyConfig' AND status <> 'superseded' ORDER BY created_at DESC, rowid DESC LIMIT 1",
			args:      []any{"n1"},
			wantIndex: "idx_nodemgt_cmd_applycfg_node_created",
		},
		{
			name:      "cleanup finished nonempty payload",
			query:     "SELECT id FROM nodemgt_control_commands WHERE status IN ('applied', 'failed', 'superseded') AND payload_json <> ''",
			wantIndex: "idx_nodemgt_cmd_finished_nonempty_payload",
		},
		{
			name:      "cleanup finished keyset pagination",
			query:     "SELECT id, CAST(updated_at AS TEXT) AS updated_at FROM nodemgt_control_commands WHERE status IN ('applied', 'failed', 'superseded') AND updated_at < ? ORDER BY updated_at ASC, id ASC LIMIT 5000",
			args:      []any{ts},
			wantIndex: "idx_nodemgt_cmd_finished_updated",
		},
		{
			name:      "cleanup finished keyset pagination page 2",
			query:     "SELECT id, CAST(updated_at AS TEXT) AS updated_at FROM nodemgt_control_commands WHERE status IN ('applied', 'failed', 'superseded') AND updated_at < ? AND (updated_at, id) > (?, ?) ORDER BY updated_at ASC, id ASC LIMIT 5000",
			args:      []any{ts, "2026-10-01 00:00:00+00:00", "cmd-01"},
			wantIndex: "idx_nodemgt_cmd_finished_updated",
		},
		{
			name:      "cleanup usage ledger dedup",
			query:     "SELECT id FROM nodemgt_quota_ledger WHERE reason = ? AND created_at < ? LIMIT 5000",
			args:      []any{"usage_dedup", ts},
			wantIndex: "idx_nodemgt_quota_ledger_reason_created",
		},
		{
			name:      "NodeSnapshot acked usage ops covering partial index",
			query:     "SELECT op_id FROM nodemgt_quota_ledger WHERE user_id IN (?, ?) AND reason = 'usage_dedup' AND created_at >= ?",
			args:      []any{"u1", "u2", ts},
			wantIndex: "idx_nodemgt_quota_ledger_dedup_user_created_op",
		},
		{
			name:      "ListMonthlyResetUsers covering partial index",
			query:     "SELECT * FROM nodemgt_node_users WHERE traffic_reset_day >= 1 AND traffic_reset_day <= 31 ORDER BY id ASC",
			wantIndex: "idx_nodemgt_node_users_monthly_reset",
		},
		{
			name:      "ListUserIPs",
			query:     "SELECT * FROM nodemgt_user_ips WHERE user_id = ? ORDER BY seen_at DESC",
			args:      []any{"u1"},
			wantIndex: "idx_nodemgt_user_ips_user_seen",
		},
		{
			name:      "ListAssignments",
			query:     "SELECT * FROM nodemgt_assignments WHERE user_id = ? ORDER BY created_at DESC",
			args:      []any{"u1"},
			wantIndex: "idx_nodemgt_assignments_user_created",
		},
	}

	for _, tc := range cases {
		plan := explainNodemgtPlan(t, readDB, tc.query, tc.args...)
		require.Contains(t, plan, tc.wantIndex, "query %s plan: %s", tc.name, plan)
	}
}

func TestNodemgtReadPathsPerformZeroWritesOnReadOnlyPool(t *testing.T) {
	writeDB, readDB := openFileBackedRWAndRO(t)
	wSt := NewWithReadDB(writeDB, readDB)

	require.NoError(t, writeDB.Create(&dbmodels.Client{UUID: "node-1", Name: "Node 1", IPv4: "203.0.113.10"}).Error)

	in := &models.Inbound{
		NodeUUID:     "node-1",
		Core:         models.CoreXray,
		Name:         "in-1",
		Protocol:     "vless",
		Listen:       "0.0.0.0",
		Port:         443,
		Enabled:      true,
		SettingsJSON: `{"security":"tls"}`,
	}
	require.NoError(t, wSt.UpsertInbound(in))

	out := &models.Outbound{
		NodeUUID: "node-1",
		Core:     models.CoreXray,
		Name:     "out-1",
		Protocol: "freedom",
		Enabled:  true,
	}
	require.NoError(t, wSt.UpsertOutbound(out))

	route := &models.Route{
		NodeUUID: "node-1",
		Name:     "r-1",
		Priority: 10,
		RuleJSON: `{"outbound_id":"direct"}`,
		Enabled:  true,
	}
	require.NoError(t, wSt.UpsertRoute(route))

	plan := &models.Plan{Name: "Basic", TrafficBytes: 1024 * 1024, DurationDays: 30, RateLimitBps: 50000}
	require.NoError(t, wSt.UpsertPlan(plan))

	onlineUser := &models.NodeUser{NodeUUID: "node-1", Username: "alice", Status: models.UserActive, TrafficResetDay: 15}
	offlineUser := &models.NodeUser{NodeUUID: "node-1", Username: "bob", Status: models.UserActive}
	require.NoError(t, wSt.UpsertUser(onlineUser))
	require.NoError(t, wSt.UpsertUser(offlineUser))
	require.NoError(t, wSt.ReplaceGrants(onlineUser.ID, []string{in.ID}))
	require.NoError(t, wSt.ReplaceGrants(offlineUser.ID, []string{in.ID}))
	cred, _, err := wSt.IssueCredential(onlineUser.ID, "uuid", "", nil)
	require.NoError(t, err)
	require.NoError(t, wSt.SaveAssignment(&models.Assignment{UserID: onlineUser.ID, PlanID: plan.ID, StartsAt: time.Now().UTC()}))
	require.NoError(t, wSt.AddLedger(onlineUser.ID, "usage_dedup", "op-dedup-1", 512))
	require.NoError(t, wSt.RecordUserPresence("node-1", onlineUser.ID, true, []UserIPView{{IP: "198.51.100.5", SeenAt: time.Now().UTC()}}))
	require.NoError(t, wSt.ReplaceUserExtraLinks(onlineUser.ID, []models.UserExtraLink{{Kind: models.ExtraLinkKindLink, Value: "vless://example", Enabled: true}}))

	subRow, err := wSt.EnsureSubscription(onlineUser.ID)
	require.NoError(t, err)

	// Also insert a legacy plaintext subscription token row directly to verify
	// lazy sealing writes via writeDB instead of failing on readDB.
	legacyToken := "legacy-plain-token-123456"
	require.NoError(t, writeDB.Create(&models.Subscription{
		ID:        "sub-legacy",
		UserID:    offlineUser.ID,
		Token:     legacyToken,
		TokenHash: "",
		Format:    "xray",
		Enabled:   true,
		CreatedAt: time.Now().UTC(),
		UpdatedAt: time.Now().UTC(),
	}).Error)

	certRow := &models.Certificate{
		NodeUUID: "node-1",
		Domain:   "node1.example.com",
		Status:   models.CertIssued,
		ChainPEM: "-----BEGIN CERTIFICATE-----\nBIG\n-----END CERTIFICATE-----",
	}
	require.NoError(t, wSt.UpsertCert(certRow))
	_, err = wSt.UpsertNodeProfile("node-1", DialStackIPv4, nil)
	require.NoError(t, err)
	require.NoError(t, wSt.SetSetting("acme_email", "ops@example.com"))
	require.NoError(t, wSt.EnqueueCommand(&models.ControlCommand{
		OperationID: "op-apply-1",
		NodeUUID:    "node-1",
		Kind:        "applyConfig",
		PayloadJSON: `{"node_uuid":"node-1"}`,
		Status:      models.CmdPending,
	}))

	// Pure read-only Store where BOTH write and read handles are read-only.
	// Any accidental write inside these read methods will immediately fail with
	// SQLITE_READONLY.
	roSt := New(readDB)

	inbounds, err := roSt.ListInbounds("node-1")
	require.NoError(t, err)
	require.Len(t, inbounds, 1)

	inboundsByID, err := roSt.ListInboundsByIDs([]string{in.ID})
	require.NoError(t, err)
	require.Len(t, inboundsByID, 1)

	_, err = roSt.GetInbound(in.ID)
	require.NoError(t, err)
	_, err = roSt.ListOutbounds("node-1")
	require.NoError(t, err)
	_, err = roSt.GetOutbound(out.ID)
	require.NoError(t, err)
	_, err = roSt.ListRoutes("node-1")
	require.NoError(t, err)
	_, err = roSt.GetRoute(route.ID)
	require.NoError(t, err)
	_, err = roSt.ListUsers("node-1")
	require.NoError(t, err)
	_, err = roSt.GetUser(onlineUser.ID)
	require.NoError(t, err)
	monthly, err := roSt.ListMonthlyResetUsers()
	require.NoError(t, err)
	require.Len(t, monthly, 1)
	_, err = roSt.ListGrants(onlineUser.ID)
	require.NoError(t, err)
	views, err := roSt.ListUserViews("node-1")
	require.NoError(t, err)
	require.Len(t, views, 2)
	for _, v := range views {
		if v.ID == onlineUser.ID {
			require.True(t, v.Online)
			require.Len(t, v.OnlineIPs, 1)
		} else {
			require.False(t, v.Online)
			require.Empty(t, v.OnlineIPs)
		}
	}
	_, err = roSt.GetUserView(onlineUser.ID)
	require.NoError(t, err)
	_, err = roSt.ListUserIPs(onlineUser.ID)
	require.NoError(t, err)
	_, err = roSt.ListCredentials(onlineUser.ID)
	require.NoError(t, err)
	_, err = roSt.GetCredential(cred.ID)
	require.NoError(t, err)
	_, err = roSt.ListPlans()
	require.NoError(t, err)
	_, err = roSt.GetPlan(plan.ID)
	require.NoError(t, err)
	_, err = roSt.ListAssignments(onlineUser.ID)
	require.NoError(t, err)
	_, err = roSt.ListSubscriptions()
	require.NoError(t, err)
	_, err = roSt.GetSubscription(subRow.ID)
	require.NoError(t, err)
	_, err = roSt.GetSubscriptionByUser(onlineUser.ID)
	require.NoError(t, err)

	// Already-sealed subscription token lookup performs ZERO writes!
	gotSub, err := roSt.GetSubscriptionByToken(subRow.Token)
	require.NoError(t, err)
	require.Equal(t, subRow.ID, gotSub.ID)

	// Legacy plaintext token lookup via NewWithReadDB reads from readDB and
	// lazily seals on writeDB without hitting SQLITE_READONLY.
	gotLegacy, err := wSt.GetSubscriptionByToken(legacyToken)
	require.NoError(t, err)
	require.Equal(t, "sub-legacy", gotLegacy.ID)
	require.Equal(t, legacyToken, gotLegacy.Token)
	var rawStored models.Subscription
	require.NoError(t, readDB.First(&rawStored, "id = ?", "sub-legacy").Error)
	require.True(t, strings.HasPrefix(rawStored.Token, secretcrypt.Prefix))
	require.Equal(t, HashToken(legacyToken), rawStored.TokenHash)

	_, err = roSt.ListRootCerts()
	require.NoError(t, err)
	_, err = roSt.ListCerts("node-1")
	require.NoError(t, err)
	certSummary, err := roSt.ListCertsForNodesSummary([]string{"node-1"}, nil)
	require.NoError(t, err)
	require.Len(t, certSummary, 1)
	require.Empty(t, certSummary[0].ChainPEM, "summary query must omit large chain_pem")
	_, err = roSt.GetCert(certRow.ID)
	require.NoError(t, err)
	_, err = roSt.PendingCommands("node-1")
	require.NoError(t, err)
	dueCmds, err := roSt.DueCommands("node-1", time.Minute)
	require.NoError(t, err)
	require.Len(t, dueCmds, 1)
	_, err = roSt.LatestCommands()
	require.NoError(t, err)
	_, err = roSt.LatestConfigCommands()
	require.NoError(t, err)
	_, err = roSt.LatestConfigCommandForNode("node-1")
	require.NoError(t, err)
	missing, err := roSt.NodesMissingConfigDelivery("node-1")
	require.NoError(t, err)
	require.Empty(t, missing)
	_, err = roSt.LatestCommandForNode("node-1")
	require.NoError(t, err)
	_, err = roSt.GetCommand("op-apply-1")
	require.NoError(t, err)
	val, err := roSt.GetSetting("acme_email")
	require.NoError(t, err)
	require.Equal(t, "ops@example.com", val)
	prof, err := roSt.GetNodeProfile("node-1")
	require.NoError(t, err)
	require.Equal(t, DialStackIPv4, prof.DialStack)
	_, err = roSt.ListNodeProfiles()
	require.NoError(t, err)
	_, err = roSt.ListChainViews("node-1")
	require.NoError(t, err)
	_, err = roSt.ListUserExtraLinks(onlineUser.ID)
	require.NoError(t, err)
	_, err = roSt.ListSubscriptionTemplates()
	require.NoError(t, err)
	_, err = roSt.ListSubscriptionTemplateBindings()
	require.NoError(t, err)
	usersOnNode, err := roSt.ListUsersOnNode("node-1")
	require.NoError(t, err)
	require.Len(t, usersOnNode, 2)
	nodeIDs, err := roSt.NodeIDsForUser(onlineUser.ID)
	require.NoError(t, err)
	require.Equal(t, []string{"node-1"}, nodeIDs)
	require.NoError(t, roSt.UserOnNode(onlineUser.ID, "node-1"))
	require.ErrorIs(t, roSt.UserOnNode(onlineUser.ID, "node-other"), ErrForbidden)

	snap, err := roSt.NodeSnapshot("node-1")
	require.NoError(t, err)
	require.Equal(t, DialStackIPv4, snap["dial_stack"])
	require.Contains(t, snap["acked_usage_ops"], "op-dedup-1")
}

func TestNodemgtKeysetCleanupWithIdenticalTimestamps(t *testing.T) {
	st := testDB(t)
	nowAt := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	sameOld := nowAt.Add(-10 * 24 * time.Hour)

	// Insert multiple old finished commands sharing the exact same updated_at
	// plus one latest applyConfig per node that MUST be preserved.
	var deleteIDs []string
	for i := 0; i < 12; i++ {
		id := fmt.Sprintf("cmd-old-%02d", i)
		row := models.ControlCommand{
			ID:          id,
			OperationID: "op-" + id,
			NodeUUID:    "node-cleanup",
			Kind:        "applyConfig",
			PayloadJSON: `{"big":true}`,
			Status:      models.CmdApplied,
			CreatedAt:   sameOld.Add(time.Duration(i) * time.Second),
			UpdatedAt:   sameOld,
		}
		require.NoError(t, st.DB().Create(&row).Error)
		if i < 11 {
			deleteIDs = append(deleteIDs, id)
		}
	}
	// Latest applyConfig (i=11) is older than 7 days too, so it MUST be preserved
	// while its payload_json is stripped.
	require.NoError(t, st.CleanupExpired(nowAt))

	for _, id := range deleteIDs {
		require.False(t, commandExists(t, st, id), "expired command %s should be pruned", id)
	}
	require.True(t, commandExists(t, st, "cmd-old-11"), "latest applyConfig must be preserved")
	var kept models.ControlCommand
	require.NoError(t, st.DB().First(&kept, "id = ?", "cmd-old-11").Error)
	require.Empty(t, kept.PayloadJSON, "preserved finished command must have payload_json stripped")
}

func TestNodemgtKeysetCleanupMultiBatchAndMixedTimestampFormats(t *testing.T) {
	st := testDB(t)
	prevBatch := retentionCleanupBatch
	retentionCleanupBatch = 3
	t.Cleanup(func() { retentionCleanupBatch = prevBatch })

	nowAt := time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)
	sameOld := nowAt.Add(-10 * 24 * time.Hour)

	// Insert 10 rows spanning 4 batches (batch size 3), including identical
	// timestamps AND a legacy ISO8601-formatted updated_at string written raw.
	for i := 0; i < 8; i++ {
		id := fmt.Sprintf("mb-cmd-%02d", i)
		row := models.ControlCommand{
			ID:          id,
			OperationID: "op-" + id,
			NodeUUID:    "node-mb",
			Kind:        "applyConfig",
			PayloadJSON: `{"x":1}`,
			Status:      models.CmdApplied,
			CreatedAt:   sameOld.Add(time.Duration(i) * time.Second),
			UpdatedAt:   sameOld,
		}
		require.NoError(t, st.DB().Create(&row).Error)
	}
	// Raw SQL insert with offset-free SQLite timestamp format to verify
	// CAST(updated_at AS TEXT) keyset cursor never skips or loops on legacy text.
	require.NoError(t, st.DB().Exec(
		`INSERT INTO nodemgt_control_commands (id, operation_id, node_uuid, kind, payload_json, status, attempts, last_error, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 0, '', ?, ?)`,
		"mb-cmd-raw-1", "op-mb-raw-1", "node-mb", "syncQuota", `{"x":1}`, models.CmdApplied,
		"2026-10-20 00:00:00", "2026-10-20 00:00:00",
	).Error)
	require.NoError(t, st.DB().Exec(
		`INSERT INTO nodemgt_control_commands (id, operation_id, node_uuid, kind, payload_json, status, attempts, last_error, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?, 0, '', ?, ?)`,
		"mb-cmd-raw-2", "op-mb-raw-2", "node-mb", "syncQuota", `{"x":1}`, models.CmdApplied,
		"2026-10-20 00:00:00", "2026-10-20 00:00:00",
	).Error)

	require.NoError(t, st.CleanupExpired(nowAt))

	// Only mb-cmd-07 (latest applyConfig & latest command) should remain.
	require.True(t, commandExists(t, st, "mb-cmd-07"))
	for i := 0; i < 7; i++ {
		require.False(t, commandExists(t, st, fmt.Sprintf("mb-cmd-%02d", i)))
	}
	require.False(t, commandExists(t, st, "mb-cmd-raw-1"))
	require.False(t, commandExists(t, st, "mb-cmd-raw-2"))
}

func TestNodemgtDynamicReadDBResolverSurvivesPoolCycle(t *testing.T) {
	writeDB, readDB1 := openFileBackedRWAndRO(t)
	activeRead := readDB1
	st := NewWithReadDBResolver(writeDB, func() *gorm.DB { return activeRead })

	require.NoError(t, st.SetSetting("k1", "v1"))
	got, err := st.GetSetting("k1")
	require.NoError(t, err)
	require.Equal(t, "v1", got)

	// Simulate ReclaimSpace() closing the old read pool and falling back to nil
	// (primary write handle) while VACUUM runs.
	sqlRO1, err := readDB1.DB()
	require.NoError(t, err)
	activeRead = nil
	require.NoError(t, sqlRO1.Close())

	got, err = st.GetSetting("k1")
	require.NoError(t, err, "dynamic resolver must fall back to writeDB when read pool is paused")
	require.Equal(t, "v1", got)
}

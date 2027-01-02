package ops

import (
	"testing"
	"time"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
	"github.com/stretchr/testify/require"
)

func TestSplitUsageAccountingModeSwitchAndReset(t *testing.T) {
	svc := testSvc(t)
	st := svc.Store

	nodeUUID := "node-split-1"
	nodeMult := 2.0
	_, err := st.UpsertNodeProfileWithMultiplier(nodeUUID, store.DialStackDual, nil, &nodeMult, true)
	require.NoError(t, err)
	in := &models.Inbound{ID: "in-split", NodeUUID: nodeUUID, Name: "vless", Protocol: "vless", Port: 443, Enabled: true}
	require.NoError(t, st.UpsertInbound(in))

	plan := &models.Plan{
		Name:         "DownPlan",
		TrafficBytes: 100_000,
		DurationDays: 30,
		TrafficMode:  models.TrafficModeDown,
	}
	require.NoError(t, st.UpsertPlan(plan))

	user := &models.NodeUser{
		NodeUUID: nodeUUID,
		Username: "split-alice",
		Status:   models.UserActive,
	}
	require.NoError(t, st.UpsertUser(user))
	require.NoError(t, st.EnsureGrant(user.ID, in.ID))
	_, err = svc.Assign("admin", user.ID, plan.ID, "assign-1", time.Now().UTC())
	require.NoError(t, err)

	// 1. In down mode, upload-only batch (bytes=0, up=300, down=0) still stores
	// multiplied upload bytes (600) while keeping used_bytes = 0, and dedups on replay.
	require.NoError(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 0, 300, 0, "b-up-only", nil))
	require.NoError(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 0, 300, 0, "b-up-only", nil))
	got, err := st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(600), got.UsedUpBytes)
	require.Equal(t, int64(0), got.UsedDownBytes)
	require.Equal(t, int64(0), got.UsedBytes)

	// 2. Download + upload batch (up=200, down=1000) -> up+=400 (1000), down+=2000 (2000), billed=2000.
	require.NoError(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 2000, 200, 1000, "b-mixed", nil))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(1000), got.UsedUpBytes)
	require.Equal(t, int64(2000), got.UsedDownBytes)
	require.Equal(t, int64(2000), got.UsedBytes)

	// 3. Switching plan traffic_mode from down -> both recalculates used_bytes immediately.
	plan.TrafficMode = models.TrafficModeBoth
	require.NoError(t, st.UpsertPlan(plan))
	affected, err := svc.ApplyPlanToAssignees("admin", plan.ID, "plan-to-both", time.Now().UTC(), plan.DurationDays)
	require.NoError(t, err)
	require.Equal(t, []string{user.ID}, affected)

	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(3000), got.UsedBytes)

	// 4. User-level override to up immediately switches used_bytes to 1000 (upload only).
	userEdit := *got
	userEdit.TrafficMode = models.TrafficModeUp
	require.NoError(t, st.SaveUserProfileWithOptions(&userEdit, false, true))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(1000), got.UsedBytes)

	view, err := st.GetUserView(user.ID)
	require.NoError(t, err)
	require.Equal(t, models.TrafficModeUp, view.EffectiveTrafficMode)
	require.Equal(t, int64(1000), view.UsedBytes)
	require.Equal(t, int64(1000), view.UsedUpBytes)
	require.Equal(t, int64(2000), view.UsedDownBytes)

	// 5. Clearing user override back to inherit plan ("both") restores 3000.
	userEdit = *got
	userEdit.TrafficMode = ""
	require.NoError(t, st.SaveUserProfileWithOptions(&userEdit, false, true))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(3000), got.UsedBytes)

	// 6. Legacy old-agent batch (no up/down) adds to used_legacy_bytes and used_bytes.
	require.NoError(t, svc.RecordUsageFromNode(nodeUUID, user.ID, 500, "b-legacy"))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(1000), got.UsedLegacyBytes) // 500 * 2x node mult
	require.Equal(t, int64(4000), got.UsedBytes)       // 1000 up + 2000 down + 1000 legacy

	// Switching to down includes legacy + download (1000 + 2000 = 3000).
	userEdit = *got
	userEdit.TrafficMode = models.TrafficModeDown
	require.NoError(t, st.SaveUserProfileWithOptions(&userEdit, false, true))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(3000), got.UsedBytes)

	// 7. ResetUserTraffic clears all four counters cleanly.
	require.NoError(t, svc.ResetUserTraffic(user.ID))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(0), got.UsedBytes)
	require.Equal(t, int64(0), got.UsedUpBytes)
	require.Equal(t, int64(0), got.UsedDownBytes)
	require.Equal(t, int64(0), got.UsedLegacyBytes)

	// 8. Negative or oversized split values are rejected.
	require.ErrorIs(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 0, -1, 0, "b-neg-up", nil), store.ErrInvalid)
	require.ErrorIs(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 0, 0, -5, "b-neg-down", nil), store.ErrInvalid)
	require.ErrorIs(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, -1, 0, 0, "b-neg-bytes", nil), store.ErrInvalid)
	require.ErrorIs(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 0, maxUsageBatchBytes+1, 0, "b-huge-up", nil), store.ErrInvalid)
}

func TestMigrateBackfillsLegacyUsageIdempotently(t *testing.T) {
	st := testSvc(t).Store
	legacyUser := &models.NodeUser{
		NodeUUID:  "n-mig",
		Username:  "pre-upgrade",
		Status:    models.UserActive,
		UsedBytes: 98765,
	}
	require.NoError(t, st.UpsertUser(legacyUser))
	splitDownZeroUser := &models.NodeUser{
		NodeUUID:    "n-mig",
		Username:    "split-up-only",
		Status:      models.UserActive,
		TrafficMode: models.TrafficModeDown,
		UsedBytes:   0,
		UsedUpBytes: 5000,
	}
	require.NoError(t, st.UpsertUser(splitDownZeroUser))

	require.NoError(t, st.Migrate())
	require.NoError(t, st.Migrate()) // idempotent

	gotLegacy, err := st.GetUser(legacyUser.ID)
	require.NoError(t, err)
	require.Equal(t, int64(98765), gotLegacy.UsedLegacyBytes)
	require.Equal(t, int64(98765), gotLegacy.UsedBytes)

	gotSplit, err := st.GetUser(splitDownZeroUser.ID)
	require.NoError(t, err)
	require.Equal(t, int64(0), gotSplit.UsedLegacyBytes)
	require.Equal(t, int64(5000), gotSplit.UsedUpBytes)
	require.Equal(t, int64(0), gotSplit.UsedBytes)
}

func TestUnassignRecalculatesEffectiveUsedBytes(t *testing.T) {
	svc := testSvc(t)
	st := svc.Store

	plan := &models.Plan{Name: "DownOnly", TrafficBytes: 10000, DurationDays: 30, TrafficMode: models.TrafficModeDown}
	require.NoError(t, st.UpsertPlan(plan))
	user := &models.NodeUser{
		NodeUUID:      "n-unassign",
		Username:      "bob",
		Status:        models.UserActive,
		UsedUpBytes:   400,
		UsedDownBytes: 600,
		UsedBytes:     600,
	}
	require.NoError(t, st.UpsertUser(user))
	// Existing assignment so Unassign switches effective mode from plan's "down" -> default "both".
	require.NoError(t, st.SaveAssignment(&models.Assignment{
		UserID: user.ID, PlanID: plan.ID, StartsAt: time.Now().UTC(), OperationID: "init-asg",
	}))
	require.NoError(t, svc.Unassign("admin", user.ID, "unassign-1"))
	got, err := st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(1000), got.UsedBytes)
}

func TestReportingNodeReceivesSyncQuotaOnModeSwitchDrift(t *testing.T) {
	svc := testSvc(t)
	st := svc.Store

	nodeUUID := "node-single-drift"
	in := &models.Inbound{ID: "in-drift", NodeUUID: nodeUUID, Name: "vless", Protocol: "vless", Port: 443, Enabled: true}
	require.NoError(t, st.UpsertInbound(in))

	user := &models.NodeUser{
		NodeUUID:    nodeUUID,
		Username:    "drift-alice",
		Status:      models.UserActive,
		QuotaBytes:  1000,
		TrafficMode: models.TrafficModeBoth,
	}
	require.NoError(t, st.UpsertUser(user))
	require.NoError(t, st.EnsureGrant(user.ID, in.ID))

	countSyncQuota := func() int {
		var cmds []models.ControlCommand
		require.NoError(t, st.DB().Where("node_uuid = ? AND kind = ?", nodeUUID, "syncQuota").Find(&cmds).Error)
		return len(cmds)
	}

	// 1. Steady-state fractional multiplier rounding (0.5x on odd up=101, down=101:
	// Scale(101)=51 + Scale(101)=51 = 102 vs Scale(202)=101, diff=1) must NOT trigger syncQuota.
	mHalf := 0.5
	_, err := st.UpsertNodeProfileWithMultiplier(nodeUUID, store.DialStackDual, nil, &mHalf, true)
	require.NoError(t, err)
	require.NoError(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 202, 101, 101, "b-round", nil))
	require.Equal(t, 0, countSyncQuota())

	// Restore 1x multiplier.
	mOne := 1.0
	_, err = st.UpsertNodeProfileWithMultiplier(nodeUUID, store.DialStackDual, nil, &mOne, true)
	require.NoError(t, err)

	// 2. Mode switched down -> both before 15s flush: agent reports bytes=0, up_bytes=1200.
	// Server bills 1200 (exhausting 1000 quota) and MUST push syncQuota back to nodeUUID.
	require.NoError(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 0, 1200, 0, "b-drift-up", nil))
	require.Equal(t, 1, countSyncQuota())

	// 3. Mode switched both -> down before 15s flush: agent reported bytes=900 (locally blocked),
	// up_bytes=900, down_bytes=0. Server bills 0 -> drift=900 -> MUST push syncQuota back to unblock nodeUUID.
	userEdit, err := st.GetUser(user.ID)
	require.NoError(t, err)
	userEdit.TrafficMode = models.TrafficModeDown
	require.NoError(t, st.SaveUserProfileWithOptions(userEdit, false, true))
	require.NoError(t, svc.RecordUsageFromNodeWithDirections(nodeUUID, user.ID, 900, 900, 0, "b-drift-unblock", nil))
	require.Equal(t, 2, countSyncQuota())
}

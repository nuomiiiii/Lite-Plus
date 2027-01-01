package store

import (
	"testing"
	"time"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/stretchr/testify/require"
)

func TestCleanupFinishedCommandsPreservesLatestPerNode(t *testing.T) {
	st := testDB(t)
	nowAt := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)

	// Node A: older applied (9d) + latest applied (8d). Cleanup must drop 9d and keep 8d (stripped).
	aOlder := models.ControlCommand{
		ID: "cmd-a-older", OperationID: "op-a-older", NodeUUID: "node-a",
		Kind: "applyConfig", Status: models.CmdApplied, PayloadJSON: `{"old":1}`,
		CreatedAt: nowAt.Add(-9 * 24 * time.Hour), UpdatedAt: nowAt.Add(-9 * 24 * time.Hour),
	}
	aLatest := models.ControlCommand{
		ID: "cmd-a-latest", OperationID: "op-a-latest", NodeUUID: "node-a",
		Kind: "applyConfig", Status: models.CmdApplied, PayloadJSON: `{"big":true}`,
		CreatedAt: nowAt.Add(-8 * 24 * time.Hour), UpdatedAt: nowAt.Add(-8 * 24 * time.Hour),
	}
	// Node B: 8d-old applied applyConfig + 1d-old needCSR. Both must survive cleanup!
	bCfg := models.ControlCommand{
		ID: "cmd-b-cfg", OperationID: "op-b-cfg", NodeUUID: "node-b",
		Kind: "applyConfig", Status: models.CmdApplied, PayloadJSON: `{"cfg":true}`,
		CreatedAt: nowAt.Add(-8 * 24 * time.Hour), UpdatedAt: nowAt.Add(-8 * 24 * time.Hour),
	}
	bCert := models.ControlCommand{
		ID: "cmd-b-cert", OperationID: "op-b-cert", NodeUUID: "node-b",
		Kind: "needCSR", Status: models.CmdApplied, PayloadJSON: "",
		CreatedAt: nowAt.Add(-24 * time.Hour), UpdatedAt: nowAt.Add(-24 * time.Hour),
	}
	for _, cmd := range []models.ControlCommand{aOlder, aLatest, bCfg, bCert} {
		require.NoError(t, st.DB().Create(&cmd).Error)
	}

	require.NoError(t, st.CleanupExpired(nowAt))

	require.False(t, commandExists(t, st, aOlder.ID))
	require.True(t, commandExists(t, st, aLatest.ID))
	require.Equal(t, "", commandPayload(t, st, aLatest.ID))
	require.True(t, commandExists(t, st, bCfg.ID))
	require.Equal(t, "", commandPayload(t, st, bCfg.ID))
	require.True(t, commandExists(t, st, bCert.ID))
}

func TestNodesMissingConfigDelivery(t *testing.T) {
	st := testDB(t)
	require.NoError(t, st.UpsertInbound(&models.Inbound{
		NodeUUID: "node-wiped", Core: models.CoreXray, Name: "in-1", Protocol: "vless", Port: 443, Enabled: true,
	}))
	require.NoError(t, st.UpsertInbound(&models.Inbound{
		NodeUUID: "node-ok", Core: models.CoreXray, Name: "in-2", Protocol: "vless", Port: 444, Enabled: true,
	}))
	require.NoError(t, st.EnqueueCommand(&models.ControlCommand{
		OperationID: "op-ok", NodeUUID: "node-ok", Kind: "applyConfig", Status: models.CmdApplied,
	}))
	// A node with only a superseded applyConfig or only a needCSR still counts as missing applyConfig delivery.
	require.NoError(t, st.EnqueueCommand(&models.ControlCommand{
		OperationID: "op-cert-only", NodeUUID: "node-wiped", Kind: "needCSR", Status: models.CmdApplied,
	}))

	missing, err := st.NodesMissingConfigDelivery("")
	require.NoError(t, err)
	require.Equal(t, []string{"node-wiped"}, missing)

	single, err := st.NodesMissingConfigDelivery("node-ok")
	require.NoError(t, err)
	require.Empty(t, single)
}

func TestReorderUsersAndMultiplierSnapshot(t *testing.T) {
	st := testDB(t)
	u1 := &models.NodeUser{NodeUUID: "n1", Username: "alice"}
	u2 := &models.NodeUser{NodeUUID: "n1", Username: "bob"}
	u3 := &models.NodeUser{NodeUUID: "n1", Username: "carol"}
	require.NoError(t, st.UpsertUser(u1))
	require.NoError(t, st.UpsertUser(u2))
	require.NoError(t, st.UpsertUser(u3))

	require.NoError(t, st.ReorderUsers([]string{u3.ID, u1.ID, u2.ID}))
	listed, err := st.ListUsers("")
	require.NoError(t, err)
	require.Len(t, listed, 3)
	require.Equal(t, []string{"carol", "alice", "bob"}, []string{listed[0].Username, listed[1].Username, listed[2].Username})

	// Set node multiplier = 2.0 and user multiplier = 1.5 -> snapshot effective multiplier = 3.0.
	nodeMult := 2.0
	_, err = st.UpsertNodeProfileWithMultiplier("n1", DialStackDual, nil, &nodeMult, true)
	require.NoError(t, err)
	userMult := 1.5
	u1.TrafficMultiplier = &userMult
	require.NoError(t, st.SaveUserProfileWithMultiplier(u1, true))

	// Explicit 0x multiplier is preserved (free node/user).
	zero := 0.0
	u2.TrafficMultiplier = &zero
	require.NoError(t, st.SaveUserProfileWithMultiplier(u2, true))

	snap, err := st.NodeSnapshot("n1")
	require.NoError(t, err)
	require.NotContains(t, snap, "traffic_multiplier")
	snapUsers := snap["users"].([]snapshotUser)
	byName := map[string]snapshotUser{}
	for _, su := range snapUsers {
		byName[su.Username] = su
	}
	require.NotNil(t, byName["alice"].TrafficMultiplier)
	require.Equal(t, 3.0, *byName["alice"].TrafficMultiplier)
	require.NotNil(t, byName["bob"].TrafficMultiplier)
	require.Equal(t, 0.0, *byName["bob"].TrafficMultiplier)
	require.NotNil(t, byName["carol"].TrafficMultiplier)
	require.Equal(t, 2.0, *byName["carol"].TrafficMultiplier)

	// Partial ReorderUsers keeps omitted users cleanly ordered after submitted IDs without collision.
	require.NoError(t, st.ReorderUsers([]string{u2.ID, "nonexistent"}))
	listed, err = st.ListUsers("")
	require.NoError(t, err)
	require.Equal(t, []string{"bob", "carol", "alice"}, []string{listed[0].Username, listed[1].Username, listed[2].Username})
	require.Equal(t, []int{1, 2, 3}, []int{listed[0].SortIndex, listed[1].SortIndex, listed[2].SortIndex})

	// UpsertNodeProfileWithMultiplier with empty dialStack preserves existing custom stack.
	_, err = st.UpsertNodeProfileWithMultiplier("n1", DialStackIPv4, nil, nil, false)
	require.NoError(t, err)
	m3 := 3.0
	prof, err := st.UpsertNodeProfileWithMultiplier("n1", "", nil, &m3, true)
	require.NoError(t, err)
	require.Equal(t, DialStackIPv4, prof.DialStack)
	require.NotNil(t, prof.TrafficMultiplier)
	require.Equal(t, 3.0, *prof.TrafficMultiplier)

	// Legacy sort_index=0 backfill assigns sequential indices so new users append at the end.
	require.NoError(t, st.DB().Model(&models.NodeUser{}).Where("1 = 1").UpdateColumn("sort_index", 0).Error)
	require.NoError(t, st.backfillUserSortIndex())
	u4 := &models.NodeUser{NodeUUID: "n1", Username: "dave"}
	require.NoError(t, st.UpsertUser(u4))
	listed, err = st.ListUsers("")
	require.NoError(t, err)
	require.Equal(t, "dave", listed[len(listed)-1].Username)
}

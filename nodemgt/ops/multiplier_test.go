package ops

import (
	"math"
	"testing"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
	"github.com/stretchr/testify/require"
)

func TestRecordUsageAppliesNodeAndUserTrafficMultipliers(t *testing.T) {
	svc := testSvc(t)
	st := svc.Store

	require.NoError(t, st.UpsertInbound(&models.Inbound{
		ID: "in-1", NodeUUID: "node-a", Core: models.CoreXray, Name: "in-1", Protocol: "vless", Port: 443, Enabled: true,
	}))
	user := &models.NodeUser{NodeUUID: "node-a", Username: "alice", QuotaBytes: 10000}
	require.NoError(t, st.UpsertUser(user))
	require.NoError(t, st.ReplaceGrants(user.ID, []string{"in-1"}))

	// 1. Node multiplier = 2.0, user default (1.0) -> 100 raw bytes bills 200.
	m2 := 2.0
	_, err := st.UpsertNodeProfileWithMultiplier("node-a", store.DialStackDual, nil, &m2, true)
	require.NoError(t, err)
	require.NoError(t, svc.RecordUsageFromNode("node-a", user.ID, 100, "b1"))
	got, err := st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(200), got.UsedBytes)

	// 2. Duplicate batch is ignored.
	require.NoError(t, svc.RecordUsageFromNode("node-a", user.ID, 100, "b1"))
	got, _ = st.GetUser(user.ID)
	require.Equal(t, int64(200), got.UsedBytes)

	// 3. Add user multiplier = 1.5 -> effective 3.0 -> 100 raw bytes bills 300 (total 500).
	m15 := 1.5
	user.TrafficMultiplier = &m15
	require.NoError(t, st.SaveUserProfileWithMultiplier(user, true))
	require.NoError(t, svc.RecordUsageFromNode("node-a", user.ID, 100, "b2"))
	got, _ = st.GetUser(user.ID)
	require.Equal(t, int64(500), got.UsedBytes)

	// 4. Set node multiplier = 0 (free node) -> 5000 raw bytes bills 0 (total stays 500).
	m0 := 0.0
	_, err = st.UpsertNodeProfileWithMultiplier("node-a", store.DialStackDual, nil, &m0, true)
	require.NoError(t, err)
	require.NoError(t, svc.RecordUsageFromNode("node-a", user.ID, 5000, "b3"))
	got, _ = st.GetUser(user.ID)
	require.Equal(t, int64(500), got.UsedBytes)

	// 5. Reject absurd single-batch size and saturate near math.MaxInt64 without SQLite REAL promotion.
	require.Error(t, svc.RecordUsageFromNode("node-a", user.ID, maxUsageBatchBytes+1, "b-huge"))
	m1 := 1.0
	_, err = st.UpsertNodeProfileWithMultiplier("node-a", store.DialStackDual, nil, &m1, true)
	require.NoError(t, err)
	require.NoError(t, st.DB().Model(&models.NodeUser{}).Where("id = ?", user.ID).UpdateColumn("used_bytes", int64(math.MaxInt64-5)).Error)
	require.NoError(t, svc.RecordUsageFromNode("node-a", user.ID, 100, "b-sat"))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(math.MaxInt64), got.UsedBytes)
	require.NoError(t, svc.RecordUsageFromNode("node-a", user.ID, 1, "b-sat2"))
	got, err = st.GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(math.MaxInt64), got.UsedBytes)

	// 6. Multiplier edge validations: tiny non-zero rejected, negative zero normalized, negative effective fails closed to 1.
	tiny := 0.004
	_, err = models.NormalizeTrafficMultiplier(&tiny)
	require.Error(t, err)
	negZero := math.Copysign(0, -1)
	normZero, err := models.NormalizeTrafficMultiplier(&negZero)
	require.NoError(t, err)
	require.NotNil(t, normZero)
	require.False(t, math.Signbit(*normZero))
	neg := -5.0
	require.Equal(t, 1.0, models.EffectiveTrafficMultiplier(&neg))
	require.Equal(t, int64(9), usageDecile(math.MaxInt64-10, math.MaxInt64))
}

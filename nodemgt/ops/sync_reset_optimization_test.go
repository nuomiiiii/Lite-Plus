package ops

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
	"github.com/nuomiiiii/lite/pkg/trafficreset"
	"github.com/stretchr/testify/require"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func TestSyncDueTrafficResetsZeroWritesWhenIdleAndAtomicWhenDue(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "ops-reset-opt.db")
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

	wSt := store.New(writeDB)
	require.NoError(t, wSt.Migrate())

	day := 15
	idleAt := time.Date(2026, 10, 20, 8, 0, 0, 0, time.UTC)
	cycle := trafficreset.FromFields(&day, "", "").CycleKey(idleAt)

	user := &models.NodeUser{
		NodeUUID:          "node-1",
		Username:          "monthly-user",
		Status:            models.UserActive,
		UsedBytes:         98765,
		TrafficResetDay:   day,
		TrafficResetCycle: cycle,
	}
	require.NoError(t, wSt.UpsertUser(user))

	// Open a strict read-only handle (mode=ro&_query_only=1) and pass it as BOTH
	// write and read DB. Because the user's cycle already matches idleAt,
	// SyncDueTrafficResets MUST skip opening any write transaction!
	readDSN := "file:" + filepath.ToSlash(dbPath) + "?mode=ro&_query_only=1&_busy_timeout=5000"
	readDB, err := gorm.Open(sqlite.Open(readDSN), &gorm.Config{
		Logger:                 logger.Default.LogMode(logger.Silent),
		SkipDefaultTransaction: true,
	})
	require.NoError(t, err)
	readSQL, err := readDB.DB()
	require.NoError(t, err)
	t.Cleanup(func() { _ = readSQL.Close() })

	roSvc := New(store.New(readDB))
	resetIDs, err := roSvc.SyncDueTrafficResets(idleAt)
	require.NoError(t, err, "idle SyncDueTrafficResets must not open SQLite write transactions")
	require.Empty(t, resetIDs)

	// Once the next cycle starts, running with writeDB+readDB must atomically
	// reset UsedBytes, advance TrafficResetCycle, and enqueue syncQuota.
	dueAt := time.Date(2026, 11, 15, 8, 0, 0, 0, time.UTC)
	rwSvc := New(store.NewWithReadDB(writeDB, readDB))
	resetIDs, err = rwSvc.SyncDueTrafficResets(dueAt)
	require.NoError(t, err)
	require.Equal(t, []string{user.ID}, resetIDs)

	gotUser, err := store.NewWithReadDB(writeDB, readDB).GetUser(user.ID)
	require.NoError(t, err)
	require.Equal(t, int64(0), gotUser.UsedBytes)
	require.Equal(t, trafficreset.FromFields(&day, "", "").CycleKey(dueAt), gotUser.TrafficResetCycle)

	pending, err := store.NewWithReadDB(writeDB, readDB).PendingCommands("node-1")
	require.NoError(t, err)
	require.Len(t, pending, 1)
	require.Equal(t, "syncQuota", pending[0].Kind)

	// Re-running at the same dueAt must now be zero-write again.
	resetIDs, err = roSvc.SyncDueTrafficResets(dueAt)
	require.NoError(t, err)
	require.Empty(t, resetIDs)
}

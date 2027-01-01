package store

import (
	"time"

	"github.com/nuomiiiii/lite/nodemgt/models"
)

const (
	ledgerReasonUsage      = "usage"
	ledgerReasonUsageDedup = "usage_dedup"

	usageDedupRetention      = 24 * time.Hour
	finishedCommandRetention = 7 * 24 * time.Hour
)

var retentionCleanupBatch = 5000

func (s *Store) CleanupExpired(now time.Time) error {
	if err := s.cleanupUsageLedger(now); err != nil {
		return err
	}
	return s.cleanupFinishedCommands(now)
}

func (s *Store) cleanupUsageLedger(at time.Time) error {
	for {
		var ids []string
		if err := s.db.Model(&models.QuotaLedger{}).
			Where("reason = ?", ledgerReasonUsage).
			Limit(retentionCleanupBatch).
			Pluck("id", &ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			break
		}
		if err := s.db.Where("id IN ?", ids).Delete(&models.QuotaLedger{}).Error; err != nil {
			return err
		}
	}
	dedupCutoff := at.UTC().Add(-usageDedupRetention)
	for {
		var ids []string
		if err := s.db.Model(&models.QuotaLedger{}).
			Where("reason = ? AND created_at < ?", ledgerReasonUsageDedup, dedupCutoff).
			Limit(retentionCleanupBatch).
			Pluck("id", &ids).Error; err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		if err := s.db.Where("id IN ?", ids).Delete(&models.QuotaLedger{}).Error; err != nil {
			return err
		}
	}
}

func (s *Store) cleanupFinishedCommands(at time.Time) error {
	// Literal status predicates let SQLite's prepare-time planner use the partial
	// indexes idx_nodemgt_cmd_finished_nonempty_payload,
	// idx_nodemgt_cmd_applycfg_node_created, and idx_nodemgt_cmd_finished_updated.
	if err := s.db.Model(&models.ControlCommand{}).
		Where("status IN ('applied', 'failed', 'superseded') AND payload_json <> ''").
		UpdateColumn("payload_json", "").Error; err != nil {
		return err
	}
	// Preserve each node's latest command and latest non-superseded applyConfig
	// command so stable nodes never revert to "not_started" after 7 days.
	// Compute preserved IDs once before the batch delete loop instead of
	// repeating two full-table window subqueries on every batch iteration.
	preserveSet := map[string]struct{}{}
	latestAnySub := s.db.Table("nodemgt_control_commands").
		Select("id, ROW_NUMBER() OVER (PARTITION BY node_uuid ORDER BY created_at DESC, rowid DESC) AS rn")
	var latestAny []string
	if err := s.db.Table("(?) AS latest_any", latestAnySub).Where("rn = 1").Pluck("id", &latestAny).Error; err != nil {
		return err
	}
	for _, id := range latestAny {
		preserveSet[id] = struct{}{}
	}

	latestCfgSub := s.db.Table("nodemgt_control_commands").
		Select("id, ROW_NUMBER() OVER (PARTITION BY node_uuid ORDER BY created_at DESC, rowid DESC) AS rn").
		Where("kind = 'applyConfig' AND status <> 'superseded'")
	var latestCfg []string
	if err := s.db.Table("(?) AS latest_cfg", latestCfgSub).Where("rn = 1").Pluck("id", &latestCfg).Error; err != nil {
		return err
	}
	for _, id := range latestCfg {
		preserveSet[id] = struct{}{}
	}

	cutoff := at.UTC().Add(-finishedCommandRetention)
	type cmdCursorRow struct {
		ID        string `gorm:"column:id"`
		UpdatedAt string `gorm:"column:updated_at"`
	}
	var lastUpdatedAt string
	var lastID string
	for {
		var rows []cmdCursorRow
		q := s.db.Model(&models.ControlCommand{}).
			Select("id, CAST(updated_at AS TEXT) AS updated_at").
			Where("status IN ('applied', 'failed', 'superseded') AND updated_at < ?", cutoff).
			Order("updated_at ASC, id ASC").
			Limit(retentionCleanupBatch)
		if lastID != "" {
			q = q.Where("(updated_at, id) > (?, ?)", lastUpdatedAt, lastID)
		}
		if err := q.Find(&rows).Error; err != nil {
			return err
		}
		if len(rows) == 0 {
			return nil
		}
		last := rows[len(rows)-1]
		lastUpdatedAt = last.UpdatedAt
		lastID = last.ID
		del := make([]string, 0, len(rows))
		for _, r := range rows {
			if _, keep := preserveSet[r.ID]; !keep {
				del = append(del, r.ID)
			}
		}
		if len(del) > 0 {
			if err := s.db.Where("id IN ?", del).Delete(&models.ControlCommand{}).Error; err != nil {
				return err
			}
		}
		if len(rows) < retentionCleanupBatch {
			return nil
		}
	}
}

package firewall

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DeliveryPending     = "pending"
	DeliveryQueued      = "queued"
	DeliverySent        = "sent"
	DeliveryApplied     = "applied"
	DeliveryFailed      = "failed"
	DeliveryUnsupported = "unsupported"
)

func Get(clientUUID string) (*models.ClientFirewallIntent, error) {
	clientUUID = strings.TrimSpace(clientUUID)
	if clientUUID == "" {
		return nil, nil
	}
	var row models.ClientFirewallIntent
	err := dbcore.GetReadDBInstance().Where("client = ?", clientUUID).Take(&row).Error
	if err == gorm.ErrRecordNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &row, nil
}

// GetRulesByClients batch-loads only rules_json (avoiding large snapshot_json
// overflow pages) from the read-only pool for the requested client UUIDs.
func GetRulesByClients(uuids []string) (map[string][]v2.FirewallRule, error) {
	out := make(map[string][]v2.FirewallRule)
	if len(uuids) == 0 {
		return out, nil
	}
	seen := make(map[string]struct{}, len(uuids))
	clean := make([]string, 0, len(uuids))
	for _, id := range uuids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		clean = append(clean, id)
	}
	if len(clean) == 0 {
		return out, nil
	}
	const chunkSize = 200
	for start := 0; start < len(clean); start += chunkSize {
		end := start + chunkSize
		if end > len(clean) {
			end = len(clean)
		}
		var rows []struct {
			Client    string `gorm:"column:client"`
			RulesJSON string `gorm:"column:rules_json"`
		}
		if err := dbcore.GetReadDBInstance().Model(&models.ClientFirewallIntent{}).
			Select("client", "rules_json").
			Where("client IN ?", clean[start:end]).
			Find(&rows).Error; err != nil {
			return nil, err
		}
		for _, row := range rows {
			rules := []v2.FirewallRule{}
			if strings.TrimSpace(row.RulesJSON) != "" {
				_ = json.Unmarshal([]byte(row.RulesJSON), &rules)
			}
			out[row.Client] = rules
		}
	}
	return out, nil
}

func SaveIntent(clientUUID string, intent v2.FirewallIntent) (*models.ClientFirewallIntent, error) {
	clientUUID = strings.TrimSpace(clientUUID)
	now := time.Now().UTC()
	raw, err := json.Marshal(intent.Rules)
	if err != nil {
		return nil, err
	}
	v2.UnifyPairedPolicy(&intent)
	var saved *models.ClientFirewallIntent
	err = dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var row models.ClientFirewallIntent
		qerr := tx.Where("client = ?", clientUUID).Take(&row).Error
		if qerr == gorm.ErrRecordNotFound {
			row = models.ClientFirewallIntent{
				Client:    clientUUID,
				CreatedAt: now,
			}
		} else if qerr != nil {
			return qerr
		}
		row.Revision++
		row.BlockPing4 = intent.BlockPing4
		row.BlockPing6 = intent.BlockPing6
		row.DefaultDeny4 = intent.DefaultDeny4
		row.DefaultDeny6 = intent.DefaultDeny6
		row.SshPort = strings.TrimSpace(intent.SshPort)
		row.OmitKeep = strings.Join(intent.OmitKeep, ",")
		row.RulesJSON = string(raw)
		row.DeliveryStatus = DeliveryPending
		row.DeliveryError = ""
		row.UpdatedAt = now
		row.DeliveryUpdatedAt = &now
		if err := tx.Clauses(clause.OnConflict{
			UpdateAll: true,
		}).Create(&row).Error; err != nil {
			return err
		}
		saved = &row
		return nil
	})
	return saved, err
}

func IntentFromRow(row *models.ClientFirewallIntent) v2.FirewallIntent {
	if row == nil {
		return v2.FirewallIntent{Rules: []v2.FirewallRule{}}
	}
	rules := []v2.FirewallRule{}
	if strings.TrimSpace(row.RulesJSON) != "" {
		_ = json.Unmarshal([]byte(row.RulesJSON), &rules)
	}
	if rules == nil {
		rules = []v2.FirewallRule{}
	}
	intent := v2.FirewallIntent{
		Revision:     row.Revision,
		BlockPing4:   row.BlockPing4,
		BlockPing6:   row.BlockPing6,
		DefaultDeny4: row.DefaultDeny4,
		DefaultDeny6: row.DefaultDeny6,
		SshPort:      strings.TrimSpace(row.SshPort),
		OmitKeep:     splitOmitKeep(row.OmitKeep),
		Rules:        rules,
	}
	v2.UnifyPairedPolicy(&intent)
	return intent
}

func HealPairedPolicy(row *models.ClientFirewallIntent) (bool, error) {
	if row == nil {
		return false, nil
	}
	intent := IntentFromRow(row)
	if row.BlockPing4 == intent.BlockPing4 && row.BlockPing6 == intent.BlockPing6 && row.DefaultDeny4 == intent.DefaultDeny4 && row.DefaultDeny6 == intent.DefaultDeny6 {
		return false, nil
	}
	now := time.Now().UTC()
	if err := dbcore.GetDBInstance().Model(row).Updates(map[string]any{
		"block_ping4":   intent.BlockPing4,
		"block_ping6":   intent.BlockPing6,
		"default_deny4": intent.DefaultDeny4,
		"default_deny6": intent.DefaultDeny6,
		"updated_at":    now,
	}).Error; err != nil {
		return false, err
	}
	row.BlockPing4 = intent.BlockPing4
	row.BlockPing6 = intent.BlockPing6
	row.DefaultDeny4 = intent.DefaultDeny4
	row.DefaultDeny6 = intent.DefaultDeny6
	row.UpdatedAt = now
	return true, nil
}

func splitOmitKeep(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		out = append(out, part)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func MarkDelivery(clientUUID, status, message string, targetRevision, appliedRevision uint64) error {
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var row models.ClientFirewallIntent
		if err := tx.Where("client = ?", clientUUID).Take(&row).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return nil
			}
			return err
		}
		updates := map[string]any{
			"updated_at": now,
		}
		if appliedRevision > row.AppliedRevision && appliedRevision <= row.Revision {
			updates["applied_revision"] = appliedRevision
		}
		// Reject mismatched revisions (including zero or unsaved future
		// revisions), reject DeliveryApplied without matching appliedRevision,
		// and prevent trailing sent/queued dispatch writes from downgrading an
		// already-applied revision while still allowing a forced SyncOnConnect
		// re-apply of the current revision to report failures.
		mismatchRev := row.Revision == 0 || targetRevision != row.Revision
		invalidApplied := status == DeliveryApplied && appliedRevision != row.Revision
		alreadyApplied := row.DeliveryStatus == DeliveryApplied && row.AppliedRevision >= row.Revision &&
			(status == DeliverySent || status == DeliveryQueued)
		if mismatchRev || invalidApplied || alreadyApplied {
			if len(updates) == 1 {
				return nil
			}
			return tx.Model(&models.ClientFirewallIntent{}).
				Where("client = ?", clientUUID).
				Updates(updates).Error
		}
		updates["delivery_status"] = status
		updates["delivery_error"] = strings.TrimSpace(message)
		updates["delivery_updated_at"] = now
		return tx.Model(&models.ClientFirewallIntent{}).
			Where("client = ?", clientUUID).
			Updates(updates).Error
	})
}

func RevertSshPort(clientUUID, port string) error {
	clientUUID = strings.TrimSpace(clientUUID)
	if clientUUID == "" {
		return nil
	}
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Model(&models.ClientFirewallIntent{}).
		Where("client = ?", clientUUID).
		Updates(map[string]any{
			"ssh_port":   strings.TrimSpace(port),
			"updated_at": now,
		}).Error
}

func CompleteApplyResult(clientUUID, status, message string, targetRevision, appliedRevision uint64, disableDefaultDeny bool, snapshot v2.FirewallResultParams) error {
	rawSnapshot, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Transaction(func(tx *gorm.DB) error {
		var row models.ClientFirewallIntent
		if err := tx.Where("client = ?", clientUUID).Take(&row).Error; err != nil {
			if err == gorm.ErrRecordNotFound {
				return nil
			}
			return err
		}
		updates := map[string]any{
			"snapshot_json": string(rawSnapshot),
			"snapshot_at":   now,
			"updated_at":    now,
		}
		if appliedRevision > row.AppliedRevision && appliedRevision <= row.Revision {
			updates["applied_revision"] = appliedRevision
		}
		mismatchRev := row.Revision == 0 || targetRevision != row.Revision
		invalidApplied := status == DeliveryApplied && appliedRevision != row.Revision
		alreadyApplied := row.DeliveryStatus == DeliveryApplied && row.AppliedRevision >= row.Revision &&
			(status == DeliverySent || status == DeliveryQueued)
		if !mismatchRev && !invalidApplied && !alreadyApplied {
			updates["delivery_status"] = status
			updates["delivery_error"] = strings.TrimSpace(message)
			updates["delivery_updated_at"] = now
		}
		if disableDefaultDeny {
			updates["default_deny4"] = false
			updates["default_deny6"] = false
		}
		return tx.Model(&models.ClientFirewallIntent{}).
			Where("client = ?", clientUUID).
			Updates(updates).Error
	})
}

func SaveSnapshot(clientUUID string, snapshot v2.FirewallResultParams) error {
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Model(&models.ClientFirewallIntent{}).
		Where("client = ?", clientUUID).
		Updates(map[string]any{
			"snapshot_json": string(raw),
			"snapshot_at":   now,
			"updated_at":    now,
		}).Error
}

func SnapshotFromRow(row *models.ClientFirewallIntent) *v2.FirewallResultParams {
	if row == nil || strings.TrimSpace(row.SnapshotJSON) == "" {
		return nil
	}
	var snapshot v2.FirewallResultParams
	if err := json.Unmarshal([]byte(row.SnapshotJSON), &snapshot); err != nil {
		return nil
	}
	return &snapshot
}

func DueApplies() ([]models.ClientFirewallIntent, error) {
	var rows []models.ClientFirewallIntent
	// Literal status values let SQLite's prepare-time planner match the partial
	// index idx_client_firewall_intents_due.
	err := dbcore.GetReadDBInstance().
		Where("revision > 0 AND delivery_status IN ('pending', 'queued', 'sent', 'failed')").
		Find(&rows).Error
	return rows, err
}

func DisableDefaultDeny(clientUUID string) error {
	clientUUID = strings.TrimSpace(clientUUID)
	if clientUUID == "" {
		return nil
	}
	now := time.Now().UTC()
	return dbcore.GetDBInstance().Model(&models.ClientFirewallIntent{}).
		Where("client = ?", clientUUID).
		Updates(map[string]any{
			"default_deny4": false,
			"default_deny6": false,
			"updated_at":    now,
		}).Error
}

func DeleteClient(clientUUID string) error {
	return dbcore.GetDBInstance().Where("client = ?", clientUUID).Delete(&models.ClientFirewallIntent{}).Error
}

func EnsureRow(clientUUID string) (*models.ClientFirewallIntent, error) {
	clientUUID = strings.TrimSpace(clientUUID)
	if clientUUID == "" {
		return nil, nil
	}
	db := dbcore.GetDBInstance()
	var row models.ClientFirewallIntent
	if err := db.Where("client = ?", clientUUID).Take(&row).Error; err == nil {
		return &row, nil
	} else if err != gorm.ErrRecordNotFound {
		return nil, err
	}
	now := time.Now().UTC()
	fresh := models.ClientFirewallIntent{
		Client:    clientUUID,
		RulesJSON: "[]",
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := db.Clauses(clause.OnConflict{DoNothing: true}).Create(&fresh).Error; err != nil {
		return nil, err
	}
	if err := db.Where("client = ?", clientUUID).Take(&row).Error; err != nil {
		return nil, err
	}
	return &row, nil
}

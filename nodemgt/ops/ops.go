package ops

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/nuomiiiii/lite/nodemgt/control"
	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
	"github.com/nuomiiiii/lite/pkg/trafficreset"
	"gorm.io/gorm"
)

type Service struct {
	Store *store.Store
}

func New(st *store.Store) *Service { return &Service{Store: st} }

func ensureOpID(operationID string) string {
	if strings.TrimSpace(operationID) == "" {
		return uuid.NewString()
	}
	return strings.TrimSpace(operationID)
}

func (s *Service) Assign(actor, userID, planID, operationID string, now time.Time) (*models.Assignment, error) {
	operationID = ensureOpID(operationID)
	if existing, err := s.Store.FindAssignmentByOp(operationID); err == nil {
		return existing, enqueueUserSync(s.Store, existing.UserID, "applyConfig", operationID)
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	var asg *models.Assignment
	var targetUserID string
	err := s.Store.DB().Transaction(func(tx *gorm.DB) error {
		inner := store.New(tx)
		user, err := inner.GetUser(userID)
		if err != nil {
			return err
		}
		plan, err := inner.GetPlan(planID)
		if err != nil {
			return err
		}
		existing, err := inner.ListAssignments(user.ID)
		if err != nil {
			return err
		}
		ends := now.Add(time.Duration(plan.DurationDays) * 24 * time.Hour)
		asg = &models.Assignment{
			UserID:       user.ID,
			PlanID:       plan.ID,
			StartsAt:     now,
			EndsAt:       &ends,
			TrafficBytes: plan.TrafficBytes,
			RateLimitBps: plan.RateLimitBps,
			DeviceLimit:  plan.DeviceLimit,
			OperationID:  operationID,
		}
		updates := map[string]any{
			"quota_bytes":    plan.TrafficBytes,
			"rate_limit_bps": plan.RateLimitBps,
			"device_limit":   plan.DeviceLimit,
			"expires_at":     &ends,
			"updated_at":     time.Now().UTC(),
		}
		if len(existing) == 0 {
			updates["used_bytes"] = int64(0)
			updates["used_up_bytes"] = int64(0)
			updates["used_down_bytes"] = int64(0)
			updates["used_legacy_bytes"] = int64(0)
			updates["traffic_reset_gen"] = gorm.Expr("traffic_reset_gen + 1")
		}
		if user.Status != models.UserDisabled {
			updates["status"] = models.UserActive
		}
		if err := tx.Model(&models.NodeUser{}).Where("id = ?", user.ID).Updates(updates).Error; err != nil {
			return err
		}
		if err := inner.SaveAssignment(asg); err != nil {
			return err
		}
		if len(existing) > 0 {
			if err := inner.SyncUserEffectiveUsedBytes(user.ID); err != nil {
				return err
			}
		}
		if err := inner.AddLedger(user.ID, "assign", operationID+"-grant", plan.TrafficBytes); err != nil && !errors.Is(err, store.ErrConflict) {
			return err
		}
		targetUserID = user.ID
		return nil
	})
	if err != nil {
		return nil, err
	}
	if err := enqueueUserSync(s.Store, targetUserID, "applyConfig", operationID); err != nil {
		return nil, err
	}
	return asg, nil
}

func (s *Service) ApplyPlanToAssignees(actor, planID, operationID string, now time.Time, prevDurationDays int) ([]string, error) {
	planID = strings.TrimSpace(planID)
	if planID == "" {
		return nil, fmt.Errorf("%w: plan required", store.ErrInvalid)
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	plan, err := s.Store.GetPlan(planID)
	if err != nil {
		return nil, err
	}
	asgs, err := s.Store.ListAssignments("")
	if err != nil {
		return nil, err
	}
	latest := map[string]models.Assignment{}
	for _, asg := range asgs {
		if _, ok := latest[asg.UserID]; !ok {
			latest[asg.UserID] = asg
		}
	}
	var affected []string
	for userID, asg := range latest {
		if asg.PlanID != plan.ID {
			continue
		}
		next := asg
		next.TrafficBytes = plan.TrafficBytes
		next.RateLimitBps = plan.RateLimitBps
		next.DeviceLimit = plan.DeviceLimit
		if prevDurationDays > 0 && prevDurationDays != plan.DurationDays && next.EndsAt != nil {
			ends := next.EndsAt.Add(time.Duration(plan.DurationDays-prevDurationDays) * 24 * time.Hour)
			next.EndsAt = &ends
		}
		op := ensureOpID("")
		if strings.TrimSpace(operationID) != "" {
			op = ensureOpID(operationID + "-" + userID)
		}
		err = s.Store.DB().Transaction(func(tx *gorm.DB) error {
			inner := store.New(tx)
			if _, err := inner.GetUser(userID); err != nil {
				return err
			}
			updates := map[string]any{
				"quota_bytes":    plan.TrafficBytes,
				"rate_limit_bps": plan.RateLimitBps,
				"device_limit":   plan.DeviceLimit,
				"updated_at":     time.Now().UTC(),
			}
			if next.EndsAt != nil {
				ends := *next.EndsAt
				updates["expires_at"] = &ends
			}
			if err := tx.Model(&models.NodeUser{}).Where("id = ?", userID).Updates(updates).Error; err != nil {
				return err
			}
			if err := inner.SaveAssignment(&next); err != nil {
				return err
			}
			if err := inner.SyncUserEffectiveUsedBytes(userID); err != nil {
				return err
			}
			return enqueueUserSync(inner, userID, "applyConfig", op)
		})
		if err != nil {
			return affected, err
		}
		affected = append(affected, userID)
	}
	return affected, nil
}

func (s *Service) Unassign(actor, userID, operationID string) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return fmt.Errorf("%w: user required", store.ErrInvalid)
	}
	if _, err := s.Store.GetUser(userID); err != nil {
		return err
	}
	operationID = ensureOpID(operationID)
	err := s.Store.DB().Transaction(func(tx *gorm.DB) error {
		inner := store.New(tx)
		if err := inner.DeleteAssignments(userID); err != nil {
			return err
		}
		if err := inner.DB().Model(&models.NodeUser{}).Where("id = ?", userID).Updates(map[string]any{
			"quota_bytes": 0,
			"updated_at":  time.Now().UTC(),
		}).Error; err != nil {
			return err
		}
		return inner.SyncUserEffectiveUsedBytes(userID)
	})
	if err != nil {
		return err
	}
	return enqueueUserSync(s.Store, userID, "applyConfig", operationID)
}

func (s *Service) UnassignPlan(actor, planID, operationID string) ([]string, error) {
	planID = strings.TrimSpace(planID)
	if planID == "" {
		return nil, fmt.Errorf("%w: plan required", store.ErrInvalid)
	}
	asgs, err := s.Store.ListAssignments("")
	if err != nil {
		return nil, err
	}
	seen := map[string]struct{}{}
	var affected []string
	for _, asg := range asgs {
		if asg.PlanID != planID {
			continue
		}
		if _, ok := seen[asg.UserID]; ok {
			continue
		}
		seen[asg.UserID] = struct{}{}
		if err := s.Unassign(actor, asg.UserID, ensureOpID(operationID)); err != nil {
			return affected, err
		}
		affected = append(affected, asg.UserID)
	}
	return affected, nil
}

func (s *Service) Renew(actor, userID, operationID string, now time.Time) (*models.Assignment, error) {
	operationID = ensureOpID(operationID)
	if existing, err := s.Store.FindAssignmentByOp(operationID); err == nil {
		return existing, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	var asg *models.Assignment
	err := s.Store.DB().Transaction(func(tx *gorm.DB) error {
		inner := store.New(tx)
		list, err := inner.ListAssignments(userID)
		if err != nil {
			return err
		}
		if len(list) == 0 {
			return fmt.Errorf("%w: no assignment", store.ErrInvalid)
		}
		latest := list[0]
		plan, err := inner.GetPlan(latest.PlanID)
		if err != nil {
			return err
		}
		user, err := inner.GetUser(userID)
		if err != nil {
			return err
		}
		base := now
		if latest.EndsAt != nil && latest.EndsAt.After(now) {
			base = *latest.EndsAt
		}
		ends := base.Add(time.Duration(plan.DurationDays) * 24 * time.Hour)
		asg = &models.Assignment{
			UserID:       userID,
			PlanID:       plan.ID,
			StartsAt:     now,
			EndsAt:       &ends,
			TrafficBytes: plan.TrafficBytes,
			RateLimitBps: plan.RateLimitBps,
			DeviceLimit:  plan.DeviceLimit,
			OperationID:  operationID,
		}
		updates := map[string]any{
			"expires_at": &ends,
			"updated_at": time.Now().UTC(),
		}
		if user.Status == models.UserExpired {
			updates["status"] = models.UserActive
		}
		if err := tx.Model(&models.NodeUser{}).Where("id = ?", user.ID).Updates(updates).Error; err != nil {
			return err
		}
		if err := inner.SaveAssignment(asg); err != nil {
			return err
		}
		return enqueueUserSync(inner, user.ID, "applyConfig", operationID)
	})
	if err != nil {
		return nil, err
	}
	return asg, nil
}

func (s *Service) Topup(actor, userID, operationID string, extraBytes int64) error {
	if extraBytes == 0 {
		return fmt.Errorf("%w: extra_bytes", store.ErrInvalid)
	}
	operationID = ensureOpID(operationID)
	return s.Store.DB().Transaction(func(tx *gorm.DB) error {
		inner := store.New(tx)
		if err := inner.AddLedger(userID, "topup", operationID, extraBytes); errors.Is(err, store.ErrConflict) {
			return nil
		} else if err != nil {
			return err
		}
		if err := tx.Model(&models.NodeUser{}).Where("id = ?", userID).
			UpdateColumn("quota_bytes", gorm.Expr("quota_bytes + ?", extraBytes)).Error; err != nil {
			return err
		}
		return enqueueUserSync(inner, userID, "syncQuota", operationID)
	})
}

func (s *Service) Modify(actor, userID, operationID string, quota *int64, rate *int64, devices *int, expires *time.Time) error {
	if quota != nil && *quota < 0 {
		return fmt.Errorf("%w: quota_bytes must be >= 0", store.ErrInvalid)
	}
	if rate != nil && *rate < 0 {
		return fmt.Errorf("%w: rate_limit_bps must be >= 0", store.ErrInvalid)
	}
	if devices != nil && *devices < 0 {
		return fmt.Errorf("%w: device_limit must be >= 0", store.ErrInvalid)
	}
	updates := map[string]any{
		"updated_at": time.Now().UTC(),
	}
	if quota != nil {
		updates["quota_bytes"] = *quota
	}
	if rate != nil {
		updates["rate_limit_bps"] = *rate
	}
	if devices != nil {
		updates["device_limit"] = *devices
	}
	if expires != nil {
		updates["expires_at"] = expires
	}
	res := s.Store.DB().Model(&models.NodeUser{}).Where("id = ?", userID).Updates(updates)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return store.ErrNotFound
	}
	return enqueueUserSync(s.Store, userID, "applyConfig", ensureOpID(operationID))
}

func (s *Service) Disable(_, userID, operationID string) error {
	if err := s.Store.SetUserStatus(userID, models.UserDisabled); err != nil {
		return err
	}
	user, err := s.Store.GetUser(userID)
	if err != nil {
		return err
	}
	return enqueueUserSync(s.Store, user.ID, "revokeUser", ensureOpID(operationID))
}

func (s *Service) RecordPresenceFromNode(nodeUUID string, users []store.UserPresence) error {
	for _, user := range users {
		if err := s.Store.RecordUserPresence(nodeUUID, user.UserID, user.Online, user.IPs); err != nil {
			if errors.Is(err, store.ErrForbidden) || errors.Is(err, store.ErrNotFound) {
				continue
			}
			return err
		}
	}
	return nil
}

func (s *Service) RecordUsage(userID string, bytes int64) error {
	return s.RecordUsageFromNode("", userID, bytes, "")
}

const maxUsageBatchBytes int64 = 1 << 50 // 1 PiB per single usage batch sanity cap

func usageDecile(used, quota int64) int64 {
	if quota <= 0 || used <= 0 {
		return 0
	}
	if used >= quota {
		return 10
	}
	// Exact overflow-safe floor(used * 10 / quota) for 0 < used < quota.
	hi, lo := bits.Mul64(uint64(used), 10)
	q, _ := bits.Div64(hi, lo, uint64(quota))
	return int64(q)
}

func isStaticInboundAccountID(userID string) bool {
	return strings.HasPrefix(userID, "socks-acct:") || strings.HasPrefix(userID, "http-acct:")
}

func satAddColumnExpr(col string, delta int64) any {
	return gorm.Expr(
		"CASE WHEN "+col+" > ? - ? THEN ? ELSE "+col+" + ? END",
		int64(math.MaxInt64), delta, int64(math.MaxInt64), delta,
	)
}

func (s *Service) RecordUsageFromNode(nodeUUID, userID string, bytes int64, batchID string) error {
	return s.RecordUsageFromNodeWithResetGen(nodeUUID, userID, bytes, batchID, nil)
}

func (s *Service) RecordUsageFromNodeWithResetGen(nodeUUID, userID string, bytes int64, batchID string, resetGen *uint64) error {
	return s.RecordUsageFromNodeWithDirections(nodeUUID, userID, bytes, 0, 0, batchID, resetGen)
}

func (s *Service) RecordUsageFromNodeWithDirections(nodeUUID, userID string, bytes, upBytes, downBytes int64, batchID string, resetGen *uint64) error {
	if bytes < 0 || upBytes < 0 || downBytes < 0 {
		return fmt.Errorf("%w: usage bytes must be >= 0", store.ErrInvalid)
	}
	if bytes == 0 && upBytes == 0 && downBytes == 0 {
		return nil
	}
	if isStaticInboundAccountID(strings.TrimSpace(userID)) {
		return nil
	}
	if bytes > maxUsageBatchBytes || upBytes > maxUsageBatchBytes || downBytes > maxUsageBatchBytes {
		return fmt.Errorf("%w: usage batch exceeds maximum allowed bytes", store.ErrInvalid)
	}
	if err := s.Store.UserOnNode(userID, nodeUUID); err != nil {
		return err
	}
	if strings.TrimSpace(batchID) == "" {
		batchID = uuid.NewString()
	}
	hasSplit := upBytes > 0 || downBytes > 0
	var pushTargets []string
	err := s.Store.DB().Transaction(func(tx *gorm.DB) error {
		inner := store.New(tx)
		before, err := inner.GetUser(userID)
		if err != nil {
			return err
		}
		prevUsed := before.UsedBytes

		legacyOp := batchID
		if strings.TrimSpace(userID) != "" {
			legacyOp = userID + ":" + batchID
		}
		if strings.TrimSpace(nodeUUID) == "" {
			seen, err := inner.UsageBatchSeen(userID, legacyOp)
			if err != nil {
				return err
			}
			if seen {
				return nil
			}
		}

		dedupOp := store.UsageDedupOpID(nodeUUID, batchID, userID)
		if strings.TrimSpace(nodeUUID) != "" && before.LastUsageOp == dedupOp {
			return nil
		}
		// Drop batches captured before the user's latest traffic reset so
		// in-flight or offline-replayed pre-reset traffic cannot bounce back
		// after a reset without writing empty dedup rows to the quota ledger.
		if resetGen != nil && *resetGen < before.TrafficResetGen {
			return nil
		}
		nodeMult := inner.NodeTrafficMultiplier(nodeUUID)
		userMult := models.EffectiveTrafficMultiplier(before.TrafficMultiplier)
		combinedMult := models.CombineTrafficMultipliers(nodeMult, userMult)

		var billedBytes, billedUp, billedDown int64
		if hasSplit {
			billedUp = models.ScaleTrafficBytes(upBytes, combinedMult)
			billedDown = models.ScaleTrafficBytes(downBytes, combinedMult)
			mode, err := inner.EffectiveUserTrafficMode(userID)
			if err != nil {
				return err
			}
			switch mode {
			case models.TrafficModeDown:
				billedBytes = billedDown
			case models.TrafficModeUp:
				billedBytes = billedUp
			default:
				billedBytes = models.SatAddInt64(billedUp, billedDown)
			}
		} else {
			billedBytes = models.ScaleTrafficBytes(bytes, combinedMult)
		}

		if err := inner.AddLedger(userID, "usage_dedup", dedupOp, billedBytes); errors.Is(err, store.ErrConflict) {
			return nil
		} else if err != nil {
			return err
		}

		reset := false
		if before.TrafficResetDay >= 1 && before.TrafficResetDay <= 31 {
			var resetErr error
			reset, resetErr = inner.ApplyUserTrafficReset(userID, time.Now().UTC())
			if resetErr != nil {
				return resetErr
			}
			if reset {
				prevUsed = 0
			}
		}

		lastOp := legacyOp
		if strings.TrimSpace(nodeUUID) != "" {
			lastOp = dedupOp
		}
		updates := map[string]any{
			"last_usage_op": lastOp,
			"updated_at":    time.Now().UTC(),
		}
		unmigratedLegacy := !reset && before.UsedBytes > 0 && before.UsedUpBytes == 0 && before.UsedDownBytes == 0 && before.UsedLegacyBytes == 0
		if hasSplit {
			if unmigratedLegacy {
				updates["used_legacy_bytes"] = before.UsedBytes
			}
			if billedUp > 0 {
				updates["used_up_bytes"] = satAddColumnExpr("used_up_bytes", billedUp)
			}
			if billedDown > 0 {
				updates["used_down_bytes"] = satAddColumnExpr("used_down_bytes", billedDown)
			}
			if billedBytes > 0 {
				updates["used_bytes"] = satAddColumnExpr("used_bytes", billedBytes)
			}
		} else if billedBytes > 0 {
			if unmigratedLegacy {
				updates["used_legacy_bytes"] = models.SatAddInt64(before.UsedBytes, billedBytes)
			} else {
				updates["used_legacy_bytes"] = satAddColumnExpr("used_legacy_bytes", billedBytes)
			}
			updates["used_bytes"] = satAddColumnExpr("used_bytes", billedBytes)
		}
		res := tx.Model(&models.NodeUser{}).Where("id = ?", userID).Updates(updates)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return store.ErrNotFound
		}

		updated, err := inner.GetUser(userID)
		if err != nil {
			return err
		}

		if reset {
			if err := enqueueUserSync(inner, userID, "syncQuota", trafficResetOpID(userID, updated.TrafficResetCycle)); err != nil {
				return err
			}
			nodes, _ := inner.NodeUUIDsForUser(userID)
			pushTargets = append(pushTargets, nodes...)
			return nil
		}

		if updated.QuotaBytes > 0 {
			reportedBilled := models.ScaleTrafficBytes(bytes, combinedMult)
			var drift int64
			if billedBytes >= reportedBilled {
				drift = billedBytes - reportedBilled
			} else {
				drift = reportedBilled - billedBytes
			}
			// Allow 1-byte rounding tolerance between Scale(up)+Scale(down) and Scale(up+down).
			reportingNodeDrift := hasSplit && drift > 1
			exhausted := billedBytes > 0 && updated.UsedBytes >= updated.QuotaBytes
			crossedDecile := billedBytes > 0 && usageDecile(prevUsed, updated.QuotaBytes) < usageDecile(updated.UsedBytes, updated.QuotaBytes)
			if exhausted || crossedDecile || reportingNodeDrift {
				nodes, err := inner.NodeUUIDsForUser(userID)
				if err != nil {
					return err
				}
				var syncTargets []string
				for _, n := range nodes {
					n = strings.TrimSpace(n)
					if n == "" {
						continue
					}
					if n == strings.TrimSpace(nodeUUID) {
						if !reportingNodeDrift {
							continue
						}
					} else if !exhausted && !crossedDecile {
						continue
					}
					syncTargets = append(syncTargets, n)
				}
				if len(syncTargets) > 0 {
					for _, targetNode := range syncTargets {
						if err := control.EnqueueSyncQuota(inner, targetNode, ""); err != nil {
							return err
						}
					}
					pushTargets = append(pushTargets, syncTargets...)
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, targetNode := range pushTargets {
		_ = control.PushPending(s.Store, targetNode)
	}
	return nil
}

// ResetUserTraffic zeroes one user's already counted bytes and pushes that
// zero to the user's nodes. The quota, expiry, and monthly reset day stay put.
// Relay users are rejected so a chain hop cannot be cleared from this action.
func (s *Service) ResetUserTraffic(userID string) error {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return fmt.Errorf("%w: user required", store.ErrInvalid)
	}
	var nodes []string
	err := s.Store.DB().Transaction(func(tx *gorm.DB) error {
		inner := store.New(tx)
		user, err := inner.GetUser(userID)
		if err != nil {
			return err
		}
		if models.IsRelayUser(user.Kind, user.Username) {
			return fmt.Errorf("%w: relay user", store.ErrInvalid)
		}
		res := tx.Model(&models.NodeUser{}).Where("id = ?", user.ID).Updates(map[string]any{
			"used_bytes":        int64(0),
			"used_up_bytes":     int64(0),
			"used_down_bytes":   int64(0),
			"used_legacy_bytes": int64(0),
			"traffic_reset_gen": gorm.Expr("traffic_reset_gen + 1"),
			"updated_at":        time.Now().UTC(),
		})
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return store.ErrNotFound
		}
		op, err := newManualTrafficResetOpID(user.ID)
		if err != nil {
			return err
		}
		if err := enqueueUserSync(inner, user.ID, "syncQuota", op); err != nil {
			return err
		}
		nodes, err = inner.NodeIDsForUser(user.ID)
		return err
	})
	if err != nil {
		return err
	}
	for _, nodeUUID := range nodes {
		_ = control.PushPending(s.Store, nodeUUID)
	}
	return nil
}

func newManualTrafficResetOpID(userID string) (string, error) {
	var buf [3]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	// Scope the reset op ID to the target user ("traffic-reset:<userID>:<6hex>",
	// 57 chars for a UUID) so older agents do not wipe other zero-usage users on
	// the same node, while still leaving room within 64 chars for multi-node suffixes.
	return "traffic-reset:" + strings.TrimSpace(userID) + ":" + hex.EncodeToString(buf[:]), nil
}

func (s *Service) SyncDueTrafficResets(at time.Time) ([]string, error) {
	if at.IsZero() {
		at = time.Now().UTC()
	}
	users, err := s.Store.ListMonthlyResetUsers()
	if err != nil {
		return nil, err
	}
	var ids []string
	for i := range users {
		// Pre-check cycle key against the read-only snapshot so the 15s ticker
		// opens zero SQLite write transactions when no user is actually due.
		day := users[i].TrafficResetDay
		if day < 1 || day > 31 {
			continue
		}
		cycleKey := trafficreset.FromFields(&day, "", "").CycleKey(at)
		if cycleKey == "" || cycleKey == users[i].TrafficResetCycle {
			continue
		}
		id := users[i].ID
		applied := false
		err := s.Store.DB().Transaction(func(tx *gorm.DB) error {
			inner := store.New(tx)
			ok, err := inner.ApplyUserTrafficReset(id, at)
			if err != nil {
				return err
			}
			if !ok {
				return nil
			}
			user, err := inner.GetUser(id)
			if err != nil {
				return err
			}
			if err := enqueueUserSync(inner, id, "syncQuota", trafficResetOpID(id, user.TrafficResetCycle)); err != nil {
				return err
			}
			applied = true
			return nil
		})
		if err != nil {
			return ids, err
		}
		if applied {
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func trafficResetOpID(userID, cycle string) string {
	return "traffic-reset:" + userID + ":" + cycle
}

func nodeScopedOpID(operationID, nodeUUID string, index int) string {
	if index == 0 {
		return operationID
	}
	candidate := operationID + "-" + nodeUUID
	if len(candidate) <= 64 {
		return candidate
	}
	sum := sha256.Sum256([]byte(operationID + ":" + nodeUUID))
	suffix := hex.EncodeToString(sum[:6]) // 12 hex chars
	if strings.HasPrefix(operationID, "traffic-reset:") {
		rest := strings.TrimPrefix(operationID, "traffic-reset:")
		if targetUser, _, hasColon := strings.Cut(rest, ":"); hasColon {
			prefix := "traffic-reset:" + targetUser + ":"
			if len(prefix)+len(suffix) <= 64 {
				return prefix + suffix
			}
		}
	}
	maxPrefix := 64 - 1 - len(suffix)
	if maxPrefix < 0 {
		return suffix
	}
	if len(operationID) > maxPrefix {
		return operationID[:maxPrefix] + "-" + suffix
	}
	return operationID + "-" + suffix
}

func enqueueUserSync(st *store.Store, userID, kind, operationID string) error {
	nodes, err := st.NodeIDsForUser(userID)
	if err != nil {
		return err
	}
	operationID = ensureOpID(operationID)
	for i, nodeUUID := range nodes {
		if nodeUUID == "" {
			continue
		}
		op := nodeScopedOpID(operationID, nodeUUID, i)
		var payload []byte
		if kind == "revokeUser" {
			payload, err = json.Marshal(map[string]any{"user_ids": []string{userID}})
		} else {
			snap, snapErr := st.NodeSnapshot(nodeUUID)
			if snapErr != nil {
				return snapErr
			}
			payload, err = json.Marshal(snap)
		}
		if err != nil {
			return err
		}
		if err := st.EnqueueCommand(&models.ControlCommand{
			OperationID: op,
			NodeUUID:    nodeUUID,
			Kind:        kind,
			PayloadJSON: string(payload),
			Status:      models.CmdPending,
		}); err != nil {
			return err
		}
	}
	return nil
}

func (s *Service) SnapshotPayload(nodeUUID string) (string, error) {
	snap, err := s.Store.NodeSnapshot(nodeUUID)
	if err != nil {
		return "", err
	}
	b, err := json.Marshal(snap)
	return string(b), err
}

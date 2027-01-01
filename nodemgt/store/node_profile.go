package store

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/nuomiiiii/lite/nodemgt/models"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

const (
	DialStackDual       = "dual"
	DialStackIPv4       = "ipv4"
	DialStackIPv6       = "ipv6"
	DialStackPreferIPv4 = "prefer_ipv4"
	DialStackPreferIPv6 = "prefer_ipv6"
)

func NormalizeDialStack(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DialStackIPv4, "ipv4_only", "useipv4":
		return DialStackIPv4
	case DialStackIPv6, "ipv6_only", "useipv6":
		return DialStackIPv6
	case DialStackPreferIPv4, "useipv4v6":
		return DialStackPreferIPv4
	case DialStackPreferIPv6, "useipv6v4":
		return DialStackPreferIPv6
	default:
		return DialStackDual
	}
}

func (s *Store) NodeDialStack(nodeUUID string) string {
	row, err := s.GetNodeProfile(nodeUUID)
	if err != nil || row == nil {
		return DialStackDual
	}
	return NormalizeDialStack(row.DialStack)
}

func (s *Store) GetNodeProfile(nodeUUID string) (*models.NodeProfile, error) {
	nodeUUID = strings.TrimSpace(nodeUUID)
	if nodeUUID == "" {
		return nil, ErrNotFound
	}
	var row models.NodeProfile
	if err := s.readDB().First(&row, "node_uuid = ?", nodeUUID).Error; err != nil {
		if err == gorm.ErrRecordNotFound || strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil, ErrNotFound
		}
		return nil, err
	}
	return &row, nil
}

func (s *Store) ListNodeProfiles() ([]models.NodeProfile, error) {
	var rows []models.NodeProfile
	if err := s.readDB().Order("node_uuid ASC").Find(&rows).Error; err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "no such table") {
			return nil, nil
		}
		return nil, err
	}
	return rows, nil
}

func (s *Store) NodeTrafficMultiplier(nodeUUID string) float64 {
	row, err := s.GetNodeProfile(nodeUUID)
	if err != nil || row == nil {
		return 1
	}
	return models.EffectiveTrafficMultiplier(row.TrafficMultiplier)
}

func (s *Store) UpsertNodeProfile(nodeUUID, dialStack string, xrayDoH *[]string) (*models.NodeProfile, error) {
	return s.UpsertNodeProfileWithMultiplier(nodeUUID, dialStack, xrayDoH, nil, false)
}

func (s *Store) UpsertNodeProfileWithMultiplier(nodeUUID, dialStack string, xrayDoH *[]string, trafficMultiplier *float64, setMultiplier bool) (*models.NodeProfile, error) {
	nodeUUID = strings.TrimSpace(nodeUUID)
	if nodeUUID == "" {
		return nil, ErrNotFound
	}
	dialStackProvided := strings.TrimSpace(dialStack) != ""
	row := models.NodeProfile{
		NodeUUID:  nodeUUID,
		DialStack: NormalizeDialStack(dialStack),
		UpdatedAt: time.Now().UTC(),
	}
	columns := []string{"updated_at"}
	if dialStackProvided {
		columns = append(columns, "dial_stack")
	}
	if xrayDoH != nil {
		doh, err := normalizeXrayDoH(*xrayDoH)
		if err != nil {
			return nil, err
		}
		row.XrayDoH = doh
		columns = append(columns, "xray_doh")
	}
	if setMultiplier {
		norm, err := models.NormalizeTrafficMultiplier(trafficMultiplier)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		row.TrafficMultiplier = norm
		columns = append(columns, "traffic_multiplier")
	}
	err := s.db.Transaction(func(tx *gorm.DB) error {
		before, err := New(tx).GetNodeProfile(nodeUUID)
		if err == ErrNotFound {
			before = &models.NodeProfile{DialStack: DialStackDual}
		} else if err != nil {
			return err
		}
		if err := tx.Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "node_uuid"}},
			DoUpdates: clause.AssignmentColumns(columns),
		}).Create(&row).Error; err != nil {
			return err
		}
		effectiveStack := NormalizeDialStack(before.DialStack)
		if dialStackProvided {
			effectiveStack = row.DialStack
		}
		if NormalizeDialStack(before.DialStack) == effectiveStack && (xrayDoH == nil || slices.Equal(before.XrayDoH, row.XrayDoH)) {
			return nil
		}
		// Invalidate results and in-flight probes together. The entry did not
		// change, so keep the chain timestamp used for its delivery status.
		return tx.Model(&models.ForwardChain{}).
			Where("mode = ? AND home_node_uuid = ?", chainModeReverse, nodeUUID).
			UpdateColumns(map[string]any{
				"revision":         gorm.Expr("revision + 1"),
				"reverse_probe_ok": nil, "reverse_probe_exit_ip": nil, "reverse_probe_error": nil,
				"reverse_probe_latency_ms": nil, "reverse_probe_checked_at": nil,
			}).Error
	})
	if err != nil {
		return nil, err
	}
	return s.GetNodeProfile(nodeUUID)
}

func normalizeXrayDoH(endpoints []string) ([]string, error) {
	var result []string
	for _, endpoint := range endpoints {
		raw := strings.TrimSpace(endpoint)
		if raw == "" {
			continue
		}
		parsed, err := url.Parse(raw)
		if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "https+local") ||
			parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
			return nil, fmt.Errorf("%w: node_xray_doh_invalid", ErrInvalid)
		}
		result = append(result, parsed.String())
	}
	return result, nil
}

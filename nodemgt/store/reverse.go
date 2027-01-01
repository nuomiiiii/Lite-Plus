package store

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"github.com/nuomiiiii/lite/nodemgt/inboundcfg"
	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/secretcrypt"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"gorm.io/gorm"
)

const chainModeReverse = "reverse"

func (s *Store) reverseChainForInbound(inboundID string) (*models.ForwardChain, error) {
	var row models.ForwardChain
	links := s.db.Model(&models.ForwardLink{}).Select("chain_id").Where("source_inbound_id = ?", inboundID)
	err := s.db.Where("mode = ? AND id IN (?)", chainModeReverse, links).Take(&row).Error
	if err == gorm.ErrRecordNotFound {
		return nil, nil
	}
	return &row, err
}

func (s *Store) reverseLink(chainID string) (models.ForwardLink, error) {
	var link models.ForwardLink
	err := s.readDB().Where("chain_id = ?", chainID).Take(&link).Error
	return link, err
}

func (s *Store) upsertReverseChain(in ChainUpsert) (*ChainView, []string, error) {
	sources := uniqueIDs(in.SourceInboundIDs)
	home := strings.TrimSpace(in.HomeNodeUUID)
	if len(sources) != 1 || home == "" || len(in.LandingInboundIDs) > 0 ||
		(in.BackupDirect != nil && *in.BackupDirect) || (in.FallbackDirect != nil && *in.FallbackDirect) ||
		(in.Strategy != "" && in.Strategy != chainStrategyNone) {
		return nil, nil, fmt.Errorf("%w: chain_reverse_endpoints", ErrInvalid)
	}
	id := strings.TrimSpace(in.ID)
	var affected []string
	err := s.db.Transaction(func(tx *gorm.DB) error {
		st := New(tx)
		source, err := st.GetInbound(sources[0])
		if err != nil {
			return err
		}
		if source.NodeUUID == home {
			return fmt.Errorf("%w: chain_reverse_endpoints", ErrInvalid)
		}
		row := &models.ForwardChain{Mode: chainModeReverse, Strategy: chainStrategyNone, Enabled: true}
		if id != "" {
			row, err = st.getChain(id)
			if err != nil {
				return err
			}
			link, err := st.reverseLink(id)
			if err != nil {
				return err
			}
			if row.Mode != chainModeReverse || link.SourceInboundID != source.ID {
				return fmt.Errorf("%w: chain_reverse_in_use", ErrConflict)
			}
			if row.HomeNodeUUID != home {
				affected = append(affected, row.HomeNodeUUID)
			}
		} else {
			chains, err := st.chainsUsingInbound(source.ID)
			if err != nil {
				return err
			}
			if len(chains) > 0 {
				return fmt.Errorf("%w: chain_reverse_in_use", ErrConflict)
			}
			if err := st.inboundHasManualForwarding(source.ID); err != nil {
				return err
			}
		}
		// Losing the advertised address must not prevent shutting down or
		// renaming an already-disabled link. Still validate new links, endpoint
		// changes, and enabled links.
		effectiveEnabled := row.Enabled
		if in.Enabled != nil {
			effectiveEnabled = *in.Enabled
		}
		if id == "" || row.HomeNodeUUID != home || effectiveEnabled {
			if _, err := st.reverseDial(*source); err != nil {
				return err
			}
		}
		if row.ReverseSecret == "" || row.HomeNodeUUID != home {
			row.ReverseSecret, err = secretcrypt.Seal(newID())
			if err != nil {
				return err
			}
		}
		row.HomeNodeUUID = home
		row.ReverseProbe = nil
		row.Name = strings.TrimSpace(in.Name)
		if row.Name == "" {
			row.Name = source.Name
		}
		if in.Enabled != nil {
			row.Enabled = *in.Enabled
		}
		if err := st.saveChain(row); err != nil {
			return err
		}
		if id == "" {
			link := models.ForwardLink{ID: newID(), ChainID: row.ID, SourceInboundID: source.ID}
			if err := tx.Create(&link).Error; err != nil {
				return err
			}
		}
		id = row.ID
		affected = append(affected, source.NodeUUID, home)
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	view, err := s.GetChainView(id)
	return view, uniqueIDs(affected), err
}

// SaveReverseProbe records the latest completed check without modifying the
// configuration timestamp. Checks on superseded configurations are discarded.
func (s *Store) SaveReverseProbe(chain *ChainView, source *models.Inbound, probe models.ReverseProbeResult) (bool, error) {
	currentSource := s.db.Model(&models.Inbound{}).Select("id").
		Where("id = ? AND updated_at = ?", source.ID, source.UpdatedAt)
	res := s.db.Model(&models.ForwardChain{}).
		Where("id = ? AND mode = ? AND enabled = ? AND updated_at = ?", chain.ID, chainModeReverse, true, chain.UpdatedAt).
		Where("revision = ?", chain.Revision).
		Where("EXISTS (?)", currentSource).
		Where("reverse_probe_checked_at IS NULL OR reverse_probe_checked_at <= ?", probe.CheckedAt).
		UpdateColumns(map[string]any{
			"reverse_probe_ok":         probe.OK,
			"reverse_probe_exit_ip":    probe.ExitIP,
			"reverse_probe_error":      probe.Error,
			"reverse_probe_latency_ms": probe.LatencyMS,
			"reverse_probe_checked_at": probe.CheckedAt,
		})
	return res.RowsAffected > 0, res.Error
}

func (s *Store) reverseDial(source models.Inbound) (v2.ReverseForward, error) {
	cfg := inboundcfg.Parse(source.SettingsJSON)
	if source.Core != models.CoreXray || source.Protocol != "vless" ||
		(cfg.Transport != "" && cfg.Transport != "tcp" && cfg.Transport != "raw") ||
		cfg.Security != "reality" || cfg.RealityPublicKey == "" || inboundcfg.ShareSNI(cfg) == "" {
		return v2.ReverseForward{}, fmt.Errorf("%w: chain_reverse_requires_reality", ErrInvalid)
	}
	address, port, _ := s.landingDial(&source, cfg)
	ip, _ := netip.ParseAddr(address)
	stack := strings.ToLower(strings.TrimSpace(cfg.Stack))
	share := inboundcfg.NormalizeShareStrategy(cfg.ShareStrategy)
	explicitHost := strings.TrimSpace(cfg.PublicHost) != ""
	callbackHost := ""
	if share == "other" || (share == "none" && explicitHost) {
		switch {
		case validReverseCallbackIP(ip, stack):
			callbackHost = ip.String()
		default:
			host, ok := publicReverseHostname(address)
			if !ok {
				return v2.ReverseForward{}, fmt.Errorf("%w: chain_reverse_requires_public_ip", ErrInvalid)
			}
			callbackHost = host
		}
	} else {
		if !ip.IsValid() || share == "node" || (share == "none" && !explicitHost) {
			v4, v6 := s.nodeIPs(source.NodeUUID)
			// Preserve IPv4 as the default for existing dual-stack inbounds.
			for _, fallback := range []string{v4, v6} {
				candidate, _ := netip.ParseAddr(fallback)
				if validReverseCallbackIP(candidate, stack) {
					ip = candidate
					break
				}
			}
		}
		if !validReverseCallbackIP(ip, stack) {
			return v2.ReverseForward{}, fmt.Errorf("%w: chain_reverse_requires_public_ip", ErrInvalid)
		}
		callbackHost = ip.String()
	}
	if cfg.PublicPort > 0 {
		port = cfg.PublicPort
	} else if port == 0 {
		port = source.Port
	}
	if port <= 0 || port > 65535 {
		return v2.ReverseForward{}, fmt.Errorf("%w: chain_reverse_requires_public_ip", ErrInvalid)
	}
	fp := cfg.Fingerprint
	if fp == "" {
		fp = "chrome"
	}
	shortID, _, _ := strings.Cut(cfg.RealityShortID, ",")
	return v2.ReverseForward{
		Address: callbackHost, Port: port, Flow: cfg.Flow, PublicKey: cfg.RealityPublicKey,
		SNI: inboundcfg.ShareSNI(cfg), ShortID: strings.TrimSpace(shortID), Fingerprint: fp,
	}, nil
}

func publicReverseHostname(raw string) (string, bool) {
	host := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t/\\@:") {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return "", false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", false
			}
		}
	}
	return host, true
}

var reverseBlockedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var reverseBlockedV6 = []netip.Prefix{
	netip.MustParsePrefix("2001::/32"), // Teredo
	netip.MustParsePrefix("2002::/16"), // 6to4 (can embed 127.0.0.1)
}

var reverseGlobalV6 = netip.MustParsePrefix("2000::/3")

func validReverseCallbackIP(ip netip.Addr, stack string) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is4In6() {
		return false
	}
	if ip.Is4() {
		if stack == "ipv6" {
			return false
		}
		for _, pfx := range reverseBlockedV4 {
			if pfx.Contains(ip) {
				return false
			}
		}
		return true
	}
	if stack == "ipv4" || !reverseGlobalV6.Contains(ip) {
		return false
	}
	for _, pfx := range reverseBlockedV6 {
		if pfx.Contains(ip) {
			return false
		}
	}
	return true
}

func (s *Store) reverseSnapshot(nodeUUID string) ([]v2.ReverseForward, []models.Route, error) {
	rdb := s.readDB()
	var chains []models.ForwardChain
	localSources := rdb.Model(&models.Inbound{}).Select("id").Where("node_uuid = ?", nodeUUID)
	localLinks := rdb.Model(&models.ForwardLink{}).Select("chain_id").Where("source_inbound_id IN (?)", localSources)
	if err := rdb.Where("mode = ? AND (home_node_uuid = ? OR id IN (?))", chainModeReverse, nodeUUID, localLinks).
		Order("id ASC").Find(&chains).Error; err != nil {
		return nil, nil, err
	}
	var rows []v2.ReverseForward
	var guards []models.Route
	for _, chain := range chains {
		link, err := s.reverseLink(chain.ID)
		if err != nil {
			if isNotFound(err) {
				continue
			}
			return nil, nil, err
		}
		source, err := s.GetInbound(link.SourceInboundID)
		if err != nil {
			if isNotFound(err) {
				continue
			}
			return nil, nil, err
		}
		enabled := chain.Enabled && source.Enabled
		if source.NodeUUID == nodeUUID {
			if !enabled {
				continue
			}
			row := v2.ReverseForward{ID: chain.ID, InboundID: source.ID, Enabled: true}
			rule, err := json.Marshal(map[string]string{"inbound_id": source.ID, "outbound_id": "block"})
			if err != nil {
				return nil, nil, err
			}
			// Block ordinary use only while the reverse tunnel is on.
			guards = append(guards, models.Route{
				ID: chain.ID, NodeUUID: nodeUUID, Enabled: true, Priority: -2147483648,
				RuleJSON: string(rule),
			})
			row.Flow = inboundcfg.Parse(source.SettingsJSON).Flow
			opened, openErr := secretcrypt.Open(chain.ReverseSecret)
			if openErr != nil {
				row.Enabled = false
				row.Flow = ""
			} else {
				row.UUID = opened
			}
			rows = append(rows, row)
		} else if enabled {
			row, err := s.reverseDial(*source)
			if err != nil {
				continue
			}
			opened, openErr := secretcrypt.Open(chain.ReverseSecret)
			if openErr != nil {
				continue
			}
			row.ID, row.Enabled = chain.ID, true
			row.UUID = opened
			rows = append(rows, row)
		}
	}
	return rows, guards, nil
}

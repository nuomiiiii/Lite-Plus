package sub

import (
	"strings"

	dbmodels "github.com/nuomiiiii/lite/database/models"
	"github.com/nuomiiiii/lite/nodemgt/inboundcfg"
	"github.com/nuomiiiii/lite/nodemgt/models"
	"github.com/nuomiiiii/lite/nodemgt/store"
)

func ForUser(st *store.Store, user models.NodeUser) ([]Node, error) {
	if models.IsRelayUser(user.Kind, user.Username) {
		return nil, nil
	}
	grants, err := st.ListGrants(user.ID)
	if err != nil {
		return nil, err
	}
	if len(grants) == 0 {
		return nil, nil
	}
	granted := make(map[string]bool, len(grants))
	inboundIDs := make([]string, 0, len(grants))
	for _, g := range grants {
		if g.InboundID == "" || granted[g.InboundID] {
			continue
		}
		granted[g.InboundID] = true
		inboundIDs = append(inboundIDs, g.InboundID)
	}
	if len(inboundIDs) == 0 {
		return nil, nil
	}
	inbounds, err := st.ListInboundsByIDs(inboundIDs)
	if err != nil {
		return nil, err
	}
	if len(inbounds) == 0 {
		return nil, nil
	}
	creds, err := st.ListCredentials(user.ID)
	if err != nil {
		return nil, err
	}
	nodeUUIDs := make([]string, 0, len(inbounds))
	seenNodes := make(map[string]struct{}, len(inbounds))
	certIDs := make([]string, 0)
	seenCerts := make(map[string]struct{})
	for _, in := range inbounds {
		if in.NodeUUID != "" {
			if _, ok := seenNodes[in.NodeUUID]; !ok {
				seenNodes[in.NodeUUID] = struct{}{}
				nodeUUIDs = append(nodeUUIDs, in.NodeUUID)
			}
		}
		if cid := strings.TrimSpace(inboundcfg.Parse(in.SettingsJSON).CertID); cid != "" {
			if _, ok := seenCerts[cid]; !ok {
				seenCerts[cid] = struct{}{}
				certIDs = append(certIDs, cid)
			}
		}
	}
	certs, err := st.ListCertsForNodesSummary(nodeUUIDs, certIDs)
	if err != nil {
		return nil, err
	}
	return assembleWithAddrs(user, inbounds, creds, granted, nodeShareAddrs(st, nodeUUIDs), certs), nil
}

func nodeShareAddrs(st *store.Store, nodeUUIDs []string) map[string]nodeAddr {
	hosts := make(map[string]nodeAddr, len(nodeUUIDs))
	if len(nodeUUIDs) == 0 {
		return hosts
	}
	const chunkSize = 500
	for start := 0; start < len(nodeUUIDs); start += chunkSize {
		end := start + chunkSize
		if end > len(nodeUUIDs) {
			end = len(nodeUUIDs)
		}
		var rows []struct {
			UUID string `gorm:"column:uuid"`
			IPv4 string `gorm:"column:ipv4"`
			IPv6 string `gorm:"column:ipv6"`
		}
		if err := st.ReadDB().Model(&dbmodels.Client{}).
			Select("uuid", "ipv4", "ipv6").
			Where("uuid IN ?", nodeUUIDs[start:end]).
			Find(&rows).Error; err != nil {
			continue
		}
		for _, client := range rows {
			addrs := nodeAddr{
				IPv4: strings.TrimSpace(client.IPv4),
				IPv6: strings.TrimSpace(client.IPv6),
			}
			if addrs.IPv4 != "" || addrs.IPv6 != "" {
				hosts[client.UUID] = addrs
			}
		}
	}
	return hosts
}

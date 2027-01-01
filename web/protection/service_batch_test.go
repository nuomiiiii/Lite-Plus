package protection

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nuomiiiii/lite/cmd/flags"
	"github.com/nuomiiiii/lite/database/dbcore"
	"github.com/nuomiiiii/lite/database/models"
	protstore "github.com/nuomiiiii/lite/database/protection"
	v2 "github.com/nuomiiiii/lite/protocol/v2"
	"github.com/nuomiiiii/lite/utils/instancekey"
)

func TestMain(m *testing.M) {
	cleanupKey := instancekey.SetupTempFileForTest()
	tmpDir, err := os.MkdirTemp("", "lite-plus-prot-svc-*")
	if err != nil {
		panic(err)
	}
	flags.DatabaseType = flags.DatabaseTypeSQLite
	flags.DatabaseFile = filepath.Join(tmpDir, "prot-svc.db")
	_ = dbcore.GetDBInstance()
	code := m.Run()
	_ = dbcore.Close()
	_ = os.RemoveAll(tmpDir)
	cleanupKey()
	os.Exit(code)
}

func TestProtectionBatchClientLookupSupportsGroupsViewAndFanout(t *testing.T) {
	if dbcore.GetReadDBInstance() == dbcore.GetDBInstance() {
		t.Fatalf("expected dedicated file-backed SQLite read pool")
	}

	db := dbcore.GetDBInstance()
	now := time.Now().UTC()
	c1 := models.Client{
		UUID:                     "prot-svc-node-1",
		Token:                    "tok-prot-1",
		Name:                     "Tokyo-Edge-1",
		OS:                       "Ubuntu 24.04 Linux",
		RemoteProtocol:           2,
		RemoteControlEnabled:     true,
		ServiceProtection:        true,
		ServiceProtectionVersion: v2.ServiceProtectionVersion,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	c2 := models.Client{
		UUID:                     "prot-svc-node-2",
		Token:                    "tok-prot-2",
		Name:                     "SG-Edge-2",
		OS:                       "Debian 12 Linux",
		RemoteProtocol:           2,
		RemoteControlEnabled:     true,
		ServiceProtection:        true,
		ServiceProtectionVersion: v2.ServiceProtectionVersion,
		CreatedAt:                now,
		UpdatedAt:                now,
	}
	unsupported := models.Client{
		UUID:                 "prot-svc-node-old",
		Token:                "tok-prot-old",
		Name:                 "Legacy-Windows",
		OS:                   "Windows Server 2022",
		RemoteProtocol:       1,
		RemoteControlEnabled: false,
		CreatedAt:            now,
		UpdatedAt:            now,
	}
	for _, cl := range []models.Client{c1, c2, unsupported} {
		if err := db.Create(&cl).Error; err != nil {
			t.Fatalf("seed client %s: %v", cl.UUID, err)
		}
	}
	for _, uuid := range []string{c1.UUID, c2.UUID} {
		if _, err := protstore.EnsureConfig(uuid); err != nil {
			t.Fatalf("EnsureConfig %s: %v", uuid, err)
		}
		if err := protstore.SaveCapability(uuid, v2.ProtectionCapability{
			Linux:        true,
			NftPresent:   true,
			RuntimeReady: true,
		}); err != nil {
			t.Fatalf("SaveCapability %s: %v", uuid, err)
		}
	}

	// CreateGroup must retain both supported Linux nodes (deduplicating repeated UUIDs)
	// and drop the unsupported one.
	grp, err := CreateGroup("Edge Group", []string{c1.UUID, c2.UUID, c1.UUID, " " + c2.UUID + " ", unsupported.UUID})
	if err != nil {
		t.Fatalf("CreateGroup: %v", err)
	}
	members, err := protstore.ListMembers(grp.ID)
	if err != nil {
		t.Fatalf("ListMembers: %v", err)
	}
	if len(members) != 2 {
		t.Fatalf("expected 2 ready members after CreateGroup, got %d: %+v", len(members), members)
	}

	// UpdateGroup with the same ready members must keep them (not evict or write leave rows).
	updated, err := UpdateGroup(grp.ID, "Edge Group v2", true, []string{c1.UUID, c2.UUID})
	if err != nil {
		t.Fatalf("UpdateGroup: %v", err)
	}
	if updated.Name != "Edge Group v2" {
		t.Fatalf("unexpected group name: %s", updated.Name)
	}
	membersAfter, err := protstore.ListMembers(grp.ID)
	if err != nil || len(membersAfter) != 2 {
		t.Fatalf("expected 2 members preserved after UpdateGroup, got %d err=%v", len(membersAfter), err)
	}
	leaves1, _ := protstore.ListPendingLeaves(c1.UUID)
	leaves2, _ := protstore.ListPendingLeaves(c2.UUID)
	if len(leaves1) != 0 || len(leaves2) != 0 {
		t.Fatalf("expected 0 leave rows when members remain ready, got c1=%d c2=%d", len(leaves1), len(leaves2))
	}

	// View must return populated member names and supported=true via batched GetClientsByUUIDs.
	view, err := View(c1)
	if err != nil {
		t.Fatalf("View: %v", err)
	}
	groupViews, ok := view["groups"].([]map[string]any)
	if !ok || len(groupViews) == 0 {
		t.Fatalf("expected groups in View, got %#v", view["groups"])
	}
	var foundMembers []map[string]any
	for _, gv := range groupViews {
		if gv["id"] == grp.ID {
			foundMembers, _ = gv["members"].([]map[string]any)
		}
	}
	if len(foundMembers) != 2 {
		t.Fatalf("expected 2 member views for %s, got %+v", grp.ID, foundMembers)
	}
	seenNames := map[string]bool{}
	for _, mv := range foundMembers {
		name, _ := mv["name"].(string)
		sup, _ := mv["supported"].(bool)
		if name == "" || !sup {
			t.Fatalf("member view must include real name and supported=true, got %+v", mv)
		}
		seenNames[name] = true
	}
	if !seenNames["Tokyo-Edge-1"] || !seenNames["SG-Edge-2"] {
		t.Fatalf("missing expected member names: %+v", seenNames)
	}

	// fanoutSharedBan must NOT mark ready peer c2 as DeliveryUnsupported.
	hit := v2.ProtectionBanReason{
		BanID:      "ban-fanout-1",
		EventID:    "evt-fanout-1",
		IP:         "198.51.100.88",
		GroupID:    grp.ID,
		SourceNode: c1.UUID,
		ReasonType: v2.ProtectionReasonSSHAuth,
		CreatedAt:  now.Format(time.RFC3339Nano),
		ExpiresAt:  now.Add(time.Hour).Format(time.RFC3339Nano),
	}
	if err := fanoutSharedBan(c1.UUID, hit); err != nil {
		t.Fatalf("fanoutSharedBan: %v", err)
	}
	membersAfterFanout, err := protstore.ListMembers(grp.ID)
	if err != nil {
		t.Fatalf("ListMembers after fanout: %v", err)
	}
	for _, m := range membersAfterFanout {
		if m.Client == c2.UUID && m.DeliveryStatus == protstore.DeliveryUnsupported {
			t.Fatalf("ready peer %s must NOT be marked unsupported during fanoutSharedBan: %+v", c2.UUID, m)
		}
	}
}

package ddns

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func openTestDatabase(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error = %v", err)
		}
	})
	return database
}

type fakeProviderClient struct {
	zones          []Zone
	records        map[string][]providerRecord
	nextRecordID   int
	updateErr      error
	lastUpdateZone Zone
	lastUpdateID   string
	lastUpdateIn   RecordInput
	updateCalls    int
	newRecordID    string
}

func newFakeProviderClient() *fakeProviderClient {
	return &fakeProviderClient{records: make(map[string][]providerRecord)}
}

func (client *fakeProviderClient) ListZones(ctx context.Context) ([]Zone, error) {
	return append([]Zone(nil), client.zones...), nil
}

func (client *fakeProviderClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	return append([]providerRecord(nil), client.records[zone.ID]...), nil
}

func (client *fakeProviderClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	client.nextRecordID++
	record := providerRecord{
		ID:       "rec-" + strconv.Itoa(client.nextRecordID),
		Name:     input.Name,
		Type:     input.Type,
		Value:    input.Value,
		TTL:      input.TTL,
		Priority: input.Priority,
		Weight:   input.Weight,
		Port:     input.Port,
		Flags:    input.Flags,
		Tag:      input.Tag,
	}
	client.records[zone.ID] = append(client.records[zone.ID], record)
	return record, nil
}

func (client *fakeProviderClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	client.updateCalls++
	client.lastUpdateZone = zone
	client.lastUpdateID = recordID
	client.lastUpdateIn = input
	if client.updateErr != nil {
		return providerRecord{}, client.updateErr
	}
	records := client.records[zone.ID]
	for index := range records {
		if records[index].ID != recordID {
			continue
		}
		if client.newRecordID != "" {
			records[index].ID = client.newRecordID
		}
		records[index].Name = input.Name
		records[index].Type = input.Type
		records[index].Value = input.Value
		records[index].TTL = input.TTL
		client.records[zone.ID] = records
		return records[index], nil
	}
	return providerRecord{}, ErrRecordNotFound
}

func (client *fakeProviderClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	records := client.records[zone.ID]
	filtered := make([]providerRecord, 0, len(records))
	for _, record := range records {
		if record.ID != recordID {
			filtered = append(filtered, record)
		}
	}
	client.records[zone.ID] = filtered
	return nil
}

func newTestManager(t *testing.T, client *fakeProviderClient) *Manager {
	t.Helper()
	manager, err := NewManager(openTestDatabase(t), testLogger())
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	manager.clientFactory = func(provider Provider) (providerClient, error) {
		return client, nil
	}
	return manager
}

func TestProviderLifecycleAndValidation(t *testing.T) {
	manager := newTestManager(t, newFakeProviderClient())

	if _, err := manager.CreateProvider(ProviderInput{Type: "unknown"}); err == nil {
		t.Fatal("CreateProvider(unknown) error = nil")
	}
	if _, err := manager.CreateProvider(ProviderInput{Type: "cloudflare"}); err == nil {
		t.Fatal("CreateProvider(cloudflare without token) error = nil")
	}
	if _, err := manager.CreateProvider(ProviderInput{Type: "acmedns", Config: map[string]string{"api_url": "https://auth.acme-dns.io"}}); err == nil {
		t.Fatal("CreateProvider(acmedns) error = nil")
	}

	view, err := manager.CreateProvider(ProviderInput{
		Type:   "cloudflare",
		Config: map[string]string{"api_token": " token "},
	})
	if err != nil {
		t.Fatalf("CreateProvider() error = %v", err)
	}
	if view.ID != 1 || view.Name != "Cloudflare" || !view.Configured || view.TypeName != "Cloudflare" {
		t.Fatalf("CreateProvider() view = %#v", view)
	}

	name := "主账号"
	updated, err := manager.UpdateProvider(view.ID, ProviderPatch{Name: &name})
	if err != nil {
		t.Fatalf("UpdateProvider() error = %v", err)
	}
	if updated.Name != "主账号" {
		t.Fatalf("UpdateProvider() name = %q", updated.Name)
	}
	providerType := "alidns"
	if _, err := manager.UpdateProvider(view.ID, ProviderPatch{Type: &providerType}); err == nil {
		t.Fatal("UpdateProvider(type change without config) error = nil")
	}
	if _, err := manager.UpdateProvider(view.ID, ProviderPatch{
		Type:   &providerType,
		Config: map[string]string{"access_key_id": "id", "access_key_secret": "secret"},
	}); err != nil {
		t.Fatalf("UpdateProvider(type+config) error = %v", err)
	}

	if err := manager.DeleteProvider(view.ID); err != nil {
		t.Fatalf("DeleteProvider() error = %v", err)
	}
	if len(manager.ListProviders()) != 0 {
		t.Fatalf("ListProviders() = %#v", manager.ListProviders())
	}
}

func TestSyncDomainsAndRecordLifecycle(t *testing.T) {
	client := newFakeProviderClient()
	client.zones = []Zone{{ID: "zone-1", Name: "example.com"}}
	manager := newTestManager(t, client)
	manager.publicIP = func(ctx context.Context, network string) (string, error) {
		return "1.2.3.4", nil
	}

	provider, err := manager.CreateProvider(ProviderInput{
		Type:   "cloudflare",
		Config: map[string]string{"api_token": "token"},
	})
	if err != nil {
		t.Fatalf("CreateProvider() error = %v", err)
	}
	synced, err := manager.SyncDomains(provider.ID)
	if err != nil {
		t.Fatalf("SyncDomains() error = %v", err)
	}
	if len(synced.Domains) != 1 || synced.Domains[0].Name != "example.com" {
		t.Fatalf("SyncDomains() domains = %#v", synced.Domains)
	}
	domainID := synced.Domains[0].ID

	record, err := manager.CreateRecord(domainID, RecordInput{
		Name:    "www",
		Type:    RecordTypeA,
		TTL:     600,
		Dynamic: true,
	})
	if err != nil {
		t.Fatalf("CreateRecord() error = %v", err)
	}
	if record.ID == "" || record.Value != "1.2.3.4" || !record.Dynamic || record.DynamicState == nil {
		t.Fatalf("CreateRecord() record = %#v", record)
	}
	if record.DynamicState.LastIP != "1.2.3.4" {
		t.Fatalf("DynamicState.LastIP = %q", record.DynamicState.LastIP)
	}
	if record.DynamicState.LastSyncedAt == nil || record.DynamicState.LastCheckedAt == nil {
		t.Fatalf("DynamicState timestamps = %#v", record.DynamicState)
	}

	records, err := manager.ListRecords(domainID)
	if err != nil {
		t.Fatalf("ListRecords() error = %v", err)
	}
	if len(records) != 1 || !records[0].Dynamic || records[0].DynamicState == nil {
		t.Fatalf("ListRecords() = %#v", records)
	}

	if _, err := manager.CreateRecord(domainID, RecordInput{
		Name:    "bad",
		Type:    RecordTypeA,
		Value:   "not-an-ip",
		Dynamic: false,
	}); err == nil {
		t.Fatal("CreateRecord(invalid A) error = nil")
	}
	if _, err := manager.CreateRecord(domainID, RecordInput{
		Name:    "bad",
		Type:    RecordTypeCNAME,
		Value:   "target.example.com",
		Dynamic: true,
	}); err == nil {
		t.Fatal("CreateRecord(dynamic CNAME) error = nil")
	}

	updated, err := manager.UpdateRecord(domainID, record.ID, RecordInput{
		Name:    "www",
		Type:    RecordTypeA,
		Value:   "1.2.3.4",
		TTL:     120,
		Dynamic: true,
	})
	if err != nil {
		t.Fatalf("UpdateRecord() error = %v", err)
	}
	if updated.TTL != 120 || !updated.Dynamic {
		t.Fatalf("UpdateRecord() = %#v", updated)
	}

	manual, err := manager.UpdateRecord(domainID, record.ID, RecordInput{
		Name:    "www",
		Type:    RecordTypeA,
		Value:   "5.6.7.8",
		TTL:     600,
		Dynamic: false,
	})
	if err != nil {
		t.Fatalf("UpdateRecord(manual) error = %v", err)
	}
	if manual.Dynamic {
		t.Fatalf("UpdateRecord(manual).Dynamic = true")
	}

	if err := manager.DeleteRecord(domainID, record.ID); err != nil {
		t.Fatalf("DeleteRecord() error = %v", err)
	}
	records, err = manager.ListRecords(domainID)
	if err != nil {
		t.Fatalf("ListRecords() error = %v", err)
	}
	if len(records) != 0 {
		t.Fatalf("ListRecords() after delete = %#v", records)
	}

	client.zones = nil
	if _, err := manager.SyncDomains(provider.ID); err != nil {
		t.Fatalf("SyncDomains(remove) error = %v", err)
	}
	if len(manager.ListProviders()[0].Domains) != 0 {
		t.Fatalf("domains after removal = %#v", manager.ListProviders()[0].Domains)
	}
}

func TestSyncDynamicRecordsUpdatesIPAndStoresError(t *testing.T) {
	client := newFakeProviderClient()
	client.zones = []Zone{{ID: "zone-1", Name: "example.com"}}
	manager := newTestManager(t, client)
	currentIP := "1.1.1.1"
	manager.publicIP = func(ctx context.Context, network string) (string, error) {
		return currentIP, nil
	}

	provider, err := manager.CreateProvider(ProviderInput{
		Type:   "cloudflare",
		Config: map[string]string{"api_token": "token"},
	})
	if err != nil {
		t.Fatalf("CreateProvider() error = %v", err)
	}
	synced, err := manager.SyncDomains(provider.ID)
	if err != nil {
		t.Fatalf("SyncDomains() error = %v", err)
	}
	domainID := synced.Domains[0].ID
	record, err := manager.CreateRecord(domainID, RecordInput{
		Name:    "home",
		Type:    RecordTypeA,
		Value:   "1.1.1.1",
		TTL:     600,
		Dynamic: true,
	})
	if err != nil {
		t.Fatalf("CreateRecord() error = %v", err)
	}

	manager.mu.Lock()
	task := manager.tasks[taskKey(domainID, record.ID)]
	lastChecked := time.Now().Add(-2 * time.Minute)
	lastSynced := time.Now().Add(-time.Hour)
	task.LastCheckedAt = &lastChecked
	task.LastSyncedAt = &lastSynced
	manager.mu.Unlock()

	manager.syncDynamicRecords(context.Background())
	if client.updateCalls != 0 {
		t.Fatalf("updateCalls = %d, want 0 when IP unchanged", client.updateCalls)
	}
	records, err := manager.ListRecords(domainID)
	if err != nil {
		t.Fatalf("ListRecords() error = %v", err)
	}
	state := records[0].DynamicState
	if state == nil || state.LastCheckedAt == nil || !state.LastCheckedAt.After(lastChecked) {
		t.Fatalf("dynamic checked state = %#v", state)
	}
	if state.LastSyncedAt == nil || !state.LastSyncedAt.Equal(lastSynced) {
		t.Fatalf("LastSyncedAt changed without IP change: %#v", state)
	}

	currentIP = "2.2.2.2"
	manager.syncDynamicRecords(context.Background())
	if client.updateCalls != 1 {
		t.Fatalf("updateCalls = %d, want 1", client.updateCalls)
	}
	if client.lastUpdateIn.Value != "2.2.2.2" || client.lastUpdateID != record.ID {
		t.Fatalf("last update = %q / %q", client.lastUpdateID, client.lastUpdateIn.Value)
	}
	records, err = manager.ListRecords(domainID)
	if err != nil {
		t.Fatalf("ListRecords() error = %v", err)
	}
	if records[0].DynamicState == nil || records[0].DynamicState.LastIP != "2.2.2.2" {
		t.Fatalf("dynamic state = %#v", records[0].DynamicState)
	}

	client.updateErr = errors.New("provider failed")
	currentIP = "3.3.3.3"
	manager.mu.Lock()
	lastChecked = time.Now().Add(-time.Minute)
	manager.tasks[taskKey(domainID, record.ID)].LastCheckedAt = &lastChecked
	manager.mu.Unlock()
	manager.syncDynamicRecords(context.Background())
	records, err = manager.ListRecords(domainID)
	if err != nil {
		t.Fatalf("ListRecords() error = %v", err)
	}
	state = records[0].DynamicState
	if state == nil || state.LastError == "" || state.LastCheckedAt == nil || !state.LastCheckedAt.After(lastChecked) {
		t.Fatalf("dynamic error state = %#v", state)
	}
}

func TestUpdateDynamicRecordFollowsProviderRecordID(t *testing.T) {
	client := newFakeProviderClient()
	client.zones = []Zone{{ID: "zone-1", Name: "example.com"}}
	manager := newTestManager(t, client)
	manager.publicIP = func(ctx context.Context, network string) (string, error) {
		return "1.1.1.1", nil
	}
	provider, _ := manager.CreateProvider(ProviderInput{
		Type:   "godaddy",
		Config: map[string]string{"api_key": "key", "api_secret": "secret"},
	})
	synced, _ := manager.SyncDomains(provider.ID)
	domainID := synced.Domains[0].ID
	record, err := manager.CreateRecord(domainID, RecordInput{
		Name:    "home",
		Type:    RecordTypeA,
		Value:   "1.1.1.1",
		TTL:     600,
		Dynamic: true,
	})
	if err != nil {
		t.Fatalf("CreateRecord() error = %v", err)
	}
	client.newRecordID = "A:home2"
	updated, err := manager.UpdateRecord(domainID, record.ID, RecordInput{
		Name:    "home2",
		Type:    RecordTypeA,
		Value:   "1.1.1.1",
		TTL:     600,
		Dynamic: true,
	})
	if err != nil {
		t.Fatalf("UpdateRecord() error = %v", err)
	}
	if updated.ID != "A:home2" {
		t.Fatalf("UpdateRecord() ID = %q, want A:home2", updated.ID)
	}
	records, err := manager.ListRecords(domainID)
	if err != nil {
		t.Fatalf("ListRecords() error = %v", err)
	}
	if len(records) != 1 || !records[0].Dynamic || records[0].ID != "A:home2" {
		t.Fatalf("ListRecords() = %#v", records)
	}
	if _, err := manager.SyncRecord(domainID, "A:home2"); err != nil {
		t.Fatalf("SyncRecord() error = %v", err)
	}
}

func TestSyncRecordImmediately(t *testing.T) {
	client := newFakeProviderClient()
	client.zones = []Zone{{ID: "zone-1", Name: "example.com"}}
	manager := newTestManager(t, client)
	manager.publicIP = func(ctx context.Context, network string) (string, error) {
		return "4.4.4.4", nil
	}
	provider, _ := manager.CreateProvider(ProviderInput{
		Type:   "cloudflare",
		Config: map[string]string{"api_token": "token"},
	})
	synced, _ := manager.SyncDomains(provider.ID)
	domainID := synced.Domains[0].ID
	record, err := manager.CreateRecord(domainID, RecordInput{
		Name:    "home",
		Type:    RecordTypeA,
		Value:   "1.1.1.1",
		TTL:     600,
		Dynamic: true,
	})
	if err != nil {
		t.Fatalf("CreateRecord() error = %v", err)
	}
	manager.publicIP = func(ctx context.Context, network string) (string, error) {
		return "9.9.9.9", nil
	}
	syncedRecord, err := manager.SyncRecord(domainID, record.ID)
	if err != nil {
		t.Fatalf("SyncRecord() error = %v", err)
	}
	if syncedRecord.Value != "9.9.9.9" || syncedRecord.DynamicState.LastIP != "9.9.9.9" {
		t.Fatalf("SyncRecord() = %#v", syncedRecord)
	}
}

func TestManagerCloseWithCanceledContext(t *testing.T) {
	manager := newTestManager(t, newFakeProviderClient())
	if err := manager.Start(); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := manager.Close(ctx); err != nil {
		t.Fatalf("Close(canceled ctx) error = %v", err)
	}
}

func TestCertificateDNSProviderReturnsCopy(t *testing.T) {
	manager := newTestManager(t, newFakeProviderClient())
	view, err := manager.CreateProvider(ProviderInput{
		Name:   "主账号",
		Type:   "cloudflare",
		Config: map[string]string{"api_token": "token"},
	})
	if err != nil {
		t.Fatalf("CreateProvider() error = %v", err)
	}
	name, providerType, config, ok := manager.CertificateDNSProvider(view.ID)
	if !ok || name != "主账号" || providerType != "cloudflare" || config["api_token"] != "token" {
		t.Fatalf("CertificateDNSProvider() = %q %q %#v %v", name, providerType, config, ok)
	}
	config["api_token"] = "changed"
	_, _, again, _ := manager.CertificateDNSProvider(view.ID)
	if again["api_token"] != "token" {
		t.Fatalf("CertificateDNSProvider() returned mutable config: %#v", again)
	}
	if _, _, _, ok := manager.CertificateDNSProvider(999); ok {
		t.Fatal("CertificateDNSProvider(999) ok = true")
	}
}

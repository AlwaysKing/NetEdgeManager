package admin

import (
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"netedgemanager/internal/ddns"
	"netedgemanager/internal/forward"
	"netedgemanager/internal/reverseproxy"
)

func testAdminLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type syncFakeDDNSManager struct {
	fakeDDNSManager
	recordsByDomain map[int][]ddns.Record
	nextRecordID    int
	created         []ddns.Record
	deleted         []string
	listErr         error
	createErr       error
	deleteErr       error
}

func newSyncFakeDDNSManager(zoneID int) *syncFakeDDNSManager {
	return &syncFakeDDNSManager{
		fakeDDNSManager: fakeDDNSManager{
			providers: []ddns.ProviderView{{
				ID:       1,
				Name:     "Cloudflare",
				Type:     "cloudflare",
				TypeName: "Cloudflare",
				Domains:  []ddns.Domain{{ID: zoneID, ProviderID: 1, Name: "example.com"}},
			}},
		},
		recordsByDomain: make(map[int][]ddns.Record),
	}
}

func (fake *syncFakeDDNSManager) ListProviders() []ddns.ProviderView {
	return append([]ddns.ProviderView(nil), fake.providers...)
}

func (fake *syncFakeDDNSManager) ListRecords(domainID int) ([]ddns.Record, error) {
	if fake.listErr != nil {
		return nil, fake.listErr
	}
	return append([]ddns.Record(nil), fake.recordsByDomain[domainID]...), nil
}

func (fake *syncFakeDDNSManager) CreateRecord(domainID int, input ddns.RecordInput) (ddns.Record, error) {
	if fake.createErr != nil {
		return ddns.Record{}, fake.createErr
	}
	fake.nextRecordID++
	record := ddns.Record{
		ID:       fmt.Sprintf("rec-%d", fake.nextRecordID),
		DomainID: domainID,
		Name:     input.Name,
		Type:     input.Type,
		TTL:      input.TTL,
		Dynamic:  input.Dynamic,
	}
	fake.recordsByDomain[domainID] = append(fake.recordsByDomain[domainID], record)
	fake.created = append(fake.created, record)
	return record, nil
}

func (fake *syncFakeDDNSManager) DeleteRecord(domainID int, recordID string) error {
	if fake.deleteErr != nil {
		return fake.deleteErr
	}
	records := fake.recordsByDomain[domainID]
	remaining := make([]ddns.Record, 0, len(records))
	for _, record := range records {
		if record.ID == recordID {
			fake.deleted = append(fake.deleted, recordID)
			continue
		}
		remaining = append(remaining, record)
	}
	fake.recordsByDomain[domainID] = remaining
	return nil
}

func newDDNSSyncTestServer(t *testing.T, fakeDDNS *syncFakeDDNSManager, fakeProxy *fakeReverseProxyManager) *Server {
	t.Helper()
	forwardDatabase, err := forward.OpenDatabase(filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	t.Cleanup(func() {
		if err := forwardDatabase.Close(); err != nil {
			t.Errorf("Close database error = %v", err)
		}
	})
	if _, err := reverseproxy.NewManager(forwardDatabase.SQLDB(), testAdminLogger(), nil); err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	return &Server{
		proxyManager: fakeProxy,
		ddnsManager:  fakeDDNS,
		database:     forwardDatabase,
		logger:       testAdminLogger(),
	}
}

func TestReverseProxyDDNSSyncLifecycle(t *testing.T) {
	fakeDDNS := newSyncFakeDDNSManager(7)
	fakeProxy := &fakeReverseProxyManager{
		sites: []reverseproxy.SiteView{{
			Site: reverseproxy.Site{ID: 1, Name: "站点"},
		}},
		rules: []reverseproxy.RuleView{{
			ProxyRule: reverseproxy.ProxyRule{
				ID:        5,
				SiteID:    1,
				Subdomain: "www",
				Domains:   []string{"example.com"},
				DNSSync:   true,
			},
		}},
	}
	server := newDDNSSyncTestServer(t, fakeDDNS, fakeProxy)

	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("initial sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.created) != 1 {
		t.Fatalf("created records = %#v", fakeDDNS.created)
	}
	created := fakeDDNS.created[0]
	if created.Name != "www.example.com" || created.Type != ddns.RecordTypeA || !created.Dynamic || created.TTL != 600 {
		t.Fatalf("created record = %#v", created)
	}
	bindings, err := reverseproxy.LoadDNSSyncBindings(server.database.SQLDB())
	if err != nil {
		t.Fatalf("LoadDNSSyncBindings() error = %v", err)
	}
	if len(bindings) != 1 || bindings["www.example.com"].RecordID != created.ID {
		t.Fatalf("bindings = %#v", bindings)
	}

	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("idempotent sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.created) != 1 {
		t.Fatalf("idempotent sync created = %#v", fakeDDNS.created)
	}

	fakeProxy.rules[0].Subdomain = "*"
	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("update sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.deleted) != 1 || fakeDDNS.deleted[0] != created.ID {
		t.Fatalf("deleted records = %#v", fakeDDNS.deleted)
	}
	if len(fakeDDNS.created) != 2 || fakeDDNS.created[1].Name != "*.example.com" {
		t.Fatalf("updated created records = %#v", fakeDDNS.created)
	}

	fakeProxy.rules = nil
	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("delete sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.deleted) != 2 || fakeDDNS.deleted[1] != fakeDDNS.created[1].ID {
		t.Fatalf("deleted records after rule removal = %#v", fakeDDNS.deleted)
	}
	bindings, err = reverseproxy.LoadDNSSyncBindings(server.database.SQLDB())
	if err != nil {
		t.Fatalf("LoadDNSSyncBindings() error = %v", err)
	}
	if len(bindings) != 0 {
		t.Fatalf("bindings after rule removal = %#v", bindings)
	}
}

func TestReverseProxyDDNSSyncDoesNotClaimExistingRecord(t *testing.T) {
	fakeDDNS := newSyncFakeDDNSManager(7)
	existing := ddns.Record{ID: "user-a", DomainID: 7, Name: "www", Type: ddns.RecordTypeA, Value: "9.9.9.9", TTL: 300}
	fakeDDNS.recordsByDomain[7] = []ddns.Record{existing}
	fakeProxy := &fakeReverseProxyManager{
		sites: []reverseproxy.SiteView{{Site: reverseproxy.Site{ID: 1, Name: "站点"}}},
		rules: []reverseproxy.RuleView{{
			ProxyRule: reverseproxy.ProxyRule{ID: 5, SiteID: 1, Subdomain: "www", Domains: []string{"example.com"}, DNSSync: true},
		}},
	}
	server := newDDNSSyncTestServer(t, fakeDDNS, fakeProxy)

	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.created) != 0 || len(fakeDDNS.deleted) != 0 {
		t.Fatalf("existing record was modified: created=%#v deleted=%#v", fakeDDNS.created, fakeDDNS.deleted)
	}
	bindings, err := reverseproxy.LoadDNSSyncBindings(server.database.SQLDB())
	if err != nil || len(bindings) != 0 {
		t.Fatalf("bindings = %#v, err = %v", bindings, err)
	}
	fakeProxy.rules = nil
	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("delete sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.deleted) != 0 || len(fakeDDNS.recordsByDomain[7]) != 1 {
		t.Fatalf("existing record was deleted: deleted=%#v records=%#v", fakeDDNS.deleted, fakeDDNS.recordsByDomain[7])
	}
}

func TestReverseProxyDDNSSyncReportsCNAMEConflict(t *testing.T) {
	fakeDDNS := newSyncFakeDDNSManager(7)
	fakeDDNS.recordsByDomain[7] = []ddns.Record{{
		ID: "cname-1", DomainID: 7, Name: "www", Type: ddns.RecordTypeCNAME, Value: "target.example.net", TTL: 300,
	}}
	fakeProxy := &fakeReverseProxyManager{
		sites: []reverseproxy.SiteView{{Site: reverseproxy.Site{ID: 1, Name: "站点"}}},
		rules: []reverseproxy.RuleView{{
			ProxyRule: reverseproxy.ProxyRule{ID: 5, SiteID: 1, Subdomain: "www", Domains: []string{"example.com"}, DNSSync: true},
		}},
	}
	server := newDDNSSyncTestServer(t, fakeDDNS, fakeProxy)

	warnings := server.reconcileReverseProxyDDNSSync()
	if len(warnings) != 1 || !strings.Contains(warnings[0], "CNAME") {
		t.Fatalf("warnings = %#v", warnings)
	}
	if len(fakeDDNS.created) != 0 {
		t.Fatalf("created records = %#v", fakeDDNS.created)
	}
}

func TestReverseProxyDDNSSyncUsesLongestManagedDomain(t *testing.T) {
	fakeDDNS := newSyncFakeDDNSManager(7)
	fakeDDNS.providers[0].Domains = append(fakeDDNS.providers[0].Domains, ddns.Domain{
		ID: 8, ProviderID: 1, Name: "sub.example.com",
	})
	fakeProxy := &fakeReverseProxyManager{
		sites: []reverseproxy.SiteView{{Site: reverseproxy.Site{ID: 1, Name: "站点"}}},
		rules: []reverseproxy.RuleView{{
			ProxyRule: reverseproxy.ProxyRule{
				ID: 5, SiteID: 1, Subdomain: "www", Domains: []string{"sub.example.com"}, DNSSync: true,
			},
		}},
	}
	server := newDDNSSyncTestServer(t, fakeDDNS, fakeProxy)

	if warnings := server.reconcileReverseProxyDDNSSync(); len(warnings) != 0 {
		t.Fatalf("sync warnings = %#v", warnings)
	}
	if len(fakeDDNS.created) != 1 || fakeDDNS.created[0].DomainID != 8 || fakeDDNS.created[0].Name != "www.sub.example.com" {
		t.Fatalf("created records = %#v", fakeDDNS.created)
	}
}

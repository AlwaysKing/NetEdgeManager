package admin

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"netedgemanager/internal/ddns"
	"netedgemanager/internal/dnsprovider"
)

type fakeDDNSManager struct {
	providers       []ddns.ProviderView
	records         []ddns.Record
	providerInput   ddns.ProviderInput
	providerPatch   ddns.ProviderPatch
	recordInput     ddns.RecordInput
	syncProviderID  int
	syncDomainID    int
	syncRecordID    string
	deletedRecordID string
	err             error
}

func (fake *fakeDDNSManager) ProviderTypes() []dnsprovider.Option {
	return dnsprovider.DDNSOptions()
}

func (fake *fakeDDNSManager) ListProviders() []ddns.ProviderView {
	return append([]ddns.ProviderView(nil), fake.providers...)
}

func (fake *fakeDDNSManager) CreateProvider(input ddns.ProviderInput) (ddns.ProviderView, error) {
	fake.providerInput = input
	if fake.err != nil {
		return ddns.ProviderView{}, fake.err
	}
	return ddns.ProviderView{ID: 1, Name: input.Name, Type: input.Type, Configured: true}, nil
}

func (fake *fakeDDNSManager) UpdateProvider(id int, patch ddns.ProviderPatch) (ddns.ProviderView, error) {
	fake.providerPatch = patch
	if fake.err != nil {
		return ddns.ProviderView{}, fake.err
	}
	return ddns.ProviderView{ID: id, Name: "updated", Type: "cloudflare", Configured: true}, nil
}

func (fake *fakeDDNSManager) DeleteProvider(id int) error {
	return fake.err
}

func (fake *fakeDDNSManager) SyncDomains(providerID int) (ddns.ProviderView, error) {
	fake.syncProviderID = providerID
	if fake.err != nil {
		return ddns.ProviderView{}, fake.err
	}
	return ddns.ProviderView{ID: providerID, Name: "Cloudflare", Type: "cloudflare", Domains: []ddns.Domain{{ID: 7, ProviderID: providerID, Name: "example.com"}}}, nil
}

func (fake *fakeDDNSManager) ListRecords(domainID int) ([]ddns.Record, error) {
	if fake.err != nil {
		return nil, fake.err
	}
	return append([]ddns.Record(nil), fake.records...), nil
}

func (fake *fakeDDNSManager) CreateRecord(domainID int, input ddns.RecordInput) (ddns.Record, error) {
	fake.recordInput = input
	if fake.err != nil {
		return ddns.Record{}, fake.err
	}
	return ddns.Record{ID: "rec-1", DomainID: domainID, Name: input.Name, Type: input.Type, Value: input.Value, Dynamic: input.Dynamic}, nil
}

func (fake *fakeDDNSManager) UpdateRecord(domainID int, recordID string, input ddns.RecordInput) (ddns.Record, error) {
	fake.recordInput = input
	if fake.err != nil {
		return ddns.Record{}, fake.err
	}
	return ddns.Record{ID: recordID, DomainID: domainID, Name: input.Name, Type: input.Type, Value: input.Value, Dynamic: input.Dynamic}, nil
}

func (fake *fakeDDNSManager) DeleteRecord(domainID int, recordID string) error {
	fake.deletedRecordID = recordID
	return fake.err
}

func (fake *fakeDDNSManager) SyncRecord(domainID int, recordID string) (ddns.Record, error) {
	fake.syncDomainID = domainID
	fake.syncRecordID = recordID
	if fake.err != nil {
		return ddns.Record{}, fake.err
	}
	return ddns.Record{ID: recordID, DomainID: domainID, Name: "home", Type: "A", Value: "1.2.3.4", Dynamic: true}, nil
}

func (fake *fakeDDNSManager) PublicIP(ctx context.Context) ddns.PublicIP {
	return ddns.PublicIP{IPv4: "1.2.3.4", IPv6: "2001:db8::1"}
}

func TestDDNSAPI(t *testing.T) {
	fake := &fakeDDNSManager{
		providers: []ddns.ProviderView{{
			ID:         1,
			Name:       "Cloudflare",
			Type:       "cloudflare",
			TypeName:   "Cloudflare",
			Configured: true,
			Domains:    []ddns.Domain{{ID: 7, ProviderID: 1, ZoneID: "zone-1", Name: "example.com"}},
		}},
		records: []ddns.Record{{
			ID:       "rec-1",
			DomainID: 7,
			Name:     "home",
			Type:     "A",
			Value:    "1.2.3.4",
			TTL:      600,
			Dynamic:  true,
		}},
	}
	server := &Server{ddnsManager: fake}

	typesResponse := serveCertificateRequest(server, http.MethodGet, "/api/ddns/provider-types", nil)
	if typesResponse.Code != http.StatusOK {
		t.Fatalf("GET provider-types status = %d, body = %s", typesResponse.Code, typesResponse.Body.String())
	}
	var types []dnsprovider.Option
	if err := json.Unmarshal(typesResponse.Body.Bytes(), &types); err != nil {
		t.Fatalf("decode provider types: %v", err)
	}
	if len(types) != 6 {
		t.Fatalf("provider types = %d, want 6", len(types))
	}
	for _, option := range types {
		if option.ID == dnsprovider.ACMEDNS {
			t.Fatal("DDNS provider types must not contain acmedns")
		}
	}

	listResponse := serveCertificateRequest(server, http.MethodGet, "/api/ddns/providers", nil)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("GET providers status = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
	var providers []ddns.ProviderView
	if err := json.Unmarshal(listResponse.Body.Bytes(), &providers); err != nil {
		t.Fatalf("decode providers: %v", err)
	}
	if len(providers) != 1 || len(providers[0].Domains) != 1 {
		t.Fatalf("providers = %#v", providers)
	}

	createResponse := serveCertificateRequest(server, http.MethodPost, "/api/ddns/providers", map[string]any{
		"name":   "主账号",
		"type":   "cloudflare",
		"config": map[string]string{"api_token": "token"},
	})
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("POST providers status = %d, body = %s", createResponse.Code, createResponse.Body.String())
	}
	if fake.providerInput.Type != "cloudflare" || fake.providerInput.Config["api_token"] != "token" {
		t.Fatalf("provider input = %#v", fake.providerInput)
	}

	syncResponse := serveCertificateRequest(server, http.MethodPost, "/api/ddns/providers/1/sync", nil)
	if syncResponse.Code != http.StatusOK || fake.syncProviderID != 1 {
		t.Fatalf("POST provider sync status = %d, id = %d", syncResponse.Code, fake.syncProviderID)
	}

	recordsResponse := serveCertificateRequest(server, http.MethodGet, "/api/ddns/domains/7/records", nil)
	if recordsResponse.Code != http.StatusOK {
		t.Fatalf("GET records status = %d, body = %s", recordsResponse.Code, recordsResponse.Body.String())
	}
	var records []ddns.Record
	if err := json.Unmarshal(recordsResponse.Body.Bytes(), &records); err != nil {
		t.Fatalf("decode records: %v", err)
	}
	if len(records) != 1 || records[0].ID != "rec-1" {
		t.Fatalf("records = %#v", records)
	}

	recordCreateResponse := serveCertificateRequest(server, http.MethodPost, "/api/ddns/domains/7/records", map[string]any{
		"name":    "home",
		"type":    "A",
		"value":   "1.2.3.4",
		"ttl":     600,
		"dynamic": true,
	})
	if recordCreateResponse.Code != http.StatusCreated {
		t.Fatalf("POST records status = %d, body = %s", recordCreateResponse.Code, recordCreateResponse.Body.String())
	}
	if !fake.recordInput.Dynamic || fake.recordInput.Name != "home" {
		t.Fatalf("record input = %#v", fake.recordInput)
	}

	recordUpdateResponse := serveCertificateRequest(server, http.MethodPut, "/api/ddns/domains/7/records/rec-1", map[string]any{
		"name":    "home",
		"type":    "A",
		"value":   "5.6.7.8",
		"ttl":     300,
		"dynamic": false,
	})
	if recordUpdateResponse.Code != http.StatusOK {
		t.Fatalf("PUT record status = %d, body = %s", recordUpdateResponse.Code, recordUpdateResponse.Body.String())
	}

	recordSyncResponse := serveCertificateRequest(server, http.MethodPost, "/api/ddns/domains/7/records/rec-1/sync", nil)
	if recordSyncResponse.Code != http.StatusOK || fake.syncRecordID != "rec-1" {
		t.Fatalf("POST record sync status = %d, id = %q", recordSyncResponse.Code, fake.syncRecordID)
	}

	deleteResponse := serveCertificateRequest(server, http.MethodDelete, "/api/ddns/domains/7/records/rec-1", nil)
	if deleteResponse.Code != http.StatusNoContent || fake.deletedRecordID != "rec-1" {
		t.Fatalf("DELETE record status = %d, id = %q", deleteResponse.Code, fake.deletedRecordID)
	}

	publicIPResponse := serveCertificateRequest(server, http.MethodGet, "/api/ddns/public-ip", nil)
	if publicIPResponse.Code != http.StatusOK {
		t.Fatalf("GET public-ip status = %d, body = %s", publicIPResponse.Code, publicIPResponse.Body.String())
	}
	var publicIP ddns.PublicIP
	if err := json.Unmarshal(publicIPResponse.Body.Bytes(), &publicIP); err != nil {
		t.Fatalf("decode public ip: %v", err)
	}
	if publicIP.IPv4 != "1.2.3.4" {
		t.Fatalf("public ip = %#v", publicIP)
	}

	fake.err = &ddns.ValidationError{Message: "参数无效"}
	invalidResponse := serveCertificateRequest(server, http.MethodPost, "/api/ddns/providers", map[string]any{"type": "cloudflare"})
	if invalidResponse.Code != http.StatusBadRequest {
		t.Fatalf("validation status = %d, body = %s", invalidResponse.Code, invalidResponse.Body.String())
	}
	fake.err = ddns.ErrDomainNotFound
	missingResponse := serveCertificateRequest(server, http.MethodGet, "/api/ddns/domains/9/records", nil)
	if missingResponse.Code != http.StatusNotFound {
		t.Fatalf("not found status = %d, body = %s", missingResponse.Code, missingResponse.Body.String())
	}
}

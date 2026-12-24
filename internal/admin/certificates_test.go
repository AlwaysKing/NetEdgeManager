package admin

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"netedgemanager/internal/certmanager"
	"netedgemanager/internal/forward"
)

type fakeCertificateManager struct {
	certificates []certmanager.CertificateView
	providers    []certmanager.DNSProviderOption
	createInput  certmanager.CertificateInput
	updateID     int
	updatePatch  certmanager.CertificatePatch
	issueID      int
	downloadID   int
	deleteID     int
	defaultEmail string
	setEmail     string
	downloadFile string
	downloadBody []byte
	err          error
}

func (fake *fakeCertificateManager) List() []certmanager.CertificateView {
	return append([]certmanager.CertificateView(nil), fake.certificates...)
}

func (fake *fakeCertificateManager) Create(input certmanager.CertificateInput) (certmanager.CertificateView, error) {
	fake.createInput = input
	if fake.err != nil {
		return certmanager.CertificateView{}, fake.err
	}
	return certmanager.CertificateView{ID: 1, Name: input.Name, Domains: input.Domains, Status: certmanager.StatusPending}, nil
}

func (fake *fakeCertificateManager) Update(id int, patch certmanager.CertificatePatch) (certmanager.CertificateView, error) {
	fake.updateID = id
	fake.updatePatch = patch
	if fake.err != nil {
		return certmanager.CertificateView{}, fake.err
	}
	return certmanager.CertificateView{ID: id, Name: "updated", Status: certmanager.StatusPending}, nil
}

func (fake *fakeCertificateManager) Delete(id int) error {
	fake.deleteID = id
	return fake.err
}

func (fake *fakeCertificateManager) Issue(id int) (certmanager.CertificateView, error) {
	fake.issueID = id
	if fake.err != nil {
		return certmanager.CertificateView{}, fake.err
	}
	return certmanager.CertificateView{ID: id, Status: certmanager.StatusIssuing}, nil
}

func (fake *fakeCertificateManager) Download(id int) (string, []byte, error) {
	fake.downloadID = id
	if fake.err != nil {
		return "", nil, fake.err
	}
	filename := fake.downloadFile
	if filename == "" {
		filename = "certificate.zip"
	}
	return filename, append([]byte(nil), fake.downloadBody...), nil
}

func (fake *fakeCertificateManager) DNSProviders() []certmanager.DNSProviderOption {
	return append([]certmanager.DNSProviderOption(nil), fake.providers...)
}

func (fake *fakeCertificateManager) DefaultEmail() string {
	return fake.defaultEmail
}

func (fake *fakeCertificateManager) SetDefaultEmail(email string) error {
	fake.setEmail = email
	if fake.err != nil {
		return fake.err
	}
	fake.defaultEmail = email
	return nil
}

func serveCertificateRequest(server *Server, method string, path string, payload any) *httptest.ResponseRecorder {
	var body *bytes.Reader
	if payload != nil {
		content, _ := json.Marshal(payload)
		body = bytes.NewReader(content)
	} else {
		body = bytes.NewReader(nil)
	}
	request := httptest.NewRequest(method, path, body)
	if payload != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := httptest.NewRecorder()
	server.routes().ServeHTTP(recorder, request)
	return recorder
}

func TestCertificateAPI(t *testing.T) {
	fake := &fakeCertificateManager{
		certificates: []certmanager.CertificateView{{
			ID:      1,
			Name:    "主站",
			Domains: []string{"example.com", "www.example.com"},
			Status:  certmanager.StatusValid,
		}},
		providers:    []certmanager.DNSProviderOption{{ID: certmanager.DNSProviderCloudflare, Name: "Cloudflare"}},
		defaultEmail: "saved@example.com",
		downloadFile: "主站.zip",
		downloadBody: []byte("zip-content"),
	}
	server := &Server{certManager: fake}

	listResponse := serveCertificateRequest(server, http.MethodGet, "/api/certificates", nil)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/certificates status = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
	var views []certmanager.CertificateView
	if err := json.Unmarshal(listResponse.Body.Bytes(), &views); err != nil {
		t.Fatalf("decode list response: %v", err)
	}
	if len(views) != 1 || len(views[0].Domains) != 2 {
		t.Fatalf("list response = %#v", views)
	}

	providerResponse := serveCertificateRequest(server, http.MethodGet, "/api/certificates/dns-providers", nil)
	if providerResponse.Code != http.StatusOK {
		t.Fatalf("GET providers status = %d, body = %s", providerResponse.Code, providerResponse.Body.String())
	}

	emailResponse := serveCertificateRequest(server, http.MethodGet, "/api/certificate-email", nil)
	if emailResponse.Code != http.StatusOK || !json.Valid(emailResponse.Body.Bytes()) {
		t.Fatalf("GET certificate email status = %d, body = %s", emailResponse.Code, emailResponse.Body.String())
	}
	emailPostResponse := serveCertificateRequest(server, http.MethodPost, "/api/certificate-email", map[string]any{"email": "admin@example.com"})
	if emailPostResponse.Code != http.StatusOK || fake.setEmail != "admin@example.com" {
		t.Fatalf("POST certificate email status = %d, email = %q, body = %s", emailPostResponse.Code, fake.setEmail, emailPostResponse.Body.String())
	}

	createResponse := serveCertificateRequest(server, http.MethodPost, "/api/certificates", map[string]any{
		"name":         "新证书",
		"domains":      []string{"a.com", "b.com"},
		"email":        "admin@example.com",
		"environment":  certmanager.EnvironmentProduction,
		"challenge":    certmanager.ChallengeDNS01,
		"dns_provider": certmanager.DNSProviderCloudflare,
		"dns_config":   map[string]string{"api_token": "token"},
	})
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates status = %d, body = %s", createResponse.Code, createResponse.Body.String())
	}
	if len(fake.createInput.Domains) != 2 || fake.createInput.DNSProvider != certmanager.DNSProviderCloudflare {
		t.Fatalf("create input = %#v", fake.createInput)
	}

	updateResponse := serveCertificateRequest(server, http.MethodPatch, "/api/certificates/2", map[string]any{
		"name":    "新名称",
		"domains": []string{"a.com", "b.com", "c.com"},
	})
	if updateResponse.Code != http.StatusOK {
		t.Fatalf("PATCH status = %d, body = %s", updateResponse.Code, updateResponse.Body.String())
	}
	if fake.updateID != 2 || fake.updatePatch.Domains == nil || len(*fake.updatePatch.Domains) != 3 {
		t.Fatalf("update patch = id %d, %#v", fake.updateID, fake.updatePatch)
	}

	issueResponse := serveCertificateRequest(server, http.MethodPost, "/api/certificates/2/issue", nil)
	if issueResponse.Code != http.StatusAccepted || fake.issueID != 2 {
		t.Fatalf("POST issue status = %d, id = %d, body = %s", issueResponse.Code, fake.issueID, issueResponse.Body.String())
	}

	downloadResponse := serveCertificateRequest(server, http.MethodGet, "/api/certificates/2/download", nil)
	if downloadResponse.Code != http.StatusOK || fake.downloadID != 2 {
		t.Fatalf("GET download status = %d, id = %d, body = %s", downloadResponse.Code, fake.downloadID, downloadResponse.Body.String())
	}
	if downloadResponse.Header().Get("Content-Type") != "application/zip" ||
		!bytes.Contains([]byte(downloadResponse.Header().Get("Content-Disposition")), []byte("attachment")) ||
		downloadResponse.Body.String() != "zip-content" {
		t.Fatalf("download headers = %#v, body = %q", downloadResponse.Header(), downloadResponse.Body.String())
	}

	deleteResponse := serveCertificateRequest(server, http.MethodDelete, "/api/certificates/2", nil)
	if deleteResponse.Code != http.StatusNoContent || fake.deleteID != 2 {
		t.Fatalf("DELETE status = %d, id = %d", deleteResponse.Code, fake.deleteID)
	}
}

func TestCertificateAPIErrorMapping(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "validation", err: &certmanager.ValidationError{Message: "配置错误"}, wantStatus: http.StatusBadRequest},
		{name: "not found", err: certmanager.ErrNotFound, wantStatus: http.StatusNotFound},
		{name: "already running", err: certmanager.ErrAlreadyRunning, wantStatus: http.StatusConflict},
		{name: "internal", err: errors.New("internal"), wantStatus: http.StatusInternalServerError},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := &Server{certManager: &fakeCertificateManager{err: test.err}}
			response := serveCertificateRequest(server, http.MethodDelete, "/api/certificates/1", nil)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d, body = %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}

func TestCertificateIndexPageContainsNavigation(t *testing.T) {
	content := string(indexHTML)
	if !bytes.Contains([]byte(content), []byte("证书管理")) || !bytes.Contains([]byte(content), []byte("certificates-view")) {
		t.Fatal("管理页面缺少证书管理入口")
	}
}

func TestCertificateAPIWithRealManager(t *testing.T) {
	directory := t.TempDir()
	database, err := forward.OpenDatabase(filepath.Join(directory, "config.db"))
	if err != nil {
		t.Fatalf("forward.OpenDatabase() error = %v", err)
	}
	defer database.Close()
	manager, err := certmanager.NewManager(database.SQLDB(), directory, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	if err != nil {
		t.Fatalf("certmanager.NewManager() error = %v", err)
	}
	defer manager.Close()

	server := &Server{}
	server.SetCertificateManager(manager)
	listResponse := serveCertificateRequest(server, http.MethodGet, "/api/certificates", nil)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/certificates status = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
	providerResponse := serveCertificateRequest(server, http.MethodGet, "/api/certificates/dns-providers", nil)
	if providerResponse.Code != http.StatusOK ||
		!bytes.Contains(providerResponse.Body.Bytes(), []byte("cloudflare")) ||
		!bytes.Contains(providerResponse.Body.Bytes(), []byte("acmedns")) {
		t.Fatalf("GET providers status = %d, body = %s", providerResponse.Code, providerResponse.Body.String())
	}
}

func TestCertificateAPIDDNSProviderReference(t *testing.T) {
	fake := &fakeCertificateManager{}
	server := &Server{certManager: fake}

	createResponse := serveCertificateRequest(server, http.MethodPost, "/api/certificates", map[string]any{
		"domains":          []string{"example.com"},
		"email":            "admin@example.com",
		"challenge":        "dns-01",
		"ddns_provider_id": 7,
	})
	if createResponse.Code != http.StatusCreated {
		t.Fatalf("POST /api/certificates status = %d, body = %s", createResponse.Code, createResponse.Body.String())
	}
	if fake.createInput.DDNSProviderID != 7 || fake.createInput.DNSProvider != "" {
		t.Fatalf("create input = %#v", fake.createInput)
	}

	updateResponse := serveCertificateRequest(server, http.MethodPatch, "/api/certificates/1", map[string]any{
		"ddns_provider_id": 0,
		"dns_provider":     "cloudflare",
		"dns_config":       map[string]string{"api_token": "token"},
	})
	if updateResponse.Code != http.StatusOK {
		t.Fatalf("PATCH /api/certificates status = %d, body = %s", updateResponse.Code, updateResponse.Body.String())
	}
	if fake.updatePatch.DDNSProviderID == nil || *fake.updatePatch.DDNSProviderID != 0 {
		t.Fatalf("update patch = %#v", fake.updatePatch)
	}
}

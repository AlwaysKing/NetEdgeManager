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
	"strings"
	"testing"

	"netedgemanager/internal/forward"
	"netedgemanager/internal/reverseproxy"
)

type fakeReverseProxyManager struct {
	sites              []reverseproxy.SiteView
	createInput        reverseproxy.SiteInput
	createErr          error
	updateID           int
	updatePatch        reverseproxy.SitePatch
	updateErr          error
	deleteID           int
	deleteErr          error
	rules              []reverseproxy.RuleView
	listRulesSiteID    int
	listRulesErr       error
	createRuleSiteID   int
	createRuleInput    reverseproxy.RuleInput
	createRuleErr      error
	updateRuleSiteID   int
	updateRuleID       int
	updateRulePatch    reverseproxy.RulePatch
	updateRuleErr      error
	deleteRuleSiteID   int
	deleteRuleID       int
	deleteRuleErr      error
	portOwners         map[int]string
	certificateUses    map[int]string
	protectionRuleUses map[int]string
}

func (fake *fakeReverseProxyManager) List() []reverseproxy.SiteView {
	return append([]reverseproxy.SiteView(nil), fake.sites...)
}

func (fake *fakeReverseProxyManager) Create(input reverseproxy.SiteInput) (reverseproxy.SiteView, error) {
	fake.createInput = input
	if fake.createErr != nil {
		return reverseproxy.SiteView{}, fake.createErr
	}
	return reverseproxy.SiteView{
		Site: reverseproxy.Site{
			ID:                  10,
			Name:                input.Name,
			Disabled:            input.Disabled,
			Listeners:           append([]reverseproxy.Listener(nil), input.Listeners...),
			Domains:             append([]reverseproxy.DomainBinding(nil), input.Domains...),
			ProtectionRuleIDs:   append([]int(nil), input.ProtectionRuleIDs...),
			RedirectHTTPToHTTPS: input.RedirectHTTPToHTTPS,
			NotFoundPageEnabled: input.NotFoundPageEnabled,
		},
		Status: reverseproxy.StatusRunning,
	}, nil
}

func (fake *fakeReverseProxyManager) Update(id int, patch reverseproxy.SitePatch) (reverseproxy.SiteView, error) {
	fake.updateID = id
	fake.updatePatch = patch
	if fake.updateErr != nil {
		return reverseproxy.SiteView{}, fake.updateErr
	}
	name := "updated"
	if patch.Name != nil {
		name = *patch.Name
	}
	return reverseproxy.SiteView{
		Site:   reverseproxy.Site{ID: id, Name: name},
		Status: reverseproxy.StatusRunning,
	}, nil
}

func (fake *fakeReverseProxyManager) Delete(id int) error {
	fake.deleteID = id
	return fake.deleteErr
}

func (fake *fakeReverseProxyManager) ListRules(siteID int) ([]reverseproxy.RuleView, error) {
	fake.listRulesSiteID = siteID
	if fake.listRulesErr != nil {
		return nil, fake.listRulesErr
	}
	return append([]reverseproxy.RuleView(nil), fake.rules...), nil
}

func (fake *fakeReverseProxyManager) CreateRule(
	siteID int,
	input reverseproxy.RuleInput,
) (reverseproxy.RuleView, error) {
	fake.createRuleSiteID = siteID
	fake.createRuleInput = input
	if fake.createRuleErr != nil {
		return reverseproxy.RuleView{}, fake.createRuleErr
	}
	return reverseproxy.RuleView{
		ProxyRule: reverseproxy.ProxyRule{
			ID:                20,
			SiteID:            siteID,
			Subdomain:         input.Subdomain,
			Domains:           append([]string(nil), input.Domains...),
			Upstream:          input.Upstream,
			Disabled:          input.Disabled,
			RewriteHost:       input.RewriteHost,
			XForwarded:        input.XForwarded,
			DNSSync:           input.DNSSync,
			ProtectionRuleIDs: append([]int(nil), input.ProtectionRuleIDs...),
		},
		Status: reverseproxy.StatusRunning,
	}, nil
}

func (fake *fakeReverseProxyManager) UpdateRule(
	siteID int,
	ruleID int,
	patch reverseproxy.RulePatch,
) (reverseproxy.RuleView, error) {
	fake.updateRuleSiteID = siteID
	fake.updateRuleID = ruleID
	fake.updateRulePatch = patch
	if fake.updateRuleErr != nil {
		return reverseproxy.RuleView{}, fake.updateRuleErr
	}
	dnsSync := false
	if patch.DNSSync != nil {
		dnsSync = *patch.DNSSync
	}
	return reverseproxy.RuleView{
		ProxyRule: reverseproxy.ProxyRule{ID: ruleID, SiteID: siteID, Subdomain: "updated", DNSSync: dnsSync},
		Status:    reverseproxy.StatusRunning,
	}, nil
}

func (fake *fakeReverseProxyManager) DeleteRule(siteID int, ruleID int) error {
	fake.deleteRuleSiteID = siteID
	fake.deleteRuleID = ruleID
	return fake.deleteRuleErr
}

func (fake *fakeReverseProxyManager) PortOwner(port int, _ int) string {
	return fake.portOwners[port]
}

func (fake *fakeReverseProxyManager) CertificateInUse(id int) (string, bool) {
	name, used := fake.certificateUses[id]
	return name, used
}

func (fake *fakeReverseProxyManager) ProtectionRuleInUse(id int) (string, bool) {
	reference, used := fake.protectionRuleUses[id]
	return reference, used
}

func serveReverseProxyRequest(server *Server, method string, path string, payload any) *httptest.ResponseRecorder {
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

func TestReverseProxySiteAndRuleAPI(t *testing.T) {
	fake := &fakeReverseProxyManager{
		sites: []reverseproxy.SiteView{{
			Site: reverseproxy.Site{
				ID:   1,
				Name: "博客",
				Listeners: []reverseproxy.Listener{{
					Port:     443,
					Protocol: reverseproxy.ProtocolHTTPS,
				}},
				Domains: []reverseproxy.DomainBinding{{
					Domain:        "example.com",
					CertificateID: 2,
				}},
				ProtectionRuleIDs: []int{3},
			},
			RuleCount: 1,
			Status:    reverseproxy.StatusRunning,
		}},
		rules: []reverseproxy.RuleView{{
			ProxyRule: reverseproxy.ProxyRule{
				ID:                5,
				SiteID:            1,
				Subdomain:         "www",
				Domains:           []string{"example.com"},
				Upstream:          "http://127.0.0.1:3000",
				ProtectionRuleIDs: []int{4},
			},
			Status: reverseproxy.StatusRunning,
		}},
	}
	server := &Server{proxyManager: fake}

	listResponse := serveReverseProxyRequest(server, http.MethodGet, "/api/reverse-proxies", nil)
	if listResponse.Code != http.StatusOK {
		t.Fatalf("GET /api/reverse-proxies status = %d, body = %s", listResponse.Code, listResponse.Body.String())
	}
	var sites []reverseproxy.SiteView
	if err := json.Unmarshal(listResponse.Body.Bytes(), &sites); err != nil {
		t.Fatalf("decode sites: %v", err)
	}
	if len(sites) != 1 || sites[0].RuleCount != 1 || sites[0].ProtectionRuleIDs[0] != 3 {
		t.Fatalf("sites = %#v", sites)
	}

	createSiteResponse := serveReverseProxyRequest(server, http.MethodPost, "/api/reverse-proxies", map[string]any{
		"name": "主站",
		"listeners": []map[string]any{
			{"port": 80, "protocol": "http"},
			{"port": 443, "protocol": "https"},
		},
		"domains": []map[string]any{{
			"domain":         "example.com",
			"certificate_id": 1,
		}},
		"protection_rule_ids":    []int{1, 0},
		"redirect_http_to_https": true,
		"not_found_page_enabled": true,
	})
	if createSiteResponse.Code != http.StatusCreated {
		t.Fatalf("POST site status = %d, body = %s", createSiteResponse.Code, createSiteResponse.Body.String())
	}
	if fake.createInput.Name != "主站" ||
		len(fake.createInput.Listeners) != 2 ||
		!fake.createInput.RedirectHTTPToHTTPS ||
		!fake.createInput.NotFoundPageEnabled ||
		len(fake.createInput.Domains) != 1 ||
		fake.createInput.Domains[0].CertificateID != 1 ||
		len(fake.createInput.ProtectionRuleIDs) != 2 {
		t.Fatalf("create site input = %#v", fake.createInput)
	}

	listRulesResponse := serveReverseProxyRequest(server, http.MethodGet, "/api/reverse-proxies/1/rules", nil)
	if listRulesResponse.Code != http.StatusOK || fake.listRulesSiteID != 1 {
		t.Fatalf("GET rules status = %d, site = %d, body = %s", listRulesResponse.Code, fake.listRulesSiteID, listRulesResponse.Body.String())
	}

	createRuleResponse := serveReverseProxyRequest(server, http.MethodPost, "/api/reverse-proxies/1/rules", map[string]any{
		"subdomain":            "www",
		"domains":              []string{"example.com", "shenx.com"},
		"upstream":             "http://127.0.0.1:3000",
		"rewrite_host":         true,
		"x_forwarded":          false,
		"insecure_skip_verify": true,
		"upstream_http2":       true,
		"dns_sync":             true,
		"custom_request_headers": []map[string]any{
			{"name": "X-Real-IP", "value": "$remote_addr"},
		},
		"custom_response_headers": []map[string]any{
			{"name": "X-Proxy-Status", "value": "$status"},
		},
		"protection_rule_ids": []int{2, 0},
	})
	if createRuleResponse.Code != http.StatusCreated {
		t.Fatalf("POST rule status = %d, body = %s", createRuleResponse.Code, createRuleResponse.Body.String())
	}
	if fake.createRuleSiteID != 1 ||
		fake.createRuleInput.Subdomain != "www" ||
		len(fake.createRuleInput.Domains) != 2 ||
		!fake.createRuleInput.RewriteHost ||
		fake.createRuleInput.XForwarded == nil ||
		*fake.createRuleInput.XForwarded ||
		!fake.createRuleInput.InsecureSkipVerify ||
		!fake.createRuleInput.UpstreamHTTP2 ||
		!fake.createRuleInput.DNSSync ||
		len(fake.createRuleInput.CustomRequestHeaders) != 1 ||
		fake.createRuleInput.CustomRequestHeaders[0].Name != "X-Real-IP" ||
		fake.createRuleInput.CustomRequestHeaders[0].Value != "$remote_addr" ||
		len(fake.createRuleInput.CustomResponseHeaders) != 1 ||
		fake.createRuleInput.CustomResponseHeaders[0].Name != "X-Proxy-Status" ||
		fake.createRuleInput.CustomResponseHeaders[0].Value != "$status" ||
		len(fake.createRuleInput.ProtectionRuleIDs) != 2 {
		t.Fatalf("create rule input = site %d %#v", fake.createRuleSiteID, fake.createRuleInput)
	}

	updateRuleResponse := serveReverseProxyRequest(server, http.MethodPatch, "/api/reverse-proxies/1/rules/5", map[string]any{
		"subdomain":            "*",
		"disabled":             true,
		"rewrite_host":         true,
		"x_forwarded":          true,
		"insecure_skip_verify": true,
		"upstream_http2":       true,
		"dns_sync":             true,
		"custom_request_headers": []map[string]any{
			{"name": "X-Trace", "value": "$request_uri"},
		},
		"custom_response_headers": []map[string]any{
			{"name": "X-Upstream-Status", "value": "$upstream_status"},
		},
	})
	if updateRuleResponse.Code != http.StatusOK {
		t.Fatalf("PATCH rule status = %d, body = %s", updateRuleResponse.Code, updateRuleResponse.Body.String())
	}
	if fake.updateRuleSiteID != 1 ||
		fake.updateRuleID != 5 ||
		fake.updateRulePatch.Subdomain == nil ||
		*fake.updateRulePatch.Subdomain != "*" ||
		fake.updateRulePatch.Disabled == nil ||
		!*fake.updateRulePatch.Disabled ||
		fake.updateRulePatch.RewriteHost == nil ||
		!*fake.updateRulePatch.RewriteHost ||
		fake.updateRulePatch.XForwarded == nil ||
		!*fake.updateRulePatch.XForwarded ||
		fake.updateRulePatch.InsecureSkipVerify == nil ||
		!*fake.updateRulePatch.InsecureSkipVerify ||
		fake.updateRulePatch.UpstreamHTTP2 == nil ||
		!*fake.updateRulePatch.UpstreamHTTP2 ||
		fake.updateRulePatch.DNSSync == nil ||
		!*fake.updateRulePatch.DNSSync ||
		fake.updateRulePatch.CustomRequestHeaders == nil ||
		len(*fake.updateRulePatch.CustomRequestHeaders) != 1 ||
		(*fake.updateRulePatch.CustomRequestHeaders)[0].Name != "X-Trace" ||
		fake.updateRulePatch.CustomResponseHeaders == nil ||
		len(*fake.updateRulePatch.CustomResponseHeaders) != 1 ||
		(*fake.updateRulePatch.CustomResponseHeaders)[0].Value != "$upstream_status" {
		t.Fatalf("update rule patch = site %d rule %d %#v", fake.updateRuleSiteID, fake.updateRuleID, fake.updateRulePatch)
	}

	deleteRuleResponse := serveReverseProxyRequest(server, http.MethodDelete, "/api/reverse-proxies/1/rules/5", nil)
	if deleteRuleResponse.Code != http.StatusNoContent || fake.deleteRuleSiteID != 1 || fake.deleteRuleID != 5 {
		t.Fatalf("DELETE rule status = %d, site = %d, rule = %d", deleteRuleResponse.Code, fake.deleteRuleSiteID, fake.deleteRuleID)
	}

	updateSiteResponse := serveReverseProxyRequest(server, http.MethodPatch, "/api/reverse-proxies/7", map[string]any{
		"name":                   "主站-修改",
		"disabled":               true,
		"protection_rule_ids":    []int{9},
		"not_found_page_enabled": false,
	})
	if updateSiteResponse.Code != http.StatusOK {
		t.Fatalf("PATCH site status = %d, body = %s", updateSiteResponse.Code, updateSiteResponse.Body.String())
	}
	if fake.updateID != 7 ||
		fake.updatePatch.Name == nil ||
		*fake.updatePatch.Name != "主站-修改" ||
		fake.updatePatch.Disabled == nil ||
		!*fake.updatePatch.Disabled ||
		fake.updatePatch.NotFoundPageEnabled == nil ||
		*fake.updatePatch.NotFoundPageEnabled ||
		fake.updatePatch.ProtectionRuleIDs == nil ||
		(*fake.updatePatch.ProtectionRuleIDs)[0] != 9 {
		t.Fatalf("update site patch = id %d %#v", fake.updateID, fake.updatePatch)
	}

	deleteSiteResponse := serveReverseProxyRequest(server, http.MethodDelete, "/api/reverse-proxies/7", nil)
	if deleteSiteResponse.Code != http.StatusNoContent || fake.deleteID != 7 {
		t.Fatalf("DELETE site status = %d, id = %d", deleteSiteResponse.Code, fake.deleteID)
	}
}

func TestReverseProxyIndexPageContainsNavigation(t *testing.T) {
	content := string(indexHTML)
	for _, expected := range []string{
		"反向代理",
		"流量转发",
		"reverseproxy-site-list",
		"reverseproxy-rule-list",
		"reverseproxy-dialog",
		"reverseproxy-rule-dialog",
		"reverseproxy-rule-request-header-enabled",
		"reverseproxy-rule-request-header-help",
		"reverseproxy-rule-request-header-config",
		"reverseproxy-rule-request-headers",
		"reverseproxy-rule-response-header-enabled",
		"reverseproxy-rule-response-header-help",
		"reverseproxy-rule-response-header-config",
		"reverseproxy-rule-response-headers",
	} {
		if !strings.Contains(content, expected) {
			t.Fatalf("管理页面缺少 %q", expected)
		}
	}
	for _, obsolete := range []string{"新增转发规则", "停用转发规则", "删除转发规则"} {
		if strings.Contains(content, obsolete) {
			t.Fatalf("管理页面仍包含旧文案 %q", obsolete)
		}
	}
}

func TestReverseProxyAPIErrorMapping(t *testing.T) {
	siteTests := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "validation", err: &reverseproxy.ValidationError{Message: "配置错误"}, wantStatus: http.StatusBadRequest},
		{name: "port conflict", err: &reverseproxy.PortConflictError{Message: "端口冲突"}, wantStatus: http.StatusConflict},
		{name: "not found", err: reverseproxy.ErrNotFound, wantStatus: http.StatusNotFound},
		{name: "internal", err: errors.New("internal"), wantStatus: http.StatusInternalServerError},
	}
	for _, test := range siteTests {
		t.Run("site/"+test.name, func(t *testing.T) {
			server := &Server{proxyManager: &fakeReverseProxyManager{updateErr: test.err}}
			response := serveReverseProxyRequest(server, http.MethodPatch, "/api/reverse-proxies/1", map[string]any{
				"disabled": false,
			})
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d, body = %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
	ruleTests := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{name: "validation", err: &reverseproxy.ValidationError{Message: "配置错误"}, wantStatus: http.StatusBadRequest},
		{name: "rule not found", err: reverseproxy.ErrRuleNotFound, wantStatus: http.StatusNotFound},
		{name: "site not found", err: reverseproxy.ErrNotFound, wantStatus: http.StatusNotFound},
		{name: "internal", err: errors.New("internal"), wantStatus: http.StatusInternalServerError},
	}
	for _, test := range ruleTests {
		t.Run("rule/"+test.name, func(t *testing.T) {
			server := &Server{proxyManager: &fakeReverseProxyManager{updateRuleErr: test.err}}
			response := serveReverseProxyRequest(server, http.MethodPatch, "/api/reverse-proxies/1/rules/2", map[string]any{
				"disabled": true,
			})
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d, body = %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
}

func TestReverseProxyAPIRequestValidation(t *testing.T) {
	fake := &fakeReverseProxyManager{}
	server := &Server{proxyManager: fake}
	tests := []struct {
		name       string
		server     *Server
		method     string
		path       string
		payload    any
		wantStatus int
	}{
		{
			name:       "manager missing",
			server:     &Server{},
			method:     http.MethodGet,
			path:       "/api/reverse-proxies",
			wantStatus: http.StatusServiceUnavailable,
		},
		{
			name:       "invalid site id",
			server:     server,
			method:     http.MethodPatch,
			path:       "/api/reverse-proxies/abc",
			payload:    map[string]any{"disabled": true},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid rule path",
			server:     server,
			method:     http.MethodGet,
			path:       "/api/reverse-proxies/1/unknown",
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "invalid rule id",
			server:     server,
			method:     http.MethodPatch,
			path:       "/api/reverse-proxies/1/rules/abc",
			payload:    map[string]any{"disabled": true},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unknown field",
			server:     server,
			method:     http.MethodPatch,
			path:       "/api/reverse-proxies/1",
			payload:    map[string]any{"unknown": true},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "empty site patch",
			server:     server,
			method:     http.MethodPatch,
			path:       "/api/reverse-proxies/1",
			payload:    map[string]any{},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "empty rule patch",
			server:     server,
			method:     http.MethodPatch,
			path:       "/api/reverse-proxies/1/rules/2",
			payload:    map[string]any{},
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unsupported collection method",
			server:     server,
			method:     http.MethodPut,
			path:       "/api/reverse-proxies",
			wantStatus: http.StatusMethodNotAllowed,
		},
		{
			name:       "unsupported item method",
			server:     server,
			method:     http.MethodGet,
			path:       "/api/reverse-proxies/1",
			wantStatus: http.StatusMethodNotAllowed,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := serveReverseProxyRequest(test.server, test.method, test.path, test.payload)
			if response.Code != test.wantStatus {
				t.Fatalf("status = %d, want %d, body = %s", response.Code, test.wantStatus, response.Body.String())
			}
		})
	}
	if fake.updateID != 0 || fake.updateRuleID != 0 {
		t.Fatalf("invalid request reached manager: site %d rule %d", fake.updateID, fake.updateRuleID)
	}
}

func TestReverseProxyProtectionReferencesAreValidatedAndProtected(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	forwardManager := forward.NewManager(logger)
	if err := forwardManager.Start(forward.Config{
		AdminPort: 9090,
		ProtectionRules: []forward.ProtectionRule{{
			ID:         5,
			Name:       "测试防护",
			Conditions: []forward.ProtectionCondition{{Type: forward.ProtectionConditionAll}},
			OnMatch:    forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorDeny},
			OnMiss:     forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorPass},
		}, {
			ID:         6,
			Name:       "访问认证",
			Conditions: []forward.ProtectionCondition{{Type: forward.ProtectionConditionAll}},
			OnMatch:    forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorAuth},
			OnMiss:     forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorPass},
		}},
	}); err != nil {
		t.Fatalf("forwardManager.Start() error = %v", err)
	}
	defer forwardManager.Close()

	fake := &fakeReverseProxyManager{
		protectionRuleUses: map[int]string{5: "反向代理站点“博客”"},
	}
	server := &Server{
		manager:      forwardManager,
		proxyManager: fake,
	}
	createResponse := serveReverseProxyRequest(server, http.MethodPost, "/api/reverse-proxies", map[string]any{
		"listeners":           []map[string]any{{"port": 8080, "protocol": "http"}},
		"domains":             []map[string]any{{"domain": "example.com"}},
		"protection_rule_ids": []int{999},
	})
	if createResponse.Code != http.StatusBadRequest ||
		!strings.Contains(createResponse.Body.String(), "防护规则 999 不存在") {
		t.Fatalf("invalid protection reference status = %d, body = %s", createResponse.Code, createResponse.Body.String())
	}
	authResponse := serveReverseProxyRequest(server, http.MethodPost, "/api/reverse-proxies", map[string]any{
		"listeners":           []map[string]any{{"port": 8080, "protocol": "http"}},
		"domains":             []map[string]any{{"domain": "example.com"}},
		"protection_rule_ids": []int{6},
	})
	if authResponse.Code != http.StatusCreated {
		t.Fatalf("reverse proxy auth protection status = %d, body = %s", authResponse.Code, authResponse.Body.String())
	}

	deleteResponse := serveReverseProxyRequest(server, http.MethodDelete, "/api/protection-rules/5", nil)
	if deleteResponse.Code != http.StatusConflict ||
		!strings.Contains(deleteResponse.Body.String(), "反向代理站点“博客”") {
		t.Fatalf("DELETE protection rule status = %d, body = %s", deleteResponse.Code, deleteResponse.Body.String())
	}
}

func TestCertificateDeleteBlockedByReverseProxy(t *testing.T) {
	certManager := &fakeCertificateManager{}
	proxyManager := &fakeReverseProxyManager{
		certificateUses: map[int]string{5: "博客"},
	}
	server := &Server{
		certManager:  certManager,
		proxyManager: proxyManager,
	}
	response := serveCertificateRequest(server, http.MethodDelete, "/api/certificates/5", nil)
	if response.Code != http.StatusConflict ||
		!strings.Contains(response.Body.String(), "反向代理站点“博客”") {
		t.Fatalf("DELETE certificate status = %d, body = %s", response.Code, response.Body.String())
	}
	if certManager.deleteID != 0 {
		t.Fatalf("certificate was deleted despite reverse proxy reference: id = %d", certManager.deleteID)
	}
}

func TestReverseProxyPortConflictWithRulesAndAdminPort(t *testing.T) {
	ports := reservePorts(t, 2)
	adminPort := ports[0]
	proxyPort := ports[1]
	database := openTestDatabase(t, filepath.Join(t.TempDir(), "config.db"))
	config := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(config); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	server := NewServer(manager, database, config, logger)
	server.proxyManager = &fakeReverseProxyManager{
		portOwners: map[int]string{proxyPort: "反向代理站点“博客”"},
	}

	ruleResponse := serveReverseProxyRequest(server, http.MethodPost, "/api/rules", map[string]any{
		"name": "冲突流量转发",
		"mappings": []map[string]any{{
			"local_port":  proxyPort,
			"target_host": "127.0.0.1",
			"target_port": 8080,
		}},
	})
	if ruleResponse.Code != http.StatusConflict ||
		!strings.Contains(ruleResponse.Body.String(), "反向代理站点“博客”") {
		t.Fatalf("POST /api/rules status = %d, body = %s", ruleResponse.Code, ruleResponse.Body.String())
	}

	settingsResponse := serveReverseProxyRequest(server, http.MethodPatch, "/api/settings", map[string]any{
		"admin_port": proxyPort,
	})
	if settingsResponse.Code != http.StatusConflict ||
		!strings.Contains(settingsResponse.Body.String(), "反向代理站点“博客”") {
		t.Fatalf("PATCH /api/settings status = %d, body = %s", settingsResponse.Code, settingsResponse.Body.String())
	}
}

func TestReverseProxyPortConflictIgnoresUDPOnlyRules(t *testing.T) {
	server := &Server{
		proxyManager: &fakeReverseProxyManager{
			portOwners: map[int]string{8443: "反向代理站点“博客”"},
		},
	}
	udpRule := forward.Rule{Mappings: []forward.RuleMapping{{
		Protocol:   "udp",
		LocalPort:  8443,
		TargetHost: "127.0.0.1",
		TargetPort: 8080,
	}}}
	if conflict := server.reverseProxyConflictForRule(udpRule); conflict != "" {
		t.Fatalf("UDP 映射不应与 TCP 反向代理端口冲突: %s", conflict)
	}

	allRule := forward.Rule{Mappings: []forward.RuleMapping{{
		Protocol:   "all",
		LocalPort:  8443,
		TargetHost: "127.0.0.1",
		TargetPort: 8080,
	}}}
	if conflict := server.reverseProxyConflictForRule(allRule); !strings.Contains(conflict, "反向代理站点“博客”") {
		t.Fatalf("全部协议映射应检查 TCP 端口冲突，实际 = %q", conflict)
	}
}

func TestReverseProxyRejectsConfiguredAdminPort(t *testing.T) {
	fake := &fakeReverseProxyManager{}
	server := &Server{
		proxyManager: fake,
		adminPort:    19091,
		activePort:   19090,
	}

	createResponse := serveReverseProxyRequest(server, http.MethodPost, "/api/reverse-proxies", map[string]any{
		"name": "管理端口冲突",
		"listeners": []map[string]any{{
			"port":     19091,
			"protocol": "http",
		}},
		"domains": []map[string]any{{
			"domain": "example.com",
		}},
	})
	if createResponse.Code != http.StatusConflict ||
		!strings.Contains(createResponse.Body.String(), "管理端口") {
		t.Fatalf("POST reverse proxy status = %d, body = %s", createResponse.Code, createResponse.Body.String())
	}

	updateResponse := serveReverseProxyRequest(server, http.MethodPatch, "/api/reverse-proxies/1", map[string]any{
		"listeners": []map[string]any{{
			"port":     19091,
			"protocol": "https",
		}},
	})
	if updateResponse.Code != http.StatusConflict ||
		!strings.Contains(updateResponse.Body.String(), "管理端口") {
		t.Fatalf("PATCH reverse proxy status = %d, body = %s", updateResponse.Code, updateResponse.Body.String())
	}
	if fake.createInput.Name != "" || fake.updateID != 0 {
		t.Fatalf("admin port conflict reached manager: create = %#v, update id = %d", fake.createInput, fake.updateID)
	}
}

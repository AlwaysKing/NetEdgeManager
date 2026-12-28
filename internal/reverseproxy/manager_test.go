package reverseproxy

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"netedgemanager/internal/forward"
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

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("net.Listen() error = %v", err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	if err := listener.Close(); err != nil {
		t.Fatalf("listener.Close() error = %v", err)
	}
	return port
}

type fakeCertificateProvider struct {
	domains map[int][]string
	certs   map[int]*tls.Certificate
}

func (provider *fakeCertificateProvider) CertificateCoversDomain(id int, domain string) bool {
	for _, pattern := range provider.domains[id] {
		if domainMatchesProxyPattern(pattern, domain) {
			return true
		}
	}
	return false
}

func (provider *fakeCertificateProvider) GetTLSCertificate(id int) (*tls.Certificate, error) {
	certificate := provider.certs[id]
	if certificate == nil {
		return nil, errors.New("证书尚未签发")
	}
	return certificate, nil
}

func newFakeCertificateProvider(t *testing.T) *fakeCertificateProvider {
	t.Helper()
	certPEM, keyPEM, _ := makeTestCertificate(t)
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("tls.X509KeyPair() error = %v", err)
	}
	return &fakeCertificateProvider{
		domains: map[int][]string{
			1: {"*.example.com", "example.com"},
			2: {"*.shenx.com", "shenx.com"},
			3: {"*.example.com"},
		},
		certs: map[int]*tls.Certificate{1: &certificate, 2: &certificate, 3: &certificate},
	}
}

func makeTestCertificate(t *testing.T) ([]byte, []byte, *x509.Certificate) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com", "*.example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() error = %v", err)
	}
	return certPEM, keyPEM, leaf
}

type protectionCall struct {
	ids   []int
	ip    string
	scope string
}

type fakeProtectionProvider struct {
	mu           sync.Mutex
	valid        map[int]struct{}
	allow        bool
	requiresAuth bool
	authConfig   forward.ProtectionAuthConfig
	calls        []protectionCall
}

func newFakeProtectionProvider(valid ...int) *fakeProtectionProvider {
	provider := &fakeProtectionProvider{
		valid: make(map[int]struct{}, len(valid)+1),
		allow: true,
		authConfig: forward.ProtectionAuthConfig{
			FailureWindowSeconds: 120,
			MaxFailures:          3,
		},
	}
	provider.valid[forward.BuiltinBlacklistRuleID] = struct{}{}
	for _, id := range valid {
		provider.valid[id] = struct{}{}
	}
	return provider
}

func (provider *fakeProtectionProvider) ValidateProtectionRuleIDs(ids []int) error {
	for _, id := range ids {
		if _, exists := provider.valid[id]; !exists {
			return errors.New("防护规则 " + strconv.Itoa(id) + " 不存在")
		}
	}
	return nil
}

func (provider *fakeProtectionProvider) ValidateReverseProxyProtectionRuleIDs(ids []int) error {
	return provider.ValidateProtectionRuleIDs(ids)
}

func (provider *fakeProtectionProvider) AuthorizeReverseProxy(
	ids []int,
	ip net.IP,
	scope string,
) (bool, bool, int, string, forward.ProtectionAuthConfig, string) {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	client := ""
	if ip != nil {
		client = ip.String()
	}
	provider.calls = append(provider.calls, protectionCall{
		ids:   append([]int(nil), ids...),
		ip:    client,
		scope: scope,
	})
	if provider.allow {
		if provider.requiresAuth {
			return true, true, 1, "认证规则", provider.authConfig, ""
		}
		return true, false, 0, "", forward.ProtectionAuthConfig{}, ""
	}
	return false, false, 0, "", forward.ProtectionAuthConfig{}, "测试拦截"
}

type fakeAccessAuthProvider struct {
	valid           bool
	challengeURL    string
	createCalls     int
	challengePort   int
	challengeHost   string
	originalURL     string
	authRuleID      int
	authRuleName    string
	authConfig      forward.ProtectionAuthConfig
	handleChallenge bool
	responseStatus  int
	responseBody    string
}

func (provider *fakeAccessAuthProvider) ValidRequest(request *http.Request) bool {
	return provider.valid
}

func (provider *fakeAccessAuthProvider) StripRequestCredentials(request *http.Request) {}

func (provider *fakeAccessAuthProvider) CreateChallenge(
	port int,
	protocol string,
	host string,
	originalURL string,
	authRuleID int,
	authRuleName string,
	authConfig forward.ProtectionAuthConfig,
) (string, error) {
	provider.createCalls++
	provider.challengePort = port
	provider.challengeHost = host
	provider.originalURL = originalURL
	provider.authRuleID = authRuleID
	provider.authRuleName = authRuleName
	provider.authConfig = authConfig
	provider.challengeURL = protocol + "://" + host + "/random-auth-path?return_to=" + originalURL
	return provider.challengeURL, nil
}

func (provider *fakeAccessAuthProvider) ServeChallenge(
	writer http.ResponseWriter,
	request *http.Request,
	port int,
	protocol string,
) (int, string, string, bool) {
	if !provider.handleChallenge {
		return 0, "", "", false
	}
	if provider.responseStatus != 0 {
		writer.WriteHeader(provider.responseStatus)
	}
	if provider.responseBody != "" {
		_, _ = writer.Write([]byte(provider.responseBody))
	}
	return provider.authRuleID, provider.authRuleName, provider.originalURL, true
}

type fakeRecordProvider struct {
	mu      sync.Mutex
	records []forward.ForwardRecord
}

func (provider *fakeRecordProvider) AddRecord(record forward.ForwardRecord) uint64 {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	provider.records = append(provider.records, record)
	return uint64(len(provider.records))
}

func (provider *fakeRecordProvider) snapshot() []forward.ForwardRecord {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	return append([]forward.ForwardRecord(nil), provider.records...)
}

func TestReverseProxyAuthBehaviorRedirectsBeforeUpstream(t *testing.T) {
	protection := newFakeProtectionProvider(1)
	protection.requiresAuth = true
	accessAuth := &fakeAccessAuthProvider{}
	records := &fakeRecordProvider{}
	manager := &Manager{
		logger:             testLogger(),
		transport:          http.DefaultTransport.(*http.Transport).Clone(),
		protectionProvider: protection,
		accessAuthProvider: accessAuth,
		recordProvider:     records,
	}
	route := &siteRoute{
		site:              Site{ID: 1, Name: "认证测试", Domains: []DomainBinding{{Domain: "a.com"}}},
		rule:              ProxyRule{ID: 1, Domains: []string{"a.com"}, Subdomain: "www"},
		protectionRuleIDs: []int{1},
		protectionScope:   "reverse-proxy-rule:1",
	}
	runtime := &portRuntime{port: 8080}
	runtime.config.Store(&portRouteConfig{
		port: 8080,
		httpRoutes: &siteRouteTable{
			exactRoutes: map[string]*siteRoute{"www.a.com": route},
		},
	})
	request := httptest.NewRequest(http.MethodGet, "http://www.a.com:8080/private/path?q=1", nil)
	recorder := httptest.NewRecorder()

	manager.servePortRequest(runtime, ProtocolHTTP, recorder, request)

	if recorder.Code != http.StatusFound {
		t.Fatalf("未认证请求状态 = %d", recorder.Code)
	}
	if accessAuth.createCalls != 1 ||
		accessAuth.challengePort != 8080 ||
		accessAuth.challengeHost != "www.a.com:8080" ||
		accessAuth.authRuleID != 1 ||
		accessAuth.authRuleName != "认证规则" ||
		accessAuth.authConfig.FailureWindowSeconds != 120 ||
		accessAuth.authConfig.MaxFailures != 3 {
		t.Fatalf("Challenge 参数 = %#v", accessAuth)
	}
	if got := recorder.Header().Get("Location"); got != accessAuth.challengeURL {
		t.Fatalf("Location = %q", got)
	}
	if len(protection.calls) != 1 || len(protection.calls[0].ids) != 1 || protection.calls[0].ids[0] != 1 {
		t.Fatalf("防护检查调用 = %#v", protection.calls)
	}
	recorded := records.snapshot()
	if len(recorded) != 1 ||
		recorded[0].Kind != forward.RecordKindReverseProxy ||
		recorded[0].Result != forward.RecordResultRedirect ||
		recorded[0].RuleID != 1 ||
		!strings.Contains(recorded[0].RuleName, "认证测试") ||
		!strings.Contains(recorded[0].Detail, "访问认证跳转") ||
		!strings.Contains(recorded[0].Detail, "HTTP 302") {
		t.Fatalf("认证跳转记录 = %#v", recorded)
	}
}

func TestReverseProxyRecordsAuthPageAccess(t *testing.T) {
	records := &fakeRecordProvider{}
	accessAuth := &fakeAccessAuthProvider{
		handleChallenge: true,
		responseStatus:  http.StatusOK,
		responseBody:    "auth page",
		authRuleID:      9,
		authRuleName:    "访问认证",
		originalURL:     "https://www.a.com/private/path?q=1",
		challengeURL:    "",
	}
	manager := &Manager{
		logger:             testLogger(),
		accessAuthProvider: accessAuth,
		recordProvider:     records,
	}
	runtime := &portRuntime{port: 8443}
	runtime.config.Store(&portRouteConfig{port: 8443, httpsRoutes: newSiteRouteTable()})
	request := httptest.NewRequest(http.MethodGet, "https://www.a.com:8443/.netedgemanager-auth/abc", nil)
	recorder := httptest.NewRecorder()

	manager.servePortRequest(runtime, ProtocolHTTPS, recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("认证页面请求状态 = %d", recorder.Code)
	}
	recorded := records.snapshot()
	if len(recorded) != 1 ||
		recorded[0].Kind != forward.RecordKindAuth ||
		recorded[0].RuleID != 9 ||
		recorded[0].RuleName != "访问认证" ||
		recorded[0].Target != "https://www.a.com/private/path?q=1" ||
		recorded[0].Result != forward.RecordResultSuccess ||
		recorded[0].Upload != 0 ||
		recorded[0].Download != int64(len("auth page")) ||
		!strings.Contains(recorded[0].Detail, "访问认证页面") ||
		!strings.Contains(recorded[0].Detail, "HTTP 200") {
		t.Fatalf("认证页面记录 = %#v", recorded)
	}
}

func (provider *fakeProtectionProvider) lastCall() protectionCall {
	provider.mu.Lock()
	defer provider.mu.Unlock()
	if len(provider.calls) == 0 {
		return protectionCall{}
	}
	return provider.calls[len(provider.calls)-1]
}

func startTestManager(t *testing.T, database *sql.DB, portOwner func(int) string, protection ProtectionProvider) (*Manager, *fakeCertificateProvider) {
	t.Helper()
	manager, err := NewManager(database, testLogger(), portOwner)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	provider := newFakeCertificateProvider(t)
	if err := manager.Start(provider, protection); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})
	return manager, provider
}

func startRecordingTestManager(t *testing.T, protection ProtectionProvider) (*Manager, *fakeRecordProvider) {
	t.Helper()
	manager, err := NewManager(openTestDatabase(t), testLogger(), nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	records := &fakeRecordProvider{}
	manager.SetRecordProvider(records)
	if err := manager.Start(newFakeCertificateProvider(t), protection); err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(context.Background()); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})
	return manager, records
}

func createTestSite(t *testing.T, manager *Manager, domains ...DomainBinding) SiteView {
	t.Helper()
	site, err := manager.Create(SiteInput{
		Name:      "测试站点",
		Listeners: []Listener{{Port: freePort(t), Protocol: ProtocolHTTP}},
		Domains:   domains,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	return site
}

func TestHTTPReverseProxyRoutingRedirectAndMultiDomain(t *testing.T) {
	backendA := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("backend-a:" + request.Host + request.URL.RequestURI()))
	}))
	defer backendA.Close()
	backendB := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("backend-b"))
	}))
	defer backendB.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	httpPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "多域名站点",
		Listeners: []Listener{{Port: httpPort, Protocol: ProtocolHTTP}},
		Domains: []DomainBinding{
			{Domain: "cnsinda.com"},
			{Domain: "shenx.com"},
		},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if site.RuleCount != 0 {
		t.Fatalf("new site rule count = %d, want 0", site.RuleCount)
	}
	sharedRule, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"cnsinda.com", "shenx.com"},
		Upstream:  backendA.URL,
	})
	if err != nil {
		t.Fatalf("CreateRule(shared) error = %v", err)
	}
	if sharedRule.Status != StatusRunning ||
		len(sharedRule.Domains) != 2 ||
		sharedRule.Domains[0] != "cnsinda.com" ||
		sharedRule.Domains[1] != "shenx.com" {
		t.Fatalf("created rule = %#v", sharedRule)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "*",
		Domains:   []string{"shenx.com"},
		Upstream:  backendB.URL,
	}); err != nil {
		t.Fatalf("CreateRule(wildcard) error = %v", err)
	}

	for _, host := range []string{"www.cnsinda.com", "www.shenx.com"} {
		request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/hello?x=1", nil)
		request.Host = host
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatalf("request %s error = %v", host, err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || string(body) != "backend-a:"+host+"/hello?x=1" {
			t.Fatalf("request %s = %d %q", host, response.StatusCode, body)
		}
	}

	wildcardRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/fallback", nil)
	wildcardRequest.Host = "unknown.shenx.com"
	wildcardResponse, err := http.DefaultClient.Do(wildcardRequest)
	if err != nil {
		t.Fatalf("wildcard request error = %v", err)
	}
	wildcardBody, _ := io.ReadAll(wildcardResponse.Body)
	wildcardResponse.Body.Close()
	if wildcardResponse.StatusCode != http.StatusOK || string(wildcardBody) != "backend-b" {
		t.Fatalf("wildcard response = %d %q", wildcardResponse.StatusCode, wildcardBody)
	}

	rootRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/", nil)
	rootRequest.Host = "shenx.com"
	rootResponse, err := http.DefaultClient.Do(rootRequest)
	if err != nil {
		t.Fatalf("root request error = %v", err)
	}
	rootResponse.Body.Close()
	if rootResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("root status = %d, want 404", rootResponse.StatusCode)
	}

	sites := manager.List()
	if len(sites) != 1 ||
		sites[0].RuleCount != 2 ||
		sites[0].DomainRuleCounts["cnsinda.com"] != 1 ||
		sites[0].DomainRuleCounts["shenx.com"] != 2 {
		t.Fatalf("site rule count = %#v", sites)
	}
	rules, err := manager.ListRules(site.ID)
	if err != nil || len(rules) != 2 {
		t.Fatalf("ListRules() = %#v, %v", rules, err)
	}
}

func TestReverseProxyRecordsHTTPRequests(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body)
		_, _ = writer.Write([]byte("reply:" + string(body)))
	}))
	defer backend.Close()

	protection := newFakeProtectionProvider(1)
	manager, records := startRecordingTestManager(t, protection)
	httpPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:                "记录站点",
		Listeners:           []Listener{{Port: httpPort, Protocol: ProtocolHTTP}},
		Domains:             []DomainBinding{{Domain: "example.com"}},
		ProtectionRuleIDs:   []int{1},
		NotFoundPageEnabled: true,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	apiRule, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "api",
		Domains:   []string{"example.com"},
		Upstream:  backend.URL,
	})
	if err != nil {
		t.Fatalf("CreateRule(api) error = %v", err)
	}
	closedPort := freePort(t)
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "broken",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:" + strconv.Itoa(closedPort),
	}); err != nil {
		t.Fatalf("CreateRule(broken) error = %v", err)
	}
	redirectHTTPPort := freePort(t)
	redirectHTTPSPort := freePort(t)
	redirectSite, err := manager.Create(SiteInput{
		Name: "跳转站点",
		Listeners: []Listener{
			{Port: redirectHTTPPort, Protocol: ProtocolHTTP},
			{Port: redirectHTTPSPort, Protocol: ProtocolHTTPS},
		},
		Domains:             []DomainBinding{{Domain: "redirect.example.com", CertificateID: 1}},
		RedirectHTTPToHTTPS: true,
	})
	if err != nil {
		t.Fatalf("Create(redirect) error = %v", err)
	}
	if _, err := manager.CreateRule(redirectSite.ID, RuleInput{
		Subdomain: "@",
		Domains:   []string{"redirect.example.com"},
		Upstream:  backend.URL,
	}); err != nil {
		t.Fatalf("CreateRule(redirect) error = %v", err)
	}

	noRedirectClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	successRequest, _ := http.NewRequest(http.MethodPost, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/upload?x=1", strings.NewReader("hello"))
	successRequest.Host = "api.example.com"
	successResponse, err := http.DefaultClient.Do(successRequest)
	if err != nil {
		t.Fatalf("成功请求 error = %v", err)
	}
	successBody, _ := io.ReadAll(successResponse.Body)
	successResponse.Body.Close()
	if successResponse.StatusCode != http.StatusOK || string(successBody) != "reply:hello" {
		t.Fatalf("成功请求 = %d %q", successResponse.StatusCode, successBody)
	}

	notFoundRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/missing", nil)
	notFoundRequest.Host = "example.com"
	notFoundResponse, err := http.DefaultClient.Do(notFoundRequest)
	if err != nil {
		t.Fatalf("404 请求 error = %v", err)
	}
	notFoundResponse.Body.Close()
	if notFoundResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("404 请求状态 = %d", notFoundResponse.StatusCode)
	}

	unknownRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/", nil)
	unknownRequest.Host = "unknown.test"
	unknownResponse, err := http.DefaultClient.Do(unknownRequest)
	if err != nil {
		t.Fatalf("未知站点请求 error = %v", err)
	}
	unknownResponse.Body.Close()
	if unknownResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("未知站点请求状态 = %d", unknownResponse.StatusCode)
	}

	protection.mu.Lock()
	protection.allow = false
	protection.mu.Unlock()
	blockedRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/blocked", nil)
	blockedRequest.Host = "api.example.com"
	blockedResponse, err := http.DefaultClient.Do(blockedRequest)
	if err != nil {
		t.Fatalf("拦截请求 error = %v", err)
	}
	blockedResponse.Body.Close()
	if blockedResponse.StatusCode != http.StatusForbidden {
		t.Fatalf("拦截请求状态 = %d", blockedResponse.StatusCode)
	}
	protection.mu.Lock()
	protection.allow = true
	protection.mu.Unlock()

	failedRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(httpPort)+"/", nil)
	failedRequest.Host = "broken.example.com"
	failedResponse, err := http.DefaultClient.Do(failedRequest)
	if err != nil {
		t.Fatalf("上游失败请求 error = %v", err)
	}
	failedResponse.Body.Close()
	if failedResponse.StatusCode != http.StatusBadGateway {
		t.Fatalf("上游失败请求状态 = %d", failedResponse.StatusCode)
	}

	redirectRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(redirectHTTPPort)+"/path?q=1", nil)
	redirectRequest.Host = "redirect.example.com"
	redirectResponse, err := noRedirectClient.Do(redirectRequest)
	if err != nil {
		t.Fatalf("HTTPS 跳转请求 error = %v", err)
	}
	redirectResponse.Body.Close()
	if redirectResponse.StatusCode != http.StatusPermanentRedirect {
		t.Fatalf("HTTPS 跳转请求状态 = %d", redirectResponse.StatusCode)
	}

	recorded := records.snapshot()
	if len(recorded) != 6 {
		t.Fatalf("反向代理记录数 = %d, want 6: %#v", len(recorded), recorded)
	}
	successRecord := recorded[0]
	if successRecord.Kind != forward.RecordKindReverseProxy ||
		successRecord.Result != forward.RecordResultSuccess ||
		successRecord.RuleID != apiRule.ID ||
		successRecord.RuleName != "记录站点 / api" ||
		successRecord.LocalPort != httpPort ||
		successRecord.Target != backend.URL ||
		successRecord.Upload != 5 ||
		successRecord.Download != int64(len("reply:hello")) ||
		!strings.Contains(successRecord.Detail, "POST api.example.com") ||
		!strings.Contains(successRecord.Detail, "HTTP 200") {
		t.Fatalf("成功记录 = %#v", successRecord)
	}
	if recorded[1].Result != forward.RecordResultNotFound ||
		recorded[1].RuleName != "记录站点 / 未匹配规则" ||
		!strings.Contains(recorded[1].Detail, "未匹配子域名规则") ||
		!strings.Contains(recorded[1].Detail, "HTTP 404") {
		t.Fatalf("站点 404 记录 = %#v", recorded[1])
	}
	if recorded[2].Result != forward.RecordResultNotFound ||
		recorded[2].RuleName != "未匹配站点" ||
		!strings.Contains(recorded[2].Detail, "未匹配反向代理站点") {
		t.Fatalf("未知站点 404 记录 = %#v", recorded[2])
	}
	if recorded[3].Result != forward.RecordResultBlocked ||
		!strings.Contains(recorded[3].Detail, "测试拦截") ||
		!strings.Contains(recorded[3].Detail, "HTTP 403") {
		t.Fatalf("拦截记录 = %#v", recorded[3])
	}
	if recorded[4].Result != forward.RecordResultFailed ||
		!strings.Contains(recorded[4].Detail, "上游请求失败") ||
		!strings.Contains(recorded[4].Detail, "HTTP 502") {
		t.Fatalf("上游失败记录 = %#v", recorded[4])
	}
	if recorded[5].Result != forward.RecordResultRedirect ||
		!strings.Contains(recorded[5].Detail, "HTTP 跳转 HTTPS") ||
		!strings.Contains(recorded[5].Detail, "HTTP 308") {
		t.Fatalf("HTTPS 跳转记录 = %#v", recorded[5])
	}
}

func TestSharedPortDistinguishesHTTPAndHTTPS(t *testing.T) {
	httpBackend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("http-site"))
	}))
	defer httpBackend.Close()
	httpsBackend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("https-site"))
	}))
	defer httpsBackend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	sharedPort := freePort(t)
	httpSite, err := manager.Create(SiteInput{
		Name:      "HTTP 共享站点",
		Listeners: []Listener{{Port: sharedPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create(HTTP site) error = %v", err)
	}
	httpsSite, err := manager.Create(SiteInput{
		Name:      "HTTPS 共享站点",
		Listeners: []Listener{{Port: sharedPort, Protocol: ProtocolHTTPS}},
		Domains:   []DomainBinding{{Domain: "example.com", CertificateID: 1}},
	})
	if err != nil {
		t.Fatalf("Create(HTTPS site) error = %v", err)
	}
	if _, err := manager.CreateRule(httpSite.ID, RuleInput{
		Subdomain: "same",
		Domains:   []string{"example.com"},
		Upstream:  httpBackend.URL,
	}); err != nil {
		t.Fatalf("CreateRule(HTTP) error = %v", err)
	}
	if _, err := manager.CreateRule(httpsSite.ID, RuleInput{
		Subdomain: "same",
		Domains:   []string{"example.com"},
		Upstream:  httpsBackend.URL,
	}); err != nil {
		t.Fatalf("CreateRule(HTTPS) error = %v", err)
	}

	httpClient := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(sharedPort)+"/", nil)
	request.Host = "same.example.com"
	response, err := httpClient.Do(request)
	if err != nil {
		t.Fatalf("共享端口 HTTP 请求失败: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "http-site" {
		t.Fatalf("共享端口 HTTP 响应 = %d %q", response.StatusCode, body)
	}

	httpsClient := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				ServerName:         "same.example.com",
				InsecureSkipVerify: true,
			},
		},
		Timeout: 3 * time.Second,
	}
	secureRequest, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+itoa(sharedPort)+"/", nil)
	secureRequest.Host = "same.example.com"
	secureResponse, err := httpsClient.Do(secureRequest)
	if err != nil {
		t.Fatalf("共享端口 HTTPS 请求失败: %v", err)
	}
	body, _ = io.ReadAll(secureResponse.Body)
	secureResponse.Body.Close()
	if secureResponse.StatusCode != http.StatusOK || string(body) != "https-site" {
		t.Fatalf("共享端口 HTTPS 响应 = %d %q", secureResponse.StatusCode, body)
	}
}

func TestSharedHTTPPortRoutesMultipleSites(t *testing.T) {
	backendA := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("site-a"))
	}))
	defer backendA.Close()
	backendB := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("site-b"))
	}))
	defer backendB.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	sharedPort := freePort(t)
	siteA, err := manager.Create(SiteInput{
		Name:      "站点 A",
		Listeners: []Listener{{Port: sharedPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "site-a.example"}},
	})
	if err != nil {
		t.Fatalf("Create(site A) error = %v", err)
	}
	siteB, err := manager.Create(SiteInput{
		Name:      "站点 B",
		Listeners: []Listener{{Port: sharedPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "site-b.example"}},
	})
	if err != nil {
		t.Fatalf("Create(site B) error = %v", err)
	}
	if _, err := manager.CreateRule(siteA.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"site-a.example"},
		Upstream:  backendA.URL,
	}); err != nil {
		t.Fatalf("CreateRule(site A) error = %v", err)
	}
	if _, err := manager.CreateRule(siteB.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"site-b.example"},
		Upstream:  backendB.URL,
	}); err != nil {
		t.Fatalf("CreateRule(site B) error = %v", err)
	}

	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	for _, test := range []struct {
		host string
		want string
	}{
		{host: "www.site-a.example", want: "site-a"},
		{host: "www.site-b.example", want: "site-b"},
	} {
		request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(sharedPort)+"/", nil)
		request.Host = test.host
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("request %s error = %v", test.host, err)
		}
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		if response.StatusCode != http.StatusOK || string(body) != test.want {
			t.Fatalf("request %s = %d %q, want %q", test.host, response.StatusCode, body, test.want)
		}
	}
}

func TestSiteDefaultNotFoundPage(t *testing.T) {
	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	enabledPort := freePort(t)
	if _, err := manager.Create(SiteInput{
		Name:                "启用 404",
		Listeners:           []Listener{{Port: enabledPort, Protocol: ProtocolHTTP}},
		Domains:             []DomainBinding{{Domain: "example.com"}},
		NotFoundPageEnabled: true,
	}); err != nil {
		t.Fatalf("Create(enabled 404) error = %v", err)
	}
	disabledPort := freePort(t)
	if _, err := manager.Create(SiteInput{
		Name:      "未启用 404",
		Listeners: []Listener{{Port: disabledPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "no404.example"}},
	}); err != nil {
		t.Fatalf("Create(disabled 404) error = %v", err)
	}

	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 3 * time.Second}
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(enabledPort)+"/", nil)
	request.Host = "missing.example.com"
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("启用 404 的请求失败: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound ||
		!strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(string(body), "页面不存在") {
		t.Fatalf("启用 404 响应 = %d %q %q", response.StatusCode, response.Header.Get("Content-Type"), body)
	}

	disabledRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(disabledPort)+"/", nil)
	disabledRequest.Host = "missing.no404.example"
	disabledResponse, err := client.Do(disabledRequest)
	if err != nil {
		t.Fatalf("未启用 404 的请求失败: %v", err)
	}
	disabledBody, _ := io.ReadAll(disabledResponse.Body)
	disabledResponse.Body.Close()
	if disabledResponse.StatusCode != http.StatusNotFound ||
		!strings.HasPrefix(disabledResponse.Header.Get("Content-Type"), "text/plain") ||
		!strings.Contains(string(disabledBody), "404 page not found") {
		t.Fatalf("未启用 404 响应 = %d %q %q", disabledResponse.StatusCode, disabledResponse.Header.Get("Content-Type"), disabledBody)
	}
}

func TestSiteDefaultNotFoundPageHTTPS(t *testing.T) {
	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	httpsPort := freePort(t)
	if _, err := manager.Create(SiteInput{
		Name:                "HTTPS 404",
		Listeners:           []Listener{{Port: httpsPort, Protocol: ProtocolHTTPS}},
		Domains:             []DomainBinding{{Domain: "example.com", CertificateID: 1}},
		NotFoundPageEnabled: true,
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: nil,
			TLSClientConfig: &tls.Config{
				ServerName:         "missing.example.com",
				InsecureSkipVerify: true,
			},
		},
		Timeout: 3 * time.Second,
	}
	request, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+itoa(httpsPort)+"/", nil)
	request.Host = "missing.example.com"
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("HTTPS 404 请求失败: %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusNotFound ||
		!strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(string(body), "页面不存在") {
		t.Fatalf("HTTPS 404 响应 = %d %q %q", response.StatusCode, response.Header.Get("Content-Type"), body)
	}
}

func TestHTTPSReverseProxyAndRedirect(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("secure:" + request.Header.Get("X-Forwarded-Proto")))
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	httpPort := freePort(t)
	httpsPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name: "HTTPS 站点",
		Listeners: []Listener{
			{Port: httpPort, Protocol: ProtocolHTTP},
			{Port: httpsPort, Protocol: ProtocolHTTPS},
		},
		Domains:             []DomainBinding{{Domain: "example.com", CertificateID: 1}},
		RedirectHTTPToHTTPS: true,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  backend.URL,
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	redirectClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	redirectRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/path?x=1", nil)
	redirectRequest.Host = "www.example.com"
	redirectResponse, err := redirectClient.Do(redirectRequest)
	if err != nil {
		t.Fatalf("redirect request error = %v", err)
	}
	redirectResponse.Body.Close()
	wantLocation := "https://www.example.com:" + itoa(httpsPort) + "/path?x=1"
	if redirectResponse.StatusCode != http.StatusPermanentRedirect || redirectResponse.Header.Get("Location") != wantLocation {
		t.Fatalf("redirect = %d %q, want 308 %q", redirectResponse.StatusCode, redirectResponse.Header.Get("Location"), wantLocation)
	}

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	httpsRequest, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+itoa(httpsPort)+"/secure", nil)
	httpsRequest.Host = "www.example.com"
	httpsResponse, err := httpsClient.Do(httpsRequest)
	if err != nil {
		t.Fatalf("HTTPS request error = %v", err)
	}
	body, _ := io.ReadAll(httpsResponse.Body)
	httpsResponse.Body.Close()
	if httpsResponse.StatusCode != http.StatusOK || string(body) != "secure:https" {
		t.Fatalf("HTTPS response = %d %q", httpsResponse.StatusCode, body)
	}
}

func TestRedirectAndHTTPSFollowMatchedDomainCertificate(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("proxied:" + request.Header.Get("X-Forwarded-Proto")))
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	httpPort := freePort(t)
	httpsPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name: "按域名决定 HTTPS",
		Listeners: []Listener{
			{Port: httpPort, Protocol: ProtocolHTTP},
			{Port: httpsPort, Protocol: ProtocolHTTPS},
		},
		Domains: []DomainBinding{
			{Domain: "example.com", CertificateID: 1},
			{Domain: "shenx.com"},
		},
		RedirectHTTPToHTTPS: true,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com", "shenx.com"},
		Upstream:  backend.URL,
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "a.b",
		Domains:   []string{"example.com"},
		Upstream:  backend.URL,
	}); err != nil {
		t.Fatalf("CreateRule(multi-level) error = %v", err)
	}

	redirectClient := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	redirectRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/secure", nil)
	redirectRequest.Host = "www.example.com"
	redirectResponse, err := redirectClient.Do(redirectRequest)
	if err != nil {
		t.Fatalf("有证书的 HTTP 请求失败: %v", err)
	}
	redirectResponse.Body.Close()
	wantLocation := "https://www.example.com:" + itoa(httpsPort) + "/secure"
	if redirectResponse.StatusCode != http.StatusPermanentRedirect || redirectResponse.Header.Get("Location") != wantLocation {
		t.Fatalf("有证书域名跳转 = %d %q, want 308 %q", redirectResponse.StatusCode, redirectResponse.Header.Get("Location"), wantLocation)
	}

	noCertRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/plain", nil)
	noCertRequest.Host = "www.shenx.com"
	noCertResponse, err := redirectClient.Do(noCertRequest)
	if err != nil {
		t.Fatalf("无证书的 HTTP 请求失败: %v", err)
	}
	noCertBody, _ := io.ReadAll(noCertResponse.Body)
	noCertResponse.Body.Close()
	if noCertResponse.StatusCode != http.StatusOK || string(noCertBody) != "proxied:http" {
		t.Fatalf("无证书域名响应 = %d %q", noCertResponse.StatusCode, noCertBody)
	}

	uncoveredRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/plain", nil)
	uncoveredRequest.Host = "a.b.example.com"
	uncoveredResponse, err := redirectClient.Do(uncoveredRequest)
	if err != nil {
		t.Fatalf("证书未覆盖子域名的 HTTP 请求失败: %v", err)
	}
	uncoveredBody, _ := io.ReadAll(uncoveredResponse.Body)
	uncoveredResponse.Body.Close()
	if uncoveredResponse.StatusCode != http.StatusOK || string(uncoveredBody) != "proxied:http" {
		t.Fatalf("证书未覆盖子域名响应 = %d %q", uncoveredResponse.StatusCode, uncoveredBody)
	}

	secureClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	secureRequest, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+itoa(httpsPort)+"/secure", nil)
	secureRequest.Host = "www.example.com"
	secureResponse, err := secureClient.Do(secureRequest)
	if err != nil {
		t.Fatalf("有证书的 HTTPS 请求失败: %v", err)
	}
	secureResponse.Body.Close()
	if secureResponse.StatusCode != http.StatusOK {
		t.Fatalf("有证书的 HTTPS 状态 = %d", secureResponse.StatusCode)
	}

	noCertSecureClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "www.shenx.com", InsecureSkipVerify: true},
		},
		Timeout: 3 * time.Second,
	}
	noCertSecureRequest, _ := http.NewRequest(http.MethodGet, "https://127.0.0.1:"+itoa(httpsPort)+"/secure", nil)
	noCertSecureRequest.Host = "www.shenx.com"
	if response, err := noCertSecureClient.Do(noCertSecureRequest); err == nil {
		response.Body.Close()
		t.Fatalf("无证书域名不应完成 HTTPS 握手，status = %d", response.StatusCode)
	}
}

func TestProtectionInheritanceOrderAndFallback(t *testing.T) {
	protection := newFakeProtectionProvider(10, 11, 12)
	manager, _ := startTestManager(t, openTestDatabase(t), nil, protection)
	httpPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:              "防护站点",
		Listeners:         []Listener{{Port: httpPort, Protocol: ProtocolHTTP}},
		Domains:           []DomainBinding{{Domain: "example.com"}},
		ProtectionRuleIDs: []int{10, 11},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain:         "www",
		Domains:           []string{"example.com"},
		Upstream:          "http://127.0.0.1:8080",
		ProtectionRuleIDs: []int{12, 10},
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/", nil)
	request.Host = "www.example.com"
	protection.allow = false
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("protected request error = %v", err)
	}
	protectedBody, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("protected status = %d, want 403", response.StatusCode)
	}
	if !strings.Contains(response.Header.Get("Content-Type"), "text/html") ||
		!strings.Contains(string(protectedBody), "<h1>403</h1>") ||
		!strings.Contains(string(protectedBody), "访问被拒绝") {
		t.Fatalf("protected response = %q, content-type = %q", protectedBody, response.Header.Get("Content-Type"))
	}
	call := protection.lastCall()
	if len(call.ids) != 3 || call.ids[0] != 12 || call.ids[1] != 10 || call.ids[2] != 11 {
		t.Fatalf("merged protection ids = %#v, want [12 10 11]", call.ids)
	}
	if call.ip != "127.0.0.1" || !strings.HasPrefix(call.scope, "reverse-proxy-rule:") {
		t.Fatalf("protection call = %#v", call)
	}

	unknownRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/", nil)
	unknownRequest.Host = "unknown.example.com"
	unknownResponse, err := http.DefaultClient.Do(unknownRequest)
	if err != nil {
		t.Fatalf("unknown protected request error = %v", err)
	}
	unknownResponse.Body.Close()
	fallback := protection.lastCall()
	if unknownResponse.StatusCode != http.StatusForbidden ||
		len(fallback.ids) != 2 ||
		fallback.ids[0] != 10 ||
		fallback.ids[1] != 11 ||
		!strings.HasPrefix(fallback.scope, "reverse-proxy-site:") {
		t.Fatalf("fallback protection = status %d, call %#v", unknownResponse.StatusCode, fallback)
	}
}

func TestRealForwardProtectionDeniesReverseProxyRequest(t *testing.T) {
	forwardManager := forward.NewManager(testLogger())
	if err := forwardManager.Start(forward.Config{
		AdminPort: freePort(t),
		Rules:     []forward.Rule{},
		ProtectionRules: []forward.ProtectionRule{{
			ID:         7,
			Name:       "全部拒绝",
			Conditions: []forward.ProtectionCondition{{Type: forward.ProtectionConditionAll}},
			OnMatch:    forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorDeny},
			OnMiss:     forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorPass},
		}},
	}); err != nil {
		t.Fatalf("forwardManager.Start() error = %v", err)
	}
	defer forwardManager.Close()

	manager, err := NewManager(openTestDatabase(t), testLogger(), nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	if err := manager.Start(newFakeCertificateProvider(t), forwardManager); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close(context.Background())
	httpPort := freePort(t)
	if _, err := manager.Create(SiteInput{
		Name:              "真实防护",
		Listeners:         []Listener{{Port: httpPort, Protocol: ProtocolHTTP}},
		Domains:           []DomainBinding{{Domain: "example.com"}},
		ProtectionRuleIDs: []int{7},
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(httpPort)+"/", nil)
	request.Host = "example.com"
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
}

func TestRuleCRUDPersistenceAndProtectionUsage(t *testing.T) {
	database := openTestDatabase(t)
	provider := newFakeProtectionProvider(10, 11)
	manager, _ := startTestManager(t, database, nil, provider)
	site := createTestSite(t, manager, DomainBinding{Domain: "example.com"})
	if _, err := manager.Update(site.ID, SitePatch{ProtectionRuleIDs: &[]int{10}}); err != nil {
		t.Fatalf("Update(site) error = %v", err)
	}
	rule, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
		DNSSync:   true,
		CustomRequestHeaders: []CustomHeader{
			{Name: "x-original-uri", Value: "$request_uri"},
		},
		CustomResponseHeaders: []CustomHeader{
			{Name: "x-proxy-status", Value: "$status"},
		},
		ProtectionRuleIDs: []int{11},
	})
	if err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}
	if len(rule.CustomRequestHeaders) != 1 ||
		rule.CustomRequestHeaders[0].Name != "X-Original-Uri" ||
		rule.CustomRequestHeaders[0].Value != "$request_uri" ||
		len(rule.CustomResponseHeaders) != 1 ||
		rule.CustomResponseHeaders[0].Name != "X-Proxy-Status" {
		t.Fatalf("CreateRule() custom headers = %#v", rule.ProxyRule)
	}
	if reference, used := manager.ProtectionRuleInUse(10); !used || !strings.Contains(reference, "反向代理站点") {
		t.Fatalf("ProtectionRuleInUse(10) = %q, %v", reference, used)
	}
	if reference, used := manager.ProtectionRuleInUse(11); !used || !strings.Contains(reference, "子域名规则") {
		t.Fatalf("ProtectionRuleInUse(11) = %q, %v", reference, used)
	}
	if !rule.DNSSync {
		t.Fatalf("CreateRule().DNSSync = false")
	}
	if _, err := manager.UpdateRule(site.ID, rule.ID, RulePatch{
		Subdomain:          pointerString("*"),
		Domains:            pointerStrings([]string{"example.com"}),
		Upstream:           pointerString("http://127.0.0.1:9090"),
		Disabled:           pointerBool(true),
		RewriteHost:        pointerBool(true),
		XForwarded:         pointerBool(false),
		InsecureSkipVerify: pointerBool(true),
		UpstreamHTTP2:      pointerBool(true),
		DNSSync:            pointerBool(true),
		CustomRequestHeaders: pointerCustomHeaders([]CustomHeader{
			{Name: "x-request-uri", Value: "$request_uri"},
		}),
		CustomResponseHeaders: pointerCustomHeaders([]CustomHeader{
			{Name: "x-proxy-status", Value: "$status"},
		}),
	}); err != nil {
		t.Fatalf("UpdateRule() error = %v", err)
	}
	views, err := manager.ListRules(site.ID)
	if err != nil || len(views) != 1 || views[0].Subdomain != "*" ||
		!views[0].Disabled ||
		!views[0].RewriteHost ||
		views[0].XForwarded == nil ||
		*views[0].XForwarded ||
		!views[0].InsecureSkipVerify ||
		!views[0].UpstreamHTTP2 ||
		!views[0].DNSSync ||
		len(views[0].CustomRequestHeaders) != 1 ||
		views[0].CustomRequestHeaders[0].Name != "X-Request-Uri" ||
		len(views[0].CustomResponseHeaders) != 1 ||
		views[0].CustomResponseHeaders[0].Name != "X-Proxy-Status" ||
		views[0].Status != StatusDisabled {
		t.Fatalf("ListRules() after update = %#v, %v", views, err)
	}
	if err := manager.Close(context.Background()); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	reopened, err := NewManager(database, testLogger(), nil)
	if err != nil {
		t.Fatalf("reopen NewManager() error = %v", err)
	}
	if err := reopened.Start(newFakeCertificateProvider(t), provider); err != nil {
		t.Fatalf("reopen Start() error = %v", err)
	}
	defer reopened.Close(context.Background())
	reopenedRules, err := reopened.ListRules(site.ID)
	if err != nil || len(reopenedRules) != 1 ||
		reopenedRules[0].Subdomain != "*" ||
		reopenedRules[0].Upstream != "http://127.0.0.1:9090" ||
		!reopenedRules[0].RewriteHost ||
		reopenedRules[0].XForwarded == nil ||
		*reopenedRules[0].XForwarded ||
		!reopenedRules[0].InsecureSkipVerify ||
		!reopenedRules[0].UpstreamHTTP2 ||
		!reopenedRules[0].DNSSync ||
		len(reopenedRules[0].CustomRequestHeaders) != 1 ||
		reopenedRules[0].CustomRequestHeaders[0].Name != "X-Request-Uri" ||
		len(reopenedRules[0].CustomResponseHeaders) != 1 ||
		reopenedRules[0].CustomResponseHeaders[0].Name != "X-Proxy-Status" ||
		len(reopenedRules[0].ProtectionRuleIDs) != 1 ||
		reopenedRules[0].ProtectionRuleIDs[0] != 11 {
		t.Fatalf("reopened rules = %#v, %v", reopenedRules, err)
	}
	if _, err := reopened.UpdateRule(site.ID, rule.ID, RulePatch{
		CustomRequestHeaders:  pointerCustomHeaders([]CustomHeader{}),
		CustomResponseHeaders: pointerCustomHeaders([]CustomHeader{}),
	}); err != nil {
		t.Fatalf("UpdateRule(clear headers) error = %v", err)
	}
	cleared, err := reopened.ListRules(site.ID)
	if err != nil || len(cleared) != 1 || len(cleared[0].CustomRequestHeaders) != 0 || len(cleared[0].CustomResponseHeaders) != 0 {
		t.Fatalf("cleared custom headers = %#v, %v", cleared, err)
	}
	if err := reopened.DeleteRule(site.ID, rule.ID); err != nil {
		t.Fatalf("DeleteRule() error = %v", err)
	}
}

func TestRuleRewriteHostReplacesUpstreamHost(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(request.Host + "|" + request.Header.Get("X-Forwarded-Host")))
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "Host 重写",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain:   "www",
		Domains:     []string{"example.com"},
		Upstream:    backend.URL,
		RewriteHost: true,
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/", nil)
	request.Host = "www.example.com"
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	target, _ := url.Parse(backend.URL)
	want := target.Host + "|www.example.com"
	if response.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("response = %d %q, want %q", response.StatusCode, body, want)
	}
}

func TestRuleCanDisableXForwardedHeaders(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(
			request.Host + "|" +
				request.Header.Get("X-Forwarded-For") + "|" +
				request.Header.Get("X-Forwarded-Host") + "|" +
				request.Header.Get("X-Forwarded-Proto"),
		))
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "关闭 X-Forwarded",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain:  "off",
		Domains:    []string{"example.com"},
		Upstream:   backend.URL,
		XForwarded: pointerBool(false),
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/", nil)
	request.Host = "off.example.com"
	request.Header.Set("X-Forwarded-For", "203.0.113.10")
	request.Header.Set("X-Forwarded-Host", "spoofed.example.com")
	request.Header.Set("X-Forwarded-Proto", "https")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusOK || string(body) != "off.example.com|||" {
		t.Fatalf("response = %d %q", response.StatusCode, body)
	}
}

func TestRuleCanSkipUpstreamCertificateVerification(t *testing.T) {
	backend := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte("secure-backend"))
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "上游证书校验",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "strict",
		Domains:   []string{"example.com"},
		Upstream:  backend.URL,
	}); err != nil {
		t.Fatalf("CreateRule(strict) error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain:          "insecure",
		Domains:            []string{"example.com"},
		Upstream:           backend.URL,
		InsecureSkipVerify: true,
	}); err != nil {
		t.Fatalf("CreateRule(insecure) error = %v", err)
	}

	strictRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/", nil)
	strictRequest.Host = "strict.example.com"
	strictResponse, err := http.DefaultClient.Do(strictRequest)
	if err != nil {
		t.Fatalf("strict request error = %v", err)
	}
	strictResponse.Body.Close()
	if strictResponse.StatusCode != http.StatusBadGateway {
		t.Fatalf("默认证书校验状态 = %d, want 502", strictResponse.StatusCode)
	}

	insecureRequest, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/", nil)
	insecureRequest.Host = "insecure.example.com"
	insecureResponse, err := http.DefaultClient.Do(insecureRequest)
	if err != nil {
		t.Fatalf("insecure request error = %v", err)
	}
	body, _ := io.ReadAll(insecureResponse.Body)
	insecureResponse.Body.Close()
	if insecureResponse.StatusCode != http.StatusOK || string(body) != "secure-backend" {
		t.Fatalf("关闭证书校验响应 = %d %q", insecureResponse.StatusCode, body)
	}
}

func TestReverseProxyWebSocketUpgradeEcho(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != "/socket" ||
			!strings.EqualFold(strings.TrimSpace(request.Header.Get("Upgrade")), "websocket") ||
			!strings.Contains(strings.ToLower(request.Header.Get("Connection")), "upgrade") {
			http.Error(writer, "websocket upgrade required", http.StatusBadRequest)
			return
		}
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			http.Error(writer, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		connection, buffered, err := hijacker.Hijack()
		if err != nil {
			return
		}
		_, _ = fmt.Fprint(buffered, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = buffered.Flush()
		go func() {
			defer connection.Close()
			_, _ = io.Copy(connection, connection)
		}()
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "WebSocket",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "ws",
		Domains:   []string{"example.com"},
		Upstream:  backend.URL,
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	connection, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial reverse proxy error = %v", err)
	}
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = fmt.Fprintf(connection,
		"GET /socket HTTP/1.1\r\n"+
			"Host: ws.example.com\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
			"\r\n",
	)
	if err != nil {
		t.Fatalf("write handshake error = %v", err)
	}

	reader := bufio.NewReader(connection)
	statusLine, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read handshake status error = %v", err)
	}
	if !strings.Contains(statusLine, "101 Switching Protocols") {
		t.Fatalf("handshake status = %q", statusLine)
	}
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			t.Fatalf("read handshake header error = %v", err)
		}
		if line == "\r\n" {
			break
		}
	}

	payload := []byte("websocket-echo")
	if _, err := connection.Write(payload); err != nil {
		t.Fatalf("write payload error = %v", err)
	}
	echoed := make([]byte, len(payload))
	if _, err := io.ReadFull(reader, echoed); err != nil {
		t.Fatalf("read echoed payload error = %v", err)
	}
	if string(echoed) != string(payload) {
		t.Fatalf("echoed payload = %q", echoed)
	}
}

func TestPortConflictAndSiteRulesCannotBeOrphaned(t *testing.T) {
	blockedPort := freePort(t)
	manager, _ := startTestManager(t, openTestDatabase(t), func(port int) string {
		if port == blockedPort {
			return "流量转发“已有规则”"
		}
		return ""
	}, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "持久化站点",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}
	if owner := manager.PortOwner(port, 0); owner == "" {
		t.Fatal("PortOwner() returned empty")
	}
	sharedSite, err := manager.Create(SiteInput{
		Name:      "共享端口站点",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() shared port error = %v", err)
	}
	if owner := manager.PortOwner(port, 0); !strings.Contains(owner, "2 个站点") {
		t.Fatalf("PortOwner() shared port = %q", owner)
	}
	if _, err := manager.CreateRule(sharedSite.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8081",
	}); err == nil || !strings.Contains(err.Error(), "同时被") {
		t.Fatalf("CreateRule() shared port host conflict error = %v", err)
	}
	if _, err := manager.Create(SiteInput{
		Name:      "外部冲突站点",
		Listeners: []Listener{{Port: blockedPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "blocked.example.com"}},
	}); err == nil {
		t.Fatal("Create() external conflict error = nil")
	} else {
		var conflict *PortConflictError
		if !errors.As(err, &conflict) {
			t.Fatalf("Create() external conflict error = %T %v, want PortConflictError", err, err)
		}
	}
	updatedSite, err := manager.Update(site.ID, SitePatch{
		Domains: &[]DomainBinding{{Domain: "replacement.example.com"}},
	})
	if err != nil {
		t.Fatalf("Update() replacing domain used by rule error = %v", err)
	}
	if updatedSite.RuleCount != 1 || updatedSite.DomainRuleCounts["replacement.example.com"] != 1 {
		t.Fatalf("Update() cascaded site counts = %#v", updatedSite)
	}
	updatedRules, err := manager.ListRules(site.ID)
	if err != nil || len(updatedRules) != 1 ||
		len(updatedRules[0].Domains) != 1 ||
		updatedRules[0].Domains[0] != "replacement.example.com" {
		t.Fatalf("ListRules() after site domain replacement = %#v, %v", updatedRules, err)
	}
	if owner, used := manager.CertificateInUse(1); used || owner != "" {
		t.Fatalf("CertificateInUse() = %q, %v, want unused", owner, used)
	}
}

func TestSiteDomainRemovalCascadesToRuleScopes(t *testing.T) {
	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	site, err := manager.Create(SiteInput{
		Name:      "域名作用域同步",
		Listeners: []Listener{{Port: freePort(t), Protocol: ProtocolHTTP}},
		Domains: []DomainBinding{
			{Domain: "example.com"},
			{Domain: "shenx.com"},
			{Domain: "extra.com"},
		},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com", "shenx.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("CreateRule(selected scope) error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "*",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8081",
	}); err != nil {
		t.Fatalf("CreateRule(orphan scope) error = %v", err)
	}

	if _, err := manager.Update(site.ID, SitePatch{
		Domains: &[]DomainBinding{
			{Domain: "shenx.com"},
			{Domain: "extra.com"},
		},
	}); err != nil {
		t.Fatalf("Update() removing selected site domain error = %v", err)
	}
	rules, err := manager.ListRules(site.ID)
	if err != nil || len(rules) != 2 {
		t.Fatalf("ListRules() = %#v, %v", rules, err)
	}
	for _, rule := range rules {
		switch rule.Subdomain {
		case "www":
			if len(rule.Domains) != 1 || rule.Domains[0] != "shenx.com" {
				t.Fatalf("www domains after cascade = %#v", rule.Domains)
			}
		case "*":
			if len(rule.Domains) != 2 ||
				rule.Domains[0] != "shenx.com" ||
				rule.Domains[1] != "extra.com" {
				t.Fatalf("wildcard domains after orphan fallback = %#v", rule.Domains)
			}
		default:
			t.Fatalf("unexpected rule = %#v", rule)
		}
	}
}

func TestSiteAndRuleValidation(t *testing.T) {
	manager, _ := startTestManager(t, openTestDatabase(t), nil, newFakeProtectionProvider(1))

	if _, err := manager.Create(SiteInput{
		Name:      "空监听端口",
		Listeners: []Listener{},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	}); err == nil {
		t.Fatal("Create() empty listeners error = nil")
	}
	if _, err := manager.Create(SiteInput{
		Name:      "通配站点域名",
		Listeners: []Listener{{Port: freePort(t), Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "*.example.com"}},
	}); err == nil {
		t.Fatal("Create() wildcard site domain error = nil")
	}
	noCertHTTPS, err := manager.Create(SiteInput{
		Name:      "HTTPS 站点允许无证书域名",
		Listeners: []Listener{{Port: freePort(t), Protocol: ProtocolHTTPS}},
		Domains:   []DomainBinding{{Domain: "example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() HTTPS site without certificate error = %v", err)
	}
	if _, err := manager.CreateRule(noCertHTTPS.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("CreateRule() HTTPS-only no certificate error = %v", err)
	}

	site := createTestSite(t, manager, DomainBinding{Domain: "example.com", CertificateID: 1})
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "127.0.0.1:8080",
	}); err == nil {
		t.Fatal("CreateRule() invalid upstream error = nil")
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www.example.com",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err == nil || !strings.Contains(err.Error(), "只填写前缀") {
		t.Fatalf("CreateRule() full host subdomain error = %v", err)
	}
	defaultDomainRule, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "api",
		Upstream:  "http://127.0.0.1:8080",
	})
	if err != nil {
		t.Fatalf("CreateRule() with omitted domains error = %v", err)
	}
	if len(defaultDomainRule.Domains) != 1 || defaultDomainRule.Domains[0] != "example.com" {
		t.Fatalf("CreateRule() default domains = %#v", defaultDomainRule.Domains)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"other.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err == nil || !strings.Contains(err.Error(), "不在站点支持") {
		t.Fatalf("CreateRule() unknown domain error = %v", err)
	}

	httpsSite, err := manager.Create(SiteInput{
		Name: "HTTPS 证书校验",
		Listeners: []Listener{
			{Port: freePort(t), Protocol: ProtocolHTTPS},
		},
		Domains: []DomainBinding{{Domain: "example.com", CertificateID: 3}},
	})
	if err != nil {
		t.Fatalf("Create HTTPS site error = %v", err)
	}
	if _, err := manager.CreateRule(httpsSite.ID, RuleInput{
		Subdomain: "*",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("wildcard certificate rule error = %v", err)
	}
	if _, err := manager.CreateRule(httpsSite.ID, RuleInput{
		Subdomain: "@",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("CreateRule() with non-covering certificate error = %v", err)
	}

	duplicateSite := createTestSite(t, manager, DomainBinding{Domain: "example.com"})
	if _, err := manager.CreateRule(duplicateSite.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8080",
	}); err != nil {
		t.Fatalf("CreateRule(first) error = %v", err)
	}
	if _, err := manager.CreateRule(duplicateSite.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"example.com"},
		Upstream:  "http://127.0.0.1:8081",
	}); err == nil || !strings.Contains(err.Error(), "同时被") {
		t.Fatalf("CreateRule(duplicate host) error = %v", err)
	}
}

func TestUpstreamTransportReusesIdleConnections(t *testing.T) {
	const waveSize = 160

	type waveGate struct {
		arrived atomic.Int32
		release chan struct{}
		once    sync.Once
	}
	gates := []*waveGate{
		{release: make(chan struct{})},
		{release: make(chan struct{})},
	}
	var accepted atomic.Int64
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		gate := gates[0]
		if request.Header.Get("X-Test-Wave") == "2" {
			gate = gates[1]
		}
		if gate.arrived.Add(1) == waveSize {
			gate.once.Do(func() { close(gate.release) })
		}
		select {
		case <-gate.release:
		case <-time.After(5 * time.Second):
		}
		_, _ = writer.Write([]byte("ok"))
	}))
	upstream.Config.ConnState = func(connection net.Conn, state http.ConnState) {
		if state == http.StateNew {
			accepted.Add(1)
		}
	}
	upstream.Start()
	defer upstream.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	if manager.transport.MaxIdleConns != upstreamMaxIdleConns || manager.transport.MaxIdleConnsPerHost != upstreamMaxIdleConnsPerHost {
		t.Fatalf("upstream transport idle limits = %d/%d, want %d/%d", manager.transport.MaxIdleConns, manager.transport.MaxIdleConnsPerHost, upstreamMaxIdleConns, upstreamMaxIdleConnsPerHost)
	}
	proxyPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "连接池测试",
		Listeners: []Listener{{Port: proxyPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "pool.example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "@",
		Domains:   []string{"pool.example.com"},
		Upstream:  upstream.URL,
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	clientTransport := &http.Transport{
		MaxIdleConns:        512,
		MaxIdleConnsPerHost: 512,
		IdleConnTimeout:     90 * time.Second,
		DisableCompression:  true,
	}
	defer clientTransport.CloseIdleConnections()
	client := &http.Client{Transport: clientTransport, Timeout: 10 * time.Second}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d/", proxyPort)
	runWave := func(wave int) {
		var waitGroup sync.WaitGroup
		errorsChannel := make(chan error, waveSize)
		for index := 0; index < waveSize; index++ {
			waitGroup.Add(1)
			go func() {
				defer waitGroup.Done()
				request, requestErr := http.NewRequest(http.MethodGet, proxyURL, nil)
				if requestErr != nil {
					errorsChannel <- requestErr
					return
				}
				request.Host = "pool.example.com"
				request.Header.Set("X-Test-Wave", strconv.Itoa(wave))
				response, requestErr := client.Do(request)
				if requestErr != nil {
					errorsChannel <- requestErr
					return
				}
				body, readErr := io.ReadAll(response.Body)
				closeErr := response.Body.Close()
				if readErr != nil || closeErr != nil || response.StatusCode != http.StatusOK || string(body) != "ok" {
					errorsChannel <- fmt.Errorf("wave %d response status=%d body=%q read=%v close=%v", wave, response.StatusCode, body, readErr, closeErr)
				}
			}()
		}
		waitGroup.Wait()
		close(errorsChannel)
		for requestErr := range errorsChannel {
			t.Fatalf("wave %d error = %v", wave, requestErr)
		}
	}

	runWave(1)
	firstAccepted := accepted.Load()
	if firstAccepted != waveSize {
		t.Fatalf("first wave upstream connections = %d, want %d", firstAccepted, waveSize)
	}
	time.Sleep(100 * time.Millisecond)
	runWave(2)
	secondAccepted := accepted.Load()
	if secondAccepted != firstAccepted {
		t.Fatalf("second wave opened %d new upstream connections (total %d), want reuse of %d idle connections", secondAccepted-firstAccepted, secondAccepted, firstAccepted)
	}
}

func TestReverseProxyUpstreamTransportSelectionAndBufferPool(t *testing.T) {
	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	if manager.transport.ForceAttemptHTTP2 || manager.transport.TLSNextProto == nil {
		t.Fatalf("default upstream transport HTTP/2 disabled = %v, TLSNextProto = %#v", manager.transport.ForceAttemptHTTP2, manager.transport.TLSNextProto)
	}
	if !manager.transportHTTP2.ForceAttemptHTTP2 || manager.transportHTTP2.TLSNextProto != nil {
		t.Fatalf("HTTP/2 upstream transport ForceAttemptHTTP2 = %v, TLSNextProto = %#v", manager.transportHTTP2.ForceAttemptHTTP2, manager.transportHTTP2.TLSNextProto)
	}
	if manager.transport.MaxIdleConns != upstreamMaxIdleConns || manager.transportHTTP2.MaxIdleConnsPerHost != upstreamMaxIdleConnsPerHost {
		t.Fatalf("upstream transport idle limits = %d/%d, want %d/%d", manager.transport.MaxIdleConns, manager.transportHTTP2.MaxIdleConnsPerHost, upstreamMaxIdleConns, upstreamMaxIdleConnsPerHost)
	}

	buffer := upstreamProxyBuffers.Get()
	if len(buffer) != proxyCopyBufferSize {
		t.Fatalf("upstream buffer length = %d, want %d", len(buffer), proxyCopyBufferSize)
	}
	upstreamProxyBuffers.Put(buffer)

	site := Site{ID: 1, Name: "连接池测试", Domains: []DomainBinding{{Domain: "pool.example.com"}}}
	plainRule := ProxyRule{ID: 1, Subdomain: "@", Upstream: "http://127.0.0.1:8080"}
	plainProxy, err := manager.newReverseProxy(site, plainRule)
	if err != nil {
		t.Fatalf("newReverseProxy(plain) error = %v", err)
	}
	if plainProxy.BufferPool != upstreamProxyBuffers || plainProxy.Transport != manager.transport {
		t.Fatalf("plain proxy BufferPool = %#v, Transport = %#v", plainProxy.BufferPool, plainProxy.Transport)
	}

	http2Rule := plainRule
	http2Rule.UpstreamHTTP2 = true
	http2Proxy, err := manager.newReverseProxy(site, http2Rule)
	if err != nil {
		t.Fatalf("newReverseProxy(http2) error = %v", err)
	}
	if http2Proxy.Transport != manager.transportHTTP2 {
		t.Fatalf("HTTP/2 proxy Transport = %#v, want HTTP/2 transport", http2Proxy.Transport)
	}

	insecurePlainRule := plainRule
	insecurePlainRule.InsecureSkipVerify = true
	insecurePlainProxy, err := manager.newReverseProxy(site, insecurePlainRule)
	if err != nil {
		t.Fatalf("newReverseProxy(insecure plain) error = %v", err)
	}
	insecurePlainTransport, ok := insecurePlainProxy.Transport.(*http.Transport)
	if !ok || insecurePlainTransport == manager.transport || insecurePlainTransport.TLSClientConfig == nil || !insecurePlainTransport.TLSClientConfig.InsecureSkipVerify || insecurePlainTransport.ForceAttemptHTTP2 || insecurePlainTransport.TLSNextProto == nil {
		t.Fatalf("insecure plain transport = %#v", insecurePlainProxy.Transport)
	}

	insecureHTTP2Rule := http2Rule
	insecureHTTP2Rule.InsecureSkipVerify = true
	insecureHTTP2Proxy, err := manager.newReverseProxy(site, insecureHTTP2Rule)
	if err != nil {
		t.Fatalf("newReverseProxy(insecure http2) error = %v", err)
	}
	insecureHTTP2Transport, ok := insecureHTTP2Proxy.Transport.(*http.Transport)
	if !ok || insecureHTTP2Transport == manager.transportHTTP2 || insecureHTTP2Transport.TLSClientConfig == nil || !insecureHTTP2Transport.TLSClientConfig.InsecureSkipVerify || !insecureHTTP2Transport.ForceAttemptHTTP2 || insecureHTTP2Transport.TLSNextProto != nil {
		t.Fatalf("insecure HTTP/2 transport = %#v", insecureHTTP2Proxy.Transport)
	}
}

func TestReverseProxyUpstreamHTTP2Negotiation(t *testing.T) {
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(request.Proto))
	}))
	backend.EnableHTTP2 = true
	backend.StartTLS()
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	proxyPort := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "上游协议测试",
		Listeners: []Listener{{Port: proxyPort, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "protocol.example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain:          "h1",
		Domains:            []string{"protocol.example.com"},
		Upstream:           backend.URL,
		InsecureSkipVerify: true,
	}); err != nil {
		t.Fatalf("CreateRule(h1) error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain:          "h2",
		Domains:            []string{"protocol.example.com"},
		Upstream:           backend.URL,
		InsecureSkipVerify: true,
		UpstreamHTTP2:      true,
	}); err != nil {
		t.Fatalf("CreateRule(h2) error = %v", err)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, testCase := range []struct {
		host string
		want string
	}{
		{host: "h1.protocol.example.com", want: "HTTP/1.1"},
		{host: "h2.protocol.example.com", want: "HTTP/2.0"},
	} {
		request, err := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", proxyPort), nil)
		if err != nil {
			t.Fatalf("NewRequest(%s) error = %v", testCase.host, err)
		}
		request.Host = testCase.host
		response, err := client.Do(request)
		if err != nil {
			t.Fatalf("Do(%s) error = %v", testCase.host, err)
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil || closeErr != nil {
			t.Fatalf("read response(%s) read=%v close=%v", testCase.host, readErr, closeErr)
		}
		if response.StatusCode != http.StatusOK || string(body) != testCase.want {
			t.Fatalf("upstream protocol(%s) = %d %q, want %q", testCase.host, response.StatusCode, body, testCase.want)
		}
	}
}

func pointerString(value string) *string { return &value }

func pointerBool(value bool) *bool { return &value }

func pointerStrings(value []string) *[]string { return &value }

func pointerCustomHeaders(value []CustomHeader) *[]CustomHeader { return &value }

func itoa(value int) string {
	return strconv.Itoa(value)
}

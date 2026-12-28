package reverseproxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNormalizeCustomHeaders(t *testing.T) {
	requestHeaders, err := normalizeCustomHeaders([]CustomHeader{
		{Name: " x-request-id ", Value: " $request_uri "},
		{Name: "x-literal", Value: `price \$status`},
	}, headerPhaseRequest)
	if err != nil {
		t.Fatalf("normalizeCustomHeaders(request) error = %v", err)
	}
	if len(requestHeaders) != 2 ||
		requestHeaders[0].Name != "X-Request-Id" ||
		requestHeaders[0].Value != "$request_uri" ||
		requestHeaders[1].Name != "X-Literal" ||
		requestHeaders[1].Value != `price \$status` {
		t.Fatalf("normalized request headers = %#v", requestHeaders)
	}

	responseHeaders, err := normalizeCustomHeaders([]CustomHeader{
		{Name: "x-proxy-status", Value: "$status"},
		{Name: "x-upstream-token", Value: "$upstream_http_x_token"},
	}, headerPhaseResponse)
	if err != nil {
		t.Fatalf("normalizeCustomHeaders(response) error = %v", err)
	}
	if len(responseHeaders) != 2 ||
		responseHeaders[0].Name != "X-Proxy-Status" ||
		responseHeaders[1].Name != "X-Upstream-Token" {
		t.Fatalf("normalized response headers = %#v", responseHeaders)
	}
}

func TestNormalizeCustomHeadersRejectsInvalidConfig(t *testing.T) {
	tests := []struct {
		name    string
		phase   headerPhase
		headers []CustomHeader
		want    string
	}{
		{
			name:    "缺少名称",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: " ", Value: "value"}},
			want:    "缺少名称",
		},
		{
			name:    "名称非法",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: "X Bad", Value: "value"}},
			want:    "名称格式不正确",
		},
		{
			name:    "重复名称",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: "X-Test", Value: "1"}, {Name: "x-test", Value: "2"}},
			want:    "重复",
		},
		{
			name:    "请求 Host 禁用",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: "Host", Value: "example.com"}},
			want:    "HOST重写",
		},
		{
			name:    "响应 Connection 禁用",
			phase:   headerPhaseResponse,
			headers: []CustomHeader{{Name: "Connection", Value: "close"}},
			want:    "受保护",
		},
		{
			name:    "值包含换行",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: "X-Test", Value: "a\r\nb"}},
			want:    "非法字符",
		},
		{
			name:    "未知变量",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: "X-Test", Value: "$unknown"}},
			want:    "不支持变量",
		},
		{
			name:    "响应变量用于请求",
			phase:   headerPhaseRequest,
			headers: []CustomHeader{{Name: "X-Test", Value: "$status"}},
			want:    "只能在自定义响应头中使用",
		},
		{
			name:    "动态 Header 变量缺少名称",
			phase:   headerPhaseResponse,
			headers: []CustomHeader{{Name: "X-Test", Value: "$http_"}},
			want:    "不支持变量",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := normalizeCustomHeaders(test.headers, test.phase)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("normalizeCustomHeaders() error = %v, want contains %q", err, test.want)
			}
		})
	}
}

func TestRuleCustomRequestAndResponseHeadersExpandNginxVariables(t *testing.T) {
	capturedHeaders := make(chan http.Header, 1)
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		capturedHeaders <- request.Header.Clone()
		writer.Header().Set("X-Upstream-Token", "upstream-token")
		writer.Header().Set("X-Replaced", "upstream")
		writer.WriteHeader(http.StatusCreated)
		_, _ = writer.Write([]byte("ok"))
	}))
	defer backend.Close()
	backendURL, _ := url.Parse(backend.URL)

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "自定义 Header",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "headers.example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"headers.example.com"},
		Upstream:  backend.URL,
		CustomRequestHeaders: []CustomHeader{
			{Name: "X-Request-Vars", Value: "$scheme|$host|$http_host|$request_method|$request_uri|$uri|$args|$is_args|$http_x_client|$arg_q|$cookie_session|$remote_addr|$remote_port"},
			{Name: "X-Forwarded-For", Value: "$proxy_add_x_forwarded_for"},
			{Name: "X-Client", Value: "$http_x_client-updated"},
			{Name: "X-Literal", Value: `price \$host`},
		},
		CustomResponseHeaders: []CustomHeader{
			{Name: "X-Status", Value: "$status"},
			{Name: "X-Chained", Value: "$sent_http_x_status"},
			{Name: "X-Upstream", Value: "$upstream_status|$upstream_addr|$upstream_http_x_upstream_token|$upstream_response_time"},
			{Name: "X-Sent", Value: "$sent_http_x_upstream_token"},
			{Name: "X-Response-Vars", Value: "$host|$scheme|$request_uri|$arg_q|$http_x_client|$remote_addr|$request_time"},
			{Name: "X-Literal-Status", Value: `\$status`},
			{Name: "X-Replaced", Value: "custom"},
		},
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/headers?q=hello", nil)
	request.Host = "www.headers.example.com"
	request.Header.Set("X-Client", "client-value")
	request.Header.Set("Cookie", "session=abc")
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusCreated || string(body) != "ok" {
		t.Fatalf("response = %d %q", response.StatusCode, body)
	}

	backendHeaders := <-capturedHeaders
	requestParts := strings.Split(backendHeaders.Get("X-Request-Vars"), "|")
	if len(requestParts) != 13 ||
		requestParts[0] != ProtocolHTTP ||
		requestParts[1] != "www.headers.example.com" ||
		requestParts[2] != "www.headers.example.com" ||
		requestParts[3] != http.MethodGet ||
		requestParts[4] != "/headers?q=hello" ||
		requestParts[5] != "/headers" ||
		requestParts[6] != "q=hello" ||
		requestParts[7] != "?" ||
		requestParts[8] != "client-value" ||
		requestParts[9] != "hello" ||
		requestParts[10] != "abc" ||
		requestParts[11] != "127.0.0.1" ||
		requestParts[12] == "" {
		t.Fatalf("request variable header = %q (%#v)", backendHeaders.Get("X-Request-Vars"), requestParts)
	}
	if _, err := strconv.Atoi(requestParts[12]); err != nil {
		t.Fatalf("remote_port = %q, error = %v", requestParts[12], err)
	}
	if got := backendHeaders.Get("X-Forwarded-For"); got != "203.0.113.9, 127.0.0.1" {
		t.Fatalf("X-Forwarded-For = %q", got)
	}
	if got := backendHeaders.Get("X-Client"); got != "client-value-updated" {
		t.Fatalf("X-Client = %q", got)
	}
	if got := backendHeaders.Get("X-Literal"); got != "price $host" {
		t.Fatalf("X-Literal = %q", got)
	}

	if got := response.Header.Get("X-Status"); got != "201" {
		t.Fatalf("X-Status = %q", got)
	}
	if got := response.Header.Get("X-Chained"); got != "201" {
		t.Fatalf("X-Chained = %q", got)
	}
	upstreamParts := strings.Split(response.Header.Get("X-Upstream"), "|")
	if len(upstreamParts) != 4 ||
		upstreamParts[0] != "201" ||
		upstreamParts[1] != backendURL.Host ||
		upstreamParts[2] != "upstream-token" ||
		upstreamParts[3] == "" {
		t.Fatalf("X-Upstream = %q (%#v)", response.Header.Get("X-Upstream"), upstreamParts)
	}
	if _, err := strconv.ParseFloat(upstreamParts[3], 64); err != nil {
		t.Fatalf("upstream_response_time = %q, error = %v", upstreamParts[3], err)
	}
	if got := response.Header.Get("X-Sent"); got != "upstream-token" {
		t.Fatalf("X-Sent = %q", got)
	}
	responseParts := strings.Split(response.Header.Get("X-Response-Vars"), "|")
	if len(responseParts) != 7 ||
		responseParts[0] != "www.headers.example.com" ||
		responseParts[1] != ProtocolHTTP ||
		responseParts[2] != "/headers?q=hello" ||
		responseParts[3] != "hello" ||
		responseParts[4] != "client-value" ||
		responseParts[5] != "127.0.0.1" ||
		responseParts[6] == "" {
		t.Fatalf("X-Response-Vars = %q (%#v)", response.Header.Get("X-Response-Vars"), responseParts)
	}
	if _, err := strconv.ParseFloat(responseParts[6], 64); err != nil {
		t.Fatalf("request_time = %q, error = %v", responseParts[6], err)
	}
	if got := response.Header.Get("X-Literal-Status"); got != "$status" {
		t.Fatalf("X-Literal-Status = %q", got)
	}
	if got := response.Header.Get("X-Replaced"); got != "custom" {
		t.Fatalf("X-Replaced = %q", got)
	}
}

func TestCustomResponseHeadersApplyToBlockedRuleResponse(t *testing.T) {
	protection := newFakeProtectionProvider(1)
	protection.allow = false
	manager, _ := startTestManager(t, openTestDatabase(t), nil, protection)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:              "本地响应 Header",
		Listeners:         []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:           []DomainBinding{{Domain: "blocked.example.com"}},
		ProtectionRuleIDs: []int{1},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"blocked.example.com"},
		Upstream:  "http://127.0.0.1:8080",
		CustomResponseHeaders: []CustomHeader{
			{Name: "X-Proxy-Status", Value: "$status"},
			{Name: "X-Upstream-Attempted", Value: "$upstream_addr|$upstream_status"},
		},
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/", nil)
	request.Host = "www.blocked.example.com"
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", response.StatusCode)
	}
	if got := response.Header.Get("X-Proxy-Status"); got != "403" {
		t.Fatalf("X-Proxy-Status = %q", got)
	}
	if got := response.Header.Get("X-Upstream-Attempted"); got != "|" {
		t.Fatalf("X-Upstream-Attempted = %q", got)
	}
}

func TestResponseStateMeasuresUpstreamResponseTimeSeparately(t *testing.T) {
	requestStartedAt := time.Now().Add(-10 * time.Second)
	state := newReverseProxyResponseState(requestStartedAt, nil)
	state.markUpstreamStart()
	state.recordUpstream("upstream.example:80", &http.Response{
		StatusCode: http.StatusOK,
		Header:     make(http.Header),
	})
	snapshot := state.snapshot()
	if snapshot.responseTime < 0 || snapshot.responseTime >= time.Second {
		t.Fatalf("upstream responseTime = %s, want only upstream duration", snapshot.responseTime)
	}
}

func TestCustomResponseHeadersApplyAfterUpgradeFailure(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		hijacker, ok := writer.(http.Hijacker)
		if !ok {
			writer.WriteHeader(http.StatusInternalServerError)
			return
		}
		connection, buffered, err := hijacker.Hijack()
		if err != nil {
			return
		}
		_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = buffered.Flush()
		_ = connection.Close()
	}))
	defer backend.Close()

	manager, _ := startTestManager(t, openTestDatabase(t), nil, nil)
	port := freePort(t)
	site, err := manager.Create(SiteInput{
		Name:      "升级失败响应头",
		Listeners: []Listener{{Port: port, Protocol: ProtocolHTTP}},
		Domains:   []DomainBinding{{Domain: "upgrade.example.com"}},
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, err := manager.CreateRule(site.ID, RuleInput{
		Subdomain: "www",
		Domains:   []string{"upgrade.example.com"},
		Upstream:  backend.URL,
		CustomResponseHeaders: []CustomHeader{
			{Name: "X-Proxy-Status", Value: "$status"},
			{Name: "X-Upstream-Status", Value: "$upstream_status"},
		},
	}); err != nil {
		t.Fatalf("CreateRule() error = %v", err)
	}

	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+itoa(port)+"/", nil)
	request.Host = "www.upgrade.example.com"
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", response.StatusCode)
	}
	if got := response.Header.Get("X-Proxy-Status"); got != "502" {
		t.Fatalf("X-Proxy-Status = %q", got)
	}
	if got := response.Header.Get("X-Upstream-Status"); got != "101" {
		t.Fatalf("X-Upstream-Status = %q", got)
	}
}

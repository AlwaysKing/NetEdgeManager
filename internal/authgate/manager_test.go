package authgate

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"netedgemanager/internal/forward"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (function roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return function(request)
}

func openAuthTestManager(t *testing.T) *Manager {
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
	manager, err := NewManager(database, nil)
	if err != nil {
		t.Fatalf("NewManager() error = %v", err)
	}
	return manager
}

func startTestChallenge(t *testing.T, manager *Manager) (string, string) {
	return startChallengeWithAuthConfig(
		t,
		manager,
		7,
		"访问认证",
		forward.ProtectionAuthConfig{},
	)
}

func startChallengeWithAuthConfig(
	t *testing.T,
	manager *Manager,
	authRuleID int,
	authRuleName string,
	authConfig forward.ProtectionAuthConfig,
) (string, string) {
	t.Helper()
	originalURL := "https://www.a.com/private/path?q=1"
	challengeURL, err := manager.CreateChallenge(
		8443,
		"https",
		"www.a.com:8443",
		originalURL,
		authRuleID,
		authRuleName,
		authConfig,
	)
	if err != nil {
		t.Fatalf("CreateChallenge() error = %v", err)
	}
	parsed, err := url.Parse(challengeURL)
	if err != nil {
		t.Fatalf("url.Parse() error = %v", err)
	}
	id := strings.TrimPrefix(parsed.Path, challengePathPrefix)
	return challengeURL, id
}

func postChallenge(
	t *testing.T,
	manager *Manager,
	challengeURL string,
	payload map[string]any,
) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, challengeURL, bytes.NewReader(body))
	recorder := httptest.NewRecorder()
	if _, _, _, handled := manager.ServeChallenge(recorder, request, 8443, "https"); !handled {
		t.Fatalf("POST challenge %#v 未命中", payload)
	}
	return recorder
}

func TestPasswordUserAuthenticationAndTokenRevocation(t *testing.T) {
	manager := openAuthTestManager(t)
	ttl := 3600
	user, err := manager.CreateUser(UserInput{
		Username: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	if _, err := manager.CreateUser(UserInput{
		Username: "ALICE",
	}); err == nil {
		t.Fatal("大小写不同的重复用户名应被拒绝")
	}

	challengeURL, challengeID := startTestChallenge(t, manager)
	unconfiguredLookup := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "lookup",
		"username": "alice",
	})
	if unconfiguredLookup.Code != http.StatusOK ||
		!strings.Contains(unconfiguredLookup.Body.String(), `"methods":["password"]`) {
		t.Fatalf("未配置用户 lookup = %d %q", unconfiguredLookup.Code, unconfiguredLookup.Body.String())
	}
	passwordEnabled := true
	password := "test-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
		TokenTTLSeconds: &ttl,
	}); err != nil {
		t.Fatalf("配置密码用户 error = %v", err)
	}
	getRequest := httptest.NewRequest(http.MethodGet, challengeURL, nil)
	getRecorder := httptest.NewRecorder()
	authRuleID, authRuleName, originalURL, handled := manager.ServeChallenge(getRecorder, getRequest, 8443, "https")
	if !handled {
		t.Fatal("GET challenge 未命中")
	}
	if authRuleID != 7 || authRuleName != "访问认证" || originalURL != "https://www.a.com/private/path?q=1" {
		t.Fatalf("challenge 元数据 = %d %q %q", authRuleID, authRuleName, originalURL)
	}
	if getRecorder.Code != http.StatusOK ||
		!strings.Contains(getRecorder.Body.String(), "用户名") ||
		!strings.Contains(getRecorder.Body.String(), "密码") {
		t.Fatalf("GET challenge status=%d body=%q", getRecorder.Code, getRecorder.Body.String())
	}

	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "lookup",
		"username": "missing",
	}); recorder.Code != http.StatusOK ||
		!strings.Contains(recorder.Body.String(), `"methods":["password"]`) {
		t.Fatalf("不存在用户 lookup = %d %q", recorder.Code, recorder.Body.String())
	}
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "missing",
		"password": "test-password",
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("不存在用户最终验证状态 = %d", recorder.Code)
	}
	lookupRecorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "lookup",
		"username": "alice",
	})
	var lookup struct {
		Username string   `json:"username"`
		Methods  []string `json:"methods"`
	}
	if lookupRecorder.Code != http.StatusOK || json.Unmarshal(lookupRecorder.Body.Bytes(), &lookup) != nil ||
		lookup.Username != "alice" ||
		len(lookup.Methods) != 1 ||
		lookup.Methods[0] != MethodPassword {
		t.Fatalf("lookup = %d %q", lookupRecorder.Code, lookupRecorder.Body.String())
	}
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": "wrong-password",
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("错误密码状态 = %d", recorder.Code)
	}
	successRecorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": "test-password",
	})
	if successRecorder.Code != http.StatusOK {
		t.Fatalf("密码验证状态=%d body=%q", successRecorder.Code, successRecorder.Body.String())
	}
	var result struct {
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.Unmarshal(successRecorder.Body.Bytes(), &result); err != nil {
		t.Fatalf("解析验证响应: %v", err)
	}
	if result.RedirectURL != "https://www.a.com/private/path?q=1" {
		t.Fatalf("redirect_url = %q", result.RedirectURL)
	}
	cookies := successRecorder.Result().Cookies()
	if len(cookies) != 1 {
		t.Fatalf("Set-Cookie 数量 = %d", len(cookies))
	}
	cookie := cookies[0]
	if cookie.Name != CookieName || cookie.Domain != "a.com" ||
		!cookie.HttpOnly || !cookie.Secure || cookie.MaxAge != ttl {
		t.Fatalf("认证 Cookie = %#v", cookie)
	}

	authorizedRequest := httptest.NewRequest(http.MethodGet, result.RedirectURL, nil)
	authorizedRequest.AddCookie(cookie)
	if !manager.ValidRequest(authorizedRequest) {
		t.Fatal("Cookie Token 应有效")
	}
	headerRequest := httptest.NewRequest(http.MethodGet, result.RedirectURL, nil)
	headerRequest.Header.Set(HeaderName, cookie.Value)
	headerRequest.Header.Set("Authorization", "Bearer "+cookie.Value)
	headerRequest.Header.Set("Cookie", "business=keep; "+CookieName+"="+cookie.Value)
	if !manager.ValidRequest(headerRequest) {
		t.Fatal("Header Token 应有效")
	}
	manager.StripRequestCredentials(headerRequest)
	if headerRequest.Header.Get(HeaderName) != "" ||
		headerRequest.Header.Get("Authorization") != "" ||
		headerRequest.Header.Get("Cookie") != "business=keep" {
		t.Fatalf("清理后的认证凭据 = %#v", headerRequest.Header)
	}
	if _, replay := manager.challenges[challengeID]; replay {
		t.Fatal("成功后 challenge 应立即删除")
	}

	newPassword := "next-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{Password: &newPassword}); err != nil {
		t.Fatalf("UpdateUser() error = %v", err)
	}
	rotatedRequest := httptest.NewRequest(http.MethodGet, result.RedirectURL, nil)
	rotatedRequest.AddCookie(cookie)
	if manager.ValidRequest(rotatedRequest) {
		t.Fatal("修改密码后旧 Token 应失效")
	}
}

func TestPasswordFailuresAutoBlacklist(t *testing.T) {
	manager := openAuthTestManager(t)
	blacklist := forward.NewManager(nil)
	t.Cleanup(func() {
		if err := blacklist.Close(); err != nil {
			t.Errorf("blacklist.Close() error = %v", err)
		}
	})
	manager.SetProtectionBlacklistProvider(blacklist)

	user, err := manager.CreateUser(UserInput{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	password := "correct-password"
	passwordEnabled := true
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
	}); err != nil {
		t.Fatal(err)
	}
	challengeURL, challengeID := startChallengeWithAuthConfig(
		t,
		manager,
		9,
		"认证防护",
		forward.ProtectionAuthConfig{
			FailureWindowSeconds: 300,
			MaxFailures:          2,
			AutoBlacklist:        &forward.AutoBlacklistConfig{Enabled: true, DurationSeconds: 3600},
		},
	)

	for attempt := 0; attempt < 2; attempt++ {
		recorder := postChallenge(t, manager, challengeURL, map[string]any{
			"action":   "password",
			"username": "alice",
			"password": "wrong-password",
		})
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次失败状态 = %d", attempt+1, recorder.Code)
		}
	}
	entries := blacklist.Blacklist()
	if len(entries) != 1 ||
		entries[0].IP != "192.0.2.1" ||
		entries[0].RuleID != 9 ||
		entries[0].RuleName != "认证防护" ||
		entries[0].DurationSeconds != 3600 {
		t.Fatalf("认证失败自动黑名单 = %#v", entries)
	}
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": password,
	}); recorder.Code != http.StatusUnauthorized ||
		!strings.Contains(recorder.Body.String(), `"error":"认证失败"`) {
		t.Fatalf("黑名单生效状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	directRecorder := httptest.NewRecorder()
	manager.handlePassword(
		directRecorder,
		httptest.NewRequest(http.MethodPost, challengeURL, nil),
		challengeID,
		8443,
		"https",
		"www.a.com:8443",
		"alice",
		password,
		"192.0.2.1",
	)
	if directRecorder.Code != http.StatusUnauthorized ||
		strings.TrimSpace(directRecorder.Body.String()) != `{"error":"认证失败"}` {
		t.Fatalf("黑名单后直接进入认证处理器的响应 = %d %q", directRecorder.Code, directRecorder.Body.String())
	}
	if !blacklist.RemoveBlacklistEntry(9, "192.0.2.1") {
		t.Fatal("未能手动解除认证失败黑名单")
	}
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": password,
	}); recorder.Code != http.StatusOK {
		t.Fatalf("解除黑名单后认证状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestAuthWithoutRateLimitAllowsUnlimitedFailuresAndIgnoresBlacklist(t *testing.T) {
	manager := openAuthTestManager(t)
	blacklist := forward.NewManager(nil)
	t.Cleanup(func() {
		if err := blacklist.Close(); err != nil {
			t.Errorf("blacklist.Close() error = %v", err)
		}
	})
	manager.SetProtectionBlacklistProvider(blacklist)

	user, err := manager.CreateUser(UserInput{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	passwordEnabled := true
	password := "correct-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
	}); err != nil {
		t.Fatal(err)
	}
	if !blacklist.AddAutomaticBlacklistEntry(9, "认证防护", "192.0.2.1", 3600, time.Now()) {
		t.Fatal("创建测试黑名单失败")
	}
	challengeURL, _ := startChallengeWithAuthConfig(
		t,
		manager,
		9,
		"认证防护",
		forward.ProtectionAuthConfig{},
	)
	for attempt := 0; attempt < 8; attempt++ {
		recorder := postChallenge(t, manager, challengeURL, map[string]any{
			"action":   "password",
			"username": "alice",
			"password": "wrong-password",
		})
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("未开启限流第 %d 次失败状态 = %d", attempt+1, recorder.Code)
		}
	}
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": password,
	}); recorder.Code != http.StatusOK {
		t.Fatalf("未开启限流后正确认证状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestAuthRateLimitReturnsGenericFailureWithoutBlacklist(t *testing.T) {
	manager := openAuthTestManager(t)
	blacklist := forward.NewManager(nil)
	t.Cleanup(func() {
		if err := blacklist.Close(); err != nil {
			t.Errorf("blacklist.Close() error = %v", err)
		}
	})
	manager.SetProtectionBlacklistProvider(blacklist)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return current }

	user, err := manager.CreateUser(UserInput{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	passwordEnabled := true
	password := "correct-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
	}); err != nil {
		t.Fatal(err)
	}
	challengeURL, challengeID := startChallengeWithAuthConfig(
		t,
		manager,
		10,
		"认证限流",
		forward.ProtectionAuthConfig{
			FailureWindowSeconds: 60,
			MaxFailures:          2,
		},
	)
	for attempt := 0; attempt < 2; attempt++ {
		recorder := postChallenge(t, manager, challengeURL, map[string]any{
			"action":   "password",
			"username": "alice",
			"password": "wrong-password",
		})
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次认证失败状态 = %d", attempt+1, recorder.Code)
		}
	}
	current = current.Add(2 * time.Second)
	blocked := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": password,
	})
	if blocked.Code != http.StatusUnauthorized ||
		strings.TrimSpace(blocked.Body.String()) != `{"error":"认证失败"}` {
		t.Fatalf("超限后的统一失败响应 = %d %q", blocked.Code, blocked.Body.String())
	}
	directRecorder := httptest.NewRecorder()
	manager.handlePassword(
		directRecorder,
		httptest.NewRequest(http.MethodPost, challengeURL, nil),
		challengeID,
		8443,
		"https",
		"www.a.com:8443",
		"alice",
		password,
		"192.0.2.1",
	)
	if directRecorder.Code != http.StatusUnauthorized ||
		strings.TrimSpace(directRecorder.Body.String()) != `{"error":"认证失败"}` {
		t.Fatalf("限流后直接进入认证处理器的响应 = %d %q", directRecorder.Code, directRecorder.Body.String())
	}
	if entries := blacklist.Blacklist(); len(entries) != 0 {
		t.Fatalf("未开启自动拉黑时不应创建黑名单 = %#v", entries)
	}
	current = current.Add(61 * time.Second)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "password",
		"username": "alice",
		"password": password,
	}); recorder.Code != http.StatusOK {
		t.Fatalf("认证限流窗口结束后状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestPasswordHandlerRechecksAuthLimitUnderLock(t *testing.T) {
	manager := openAuthTestManager(t)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return current }
	user, err := manager.CreateUser(UserInput{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	passwordEnabled := true
	password := "correct-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
	}); err != nil {
		t.Fatal(err)
	}
	config := forward.ProtectionAuthConfig{FailureWindowSeconds: 60, MaxFailures: 1}
	_, challengeID := startChallengeWithAuthConfig(t, manager, 10, "认证限流", config)
	manager.mu.Lock()
	manager.recordFailureLocked(10, "认证限流", "192.0.2.1", config, current)
	manager.mu.Unlock()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "https://www.a.com:8443/.netedgemanager-auth/"+challengeID, nil)
	manager.handlePassword(
		recorder,
		request,
		challengeID,
		8443,
		"https",
		"www.a.com:8443",
		"alice",
		password,
		"192.0.2.1",
	)
	if recorder.Code != http.StatusUnauthorized ||
		strings.TrimSpace(recorder.Body.String()) != `{"error":"认证失败"}` {
		t.Fatalf("处理器内重新检查限流结果 = %d %q", recorder.Code, recorder.Body.String())
	}
}

func TestBarkHandlerRechecksAuthLimitUnderLock(t *testing.T) {
	manager := openAuthTestManager(t)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return current }
	user, err := manager.CreateUser(UserInput{Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	barkEnabled := true
	barkURL := "https://api.day.app/device-key"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		BarkEnabled: &barkEnabled,
		BarkURL:     &barkURL,
	}); err != nil {
		t.Fatal(err)
	}
	config := forward.ProtectionAuthConfig{FailureWindowSeconds: 60, MaxFailures: 1}
	_, challengeID := startChallengeWithAuthConfig(t, manager, 11, "Bark 认证限流", config)
	manager.mu.Lock()
	signingKey := append([]byte(nil), manager.config.signingKey...)
	manager.otps[user.ID] = &otpState{
		codeMAC:   manager.otpMACLocked(signingKey, user.ID, "1234"),
		expiresAt: current.Add(time.Minute),
	}
	manager.recordFailureLocked(11, "Bark 认证限流", "192.0.2.1", config, current)
	manager.mu.Unlock()

	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "https://www.a.com:8443/.netedgemanager-auth/"+challengeID, nil)
	manager.handleVerifyBarkCode(
		recorder,
		request,
		challengeID,
		8443,
		"https",
		"www.a.com:8443",
		"bob",
		"1234",
		"192.0.2.1",
	)
	if recorder.Code != http.StatusUnauthorized ||
		strings.TrimSpace(recorder.Body.String()) != `{"error":"认证失败"}` {
		t.Fatalf("验证码处理器内重新检查限流结果 = %d %q", recorder.Code, recorder.Body.String())
	}
}

func TestVerifyCodePreservesPendingBarkReservation(t *testing.T) {
	manager := openAuthTestManager(t)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return current }
	user, err := manager.CreateUser(UserInput{Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	barkEnabled := true
	barkURL := "https://api.day.app/device-key"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		BarkEnabled: &barkEnabled,
		BarkURL:     &barkURL,
	}); err != nil {
		t.Fatal(err)
	}
	challengeURL, _ := startTestChallenge(t, manager)
	reservation := &otpState{nextSendAt: current.Add(BarkCodeCooldown)}
	manager.mu.Lock()
	manager.otps[user.ID] = reservation
	manager.mu.Unlock()

	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     "1234",
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("发送中验证码验证状态 = %d", recorder.Code)
	}
	manager.mu.Lock()
	preserved := manager.otps[user.ID] == reservation
	manager.mu.Unlock()
	if !preserved {
		t.Fatal("并发验证不应删除正在发送的 Bark 验证码占位状态")
	}
}

func TestAuthFailureCountersAreIsolatedByRuleAndWindow(t *testing.T) {
	manager := openAuthTestManager(t)
	config := forward.ProtectionAuthConfig{FailureWindowSeconds: 60, MaxFailures: 1}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	manager.mu.Lock()
	manager.recordFailureLocked(21, "认证规则", "192.0.2.1", config, now)
	rule21Blocked := manager.failureBlockedLocked(21, "192.0.2.1", config, now)
	rule22Blocked := manager.failureBlockedLocked(22, "192.0.2.1", config, now)
	manager.mu.Unlock()
	if !rule21Blocked || rule22Blocked {
		t.Fatalf("规则隔离结果 = rule21:%v rule22:%v", rule21Blocked, rule22Blocked)
	}

	manager.mu.Lock()
	manager.pruneLocked(now.Add(61 * time.Second))
	expired := manager.failureBlockedLocked(21, "192.0.2.1", config, now.Add(61*time.Second))
	manager.mu.Unlock()
	if expired {
		t.Fatal("失败计数超过时间窗口后应失效")
	}
}

func TestTestChallengeUsesVerificationFlowWithoutRedirect(t *testing.T) {
	manager := openAuthTestManager(t)
	user, err := manager.CreateUser(UserInput{Username: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	passwordEnabled := true
	password := "test-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
	}); err != nil {
		t.Fatal(err)
	}
	id, err := manager.CreateTestChallenge("http://admin.example.com/#accessauth")
	if err != nil {
		t.Fatalf("CreateTestChallenge() error = %v", err)
	}
	testPath := "/access-auth-test/" + id

	getRequest := httptest.NewRequest(http.MethodGet, "http://admin.example.com"+testPath, nil)
	getRecorder := httptest.NewRecorder()
	if !manager.ServeTestChallenge(getRecorder, getRequest, id) {
		t.Fatal("测试 Challenge GET 未命中")
	}
	if getRecorder.Code != http.StatusOK || !strings.Contains(getRecorder.Body.String(), "访问认证") {
		t.Fatalf("测试页 status=%d body=%q", getRecorder.Code, getRecorder.Body.String())
	}

	body, _ := json.Marshal(map[string]any{
		"action":   "password",
		"username": "alice",
		"password": "test-password",
	})
	postRequest := httptest.NewRequest(
		http.MethodPost,
		"http://admin.example.com"+testPath,
		bytes.NewReader(body),
	)
	postRecorder := httptest.NewRecorder()
	if !manager.ServeTestChallenge(postRecorder, postRequest, id) {
		t.Fatal("测试 Challenge POST 未命中")
	}
	if postRecorder.Code != http.StatusOK ||
		!strings.Contains(postRecorder.Body.String(), `"test":true`) ||
		strings.Contains(postRecorder.Body.String(), `"redirect_url"`) {
		t.Fatalf("测试验证响应 status=%d body=%q", postRecorder.Code, postRecorder.Body.String())
	}
	if cookies := postRecorder.Result().Cookies(); len(cookies) != 0 {
		t.Fatalf("测试验证不应设置 Cookie: %#v", cookies)
	}
	manager.mu.Lock()
	_, replay := manager.challenges[id]
	manager.mu.Unlock()
	if replay {
		t.Fatal("测试 Challenge 成功后应删除")
	}
}

func TestBarkUserAuthenticationFlow(t *testing.T) {
	manager := openAuthTestManager(t)
	var sentCode string
	var sentRequestURL string
	var sentMethod string
	var sentDeviceKey string
	manager.barkClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		sentRequestURL = request.URL.String()
		sentMethod = request.Method
		var payload struct {
			DeviceKey string `json:"device_key"`
			Title     string `json:"title"`
			Body      string `json:"body"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("解析 Bark 请求: %v", err)
		}
		sentDeviceKey = payload.DeviceKey
		sentCode = payload.Body
		if payload.Title != "网络边界管理" {
			t.Fatalf("Bark 标题 = %q", payload.Title)
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
			Header:     make(http.Header),
			Request:    request,
		}, nil
	})}

	user, err := manager.CreateUser(UserInput{
		Username: "bob",
	})
	if err != nil {
		t.Fatalf("CreateUser() error = %v", err)
	}
	barkEnabled := true
	barkURL := "https://api.day.app/device-key"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		BarkEnabled: &barkEnabled,
		BarkURL:     &barkURL,
	}); err != nil {
		t.Fatalf("配置 Bark 用户 error = %v", err)
	}
	challengeURL, _ := startTestChallenge(t, manager)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "lookup",
		"username": "bob",
	}); recorder.Code != http.StatusOK ||
		!strings.Contains(recorder.Body.String(), `"password"`) ||
		!strings.Contains(recorder.Body.String(), `"bark"`) {
		t.Fatalf("lookup bark = %d %q", recorder.Code, recorder.Body.String())
	}

	sendRecorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "send_code",
		"username": "bob",
	})
	if sendRecorder.Code != http.StatusOK {
		t.Fatalf("发送验证码状态=%d body=%q", sendRecorder.Code, sendRecorder.Body.String())
	}
	if len(sentCode) != 4 ||
		sentRequestURL != "https://api.day.app/push" ||
		sentMethod != http.MethodPost ||
		sentDeviceKey != "device-key" {
		t.Fatalf("Bark 请求 method=%q URL=%q device=%q code=%q", sentMethod, sentRequestURL, sentDeviceKey, sentCode)
	}
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "send_code",
		"username": "bob",
	}); recorder.Code != http.StatusTooManyRequests ||
		!strings.Contains(recorder.Body.String(), `"retry_after"`) {
		t.Fatalf("冷却期间发送状态=%d body=%q", recorder.Code, recorder.Body.String())
	}

	wrongCode := fmt.Sprintf("%04d", (integerCode(t, sentCode)+1)%10000)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     wrongCode,
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("错误验证码状态=%d body=%q", recorder.Code, recorder.Body.String())
	}
	successRecorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     sentCode,
	})
	if successRecorder.Code != http.StatusOK {
		t.Fatalf("验证码验证状态=%d body=%q", successRecorder.Code, successRecorder.Body.String())
	}
	manager.mu.Lock()
	_, otpExists := manager.otps[user.ID]
	manager.mu.Unlock()
	if otpExists {
		t.Fatal("验证码成功后应被删除")
	}

	replayChallengeURL, _ := startTestChallenge(t, manager)
	if recorder := postChallenge(t, manager, replayChallengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     sentCode,
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("一次性验证码重放状态=%d", recorder.Code)
	}
}

func TestBarkFailuresAutoBlacklist(t *testing.T) {
	manager := openAuthTestManager(t)
	blacklist := forward.NewManager(nil)
	t.Cleanup(func() {
		if err := blacklist.Close(); err != nil {
			t.Errorf("blacklist.Close() error = %v", err)
		}
	})
	manager.SetProtectionBlacklistProvider(blacklist)

	var sentCode string
	manager.barkClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		var payload struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("解析 Bark 请求: %v", err)
		}
		sentCode = payload.Body
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
			Header:     make(http.Header),
			Request:    request,
		}, nil
	})}

	user, err := manager.CreateUser(UserInput{Username: "bob"})
	if err != nil {
		t.Fatal(err)
	}
	barkEnabled := true
	barkURL := "https://api.day.app/device-key"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		BarkEnabled: &barkEnabled,
		BarkURL:     &barkURL,
	}); err != nil {
		t.Fatal(err)
	}
	challengeURL, _ := startChallengeWithAuthConfig(
		t,
		manager,
		11,
		"Bark 认证防护",
		forward.ProtectionAuthConfig{
			FailureWindowSeconds: 300,
			MaxFailures:          1,
			AutoBlacklist:        &forward.AutoBlacklistConfig{Enabled: true, DurationSeconds: 600},
		},
	)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "send_code",
		"username": "bob",
	}); recorder.Code != http.StatusOK {
		t.Fatalf("发送验证码状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	wrongCode := fmt.Sprintf("%04d", (integerCode(t, sentCode)+1)%10000)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     wrongCode,
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("错误验证码状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	entries := blacklist.Blacklist()
	if len(entries) != 1 ||
		entries[0].IP != "192.0.2.1" ||
		entries[0].RuleID != 11 ||
		entries[0].RuleName != "Bark 认证防护" ||
		entries[0].DurationSeconds != 600 {
		t.Fatalf("Bark 认证失败黑名单 = %#v", entries)
	}
}

func TestUserCanEnableBothAuthenticationMethods(t *testing.T) {
	manager := openAuthTestManager(t)
	user, err := manager.CreateUser(UserInput{Username: "multi"})
	if err != nil {
		t.Fatal(err)
	}
	passwordEnabled := true
	barkEnabled := true
	password := "test-password"
	barkURL := "https://api.day.app/key"
	updated, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		BarkEnabled:     &barkEnabled,
		Password:        &password,
		BarkURL:         &barkURL,
	})
	if err != nil {
		t.Fatalf("UpdateUser() error = %v", err)
	}
	if !updated.PasswordEnabled || !updated.BarkEnabled || updated.BarkURL != barkURL {
		t.Fatalf("多方式用户 = %#v", updated)
	}
	challengeURL, _ := startTestChallenge(t, manager)
	recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "lookup",
		"username": "multi",
	})
	if recorder.Code != http.StatusOK ||
		!strings.Contains(recorder.Body.String(), `"password"`) ||
		!strings.Contains(recorder.Body.String(), `"bark"`) {
		t.Fatalf("多认证方式 lookup = %d %q", recorder.Code, recorder.Body.String())
	}
}

func TestBarkConnectionTestSendsTestNotification(t *testing.T) {
	manager := openAuthTestManager(t)
	type capturedRequest struct {
		method    string
		url       string
		deviceKey string
		title     string
		body      string
	}
	var requests []capturedRequest
	manager.barkClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		var payload struct {
			DeviceKey string `json:"device_key"`
			Title     string `json:"title"`
			Body      string `json:"body"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("解析 Bark 请求: %v", err)
		}
		requests = append(requests, capturedRequest{
			method:    request.Method,
			url:       request.URL.String(),
			deviceKey: payload.DeviceKey,
			title:     payload.Title,
			body:      payload.Body,
		})
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
			Header:     make(http.Header),
			Request:    request,
		}, nil
	})}
	if err := manager.TestBark("https://api.day.app/key/"); err != nil {
		t.Fatalf("TestBark() error = %v", err)
	}
	if err := manager.TestBark("https://notify.example.com"); err != nil {
		t.Fatalf("TestBark(root) error = %v", err)
	}
	if len(requests) != 2 ||
		requests[0].method != http.MethodPost ||
		requests[0].url != "https://api.day.app/push" ||
		requests[0].deviceKey != "key" ||
		requests[0].title != "网络边界管理" ||
		requests[0].body != "测试通知" ||
		requests[1].method != http.MethodPost ||
		requests[1].url != "https://notify.example.com" ||
		requests[1].deviceKey != "" ||
		requests[1].body != "测试通知" {
		t.Fatalf("Bark 测试请求 = %#v", requests)
	}
	if err := manager.TestBark("ftp://invalid"); err == nil {
		t.Fatal("无效 Bark 地址应返回错误")
	}
}

func TestBarkCodeCooldownExpiryAndUnlimitedFailuresWhenAuthLimitDisabled(t *testing.T) {
	manager := openAuthTestManager(t)
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	manager.now = func() time.Time { return current }
	var sentCodes []string
	manager.barkClient = &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		var payload struct {
			Body string `json:"body"`
		}
		if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
			t.Fatalf("解析 Bark 请求: %v", err)
		}
		sentCodes = append(sentCodes, payload.Body)
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
			Header:     make(http.Header),
			Request:    request,
		}, nil
	})}
	user, err := manager.CreateUser(UserInput{
		Username: "bob",
	})
	if err != nil {
		t.Fatal(err)
	}
	barkEnabled := true
	barkURL := "https://api.day.app/key"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		BarkEnabled: &barkEnabled,
		BarkURL:     &barkURL,
	}); err != nil {
		t.Fatal(err)
	}
	challengeURL, _ := startTestChallenge(t, manager)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "send_code",
		"username": "bob",
	}); recorder.Code != http.StatusOK {
		t.Fatalf("首次发送状态=%d", recorder.Code)
	}
	current = current.Add(BarkCodeCooldown + time.Second)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "send_code",
		"username": "bob",
	}); recorder.Code != http.StatusOK {
		t.Fatalf("冷却结束发送状态=%d", recorder.Code)
	}
	if len(sentCodes) != 2 {
		t.Fatalf("发送次数 = %d", len(sentCodes))
	}

	current = current.Add(BarkCodeExpiry + time.Second)
	if recorder := postChallenge(t, manager, challengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     sentCodes[1],
	}); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("过期验证码状态=%d", recorder.Code)
	}

	current = current.Add(ChallengeTTL + time.Second)
	freshChallengeURL, _ := startTestChallenge(t, manager)
	if recorder := postChallenge(t, manager, freshChallengeURL, map[string]any{
		"action":   "send_code",
		"username": "bob",
	}); recorder.Code != http.StatusOK {
		t.Fatalf("重新发送状态=%d body=%q", recorder.Code, recorder.Body.String())
	}
	wrongCode := fmt.Sprintf("%04d", (integerCode(t, sentCodes[2])+1)%10000)
	for attempt := 0; attempt < 8; attempt++ {
		recorder := postChallenge(t, manager, freshChallengeURL, map[string]any{
			"action":   "verify_code",
			"username": "bob",
			"code":     wrongCode,
		})
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误验证码状态=%d", attempt+1, recorder.Code)
		}
	}
	manager.mu.Lock()
	_, otpExists := manager.otps[user.ID]
	manager.mu.Unlock()
	if !otpExists {
		t.Fatal("未开启认证限流时验证码不应因失败次数作废")
	}
	if recorder := postChallenge(t, manager, freshChallengeURL, map[string]any{
		"action":   "verify_code",
		"username": "bob",
		"code":     sentCodes[2],
	}); recorder.Code != http.StatusOK {
		t.Fatalf("多次失败后正确验证码状态=%d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestUserCRUDInvalidatesDeletedUserToken(t *testing.T) {
	manager := openAuthTestManager(t)
	user, err := manager.CreateUser(UserInput{
		Username: "carol",
	})
	if err != nil {
		t.Fatal(err)
	}
	passwordEnabled := true
	password := "test-password"
	if _, err := manager.UpdateUser(user.ID, UserPatch{
		PasswordEnabled: &passwordEnabled,
		Password:        &password,
	}); err != nil {
		t.Fatal(err)
	}
	manager.mu.Lock()
	key := append([]byte(nil), manager.config.signingKey...)
	tokenVersion := manager.users[user.ID].TokenVersion
	manager.mu.Unlock()
	token, err := createToken(key, user.ID, tokenVersion, time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "http://www.a.com/", nil)
	request.Header.Set(HeaderName, token)
	if !manager.ValidRequest(request) {
		t.Fatal("删除前 Token 应有效")
	}
	if err := manager.DeleteUser(user.ID); err != nil {
		t.Fatalf("DeleteUser() error = %v", err)
	}
	if manager.ValidRequest(request) {
		t.Fatal("删除用户后 Token 应立即失效")
	}
	if err := manager.DeleteUser(user.ID); err != ErrUserNotFound {
		t.Fatalf("重复删除错误 = %v", err)
	}
}

func TestNewManagerAddsPerUserTokenTTLToExistingTable(t *testing.T) {
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatal(err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() {
		_ = database.Close()
	})
	if _, err := database.Exec(`CREATE TABLE access_auth_users (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		username TEXT NOT NULL,
		username_key TEXT NOT NULL UNIQUE,
		method TEXT NOT NULL,
		password_hash TEXT NOT NULL DEFAULT '',
		bark_url TEXT NOT NULL DEFAULT '',
		token_version INTEGER NOT NULL DEFAULT 1,
		created_at INTEGER NOT NULL,
		updated_at INTEGER NOT NULL
	)`); err != nil {
		t.Fatal(err)
	}
	manager, err := NewManager(database, nil)
	if err != nil {
		t.Fatalf("NewManager() migration error = %v", err)
	}
	user, err := manager.CreateUser(UserInput{
		Username: "alice",
	})
	if err != nil {
		t.Fatalf("CreateUser() after migration error = %v", err)
	}
	if user.TokenTTLSeconds != DefaultTokenTTLSeconds {
		t.Fatalf("迁移后的 Token 有效期 = %d", user.TokenTTLSeconds)
	}
}

func TestChallengeIsBoundToPortProtocolHostAndExpiry(t *testing.T) {
	manager := openAuthTestManager(t)
	challengeURL, id := startTestChallenge(t, manager)
	parsed, _ := url.Parse(challengeURL)

	for _, test := range []struct {
		name     string
		port     int
		protocol string
		host     string
	}{
		{name: "端口", port: 8444, protocol: "https", host: "www.a.com"},
		{name: "协议", port: 8443, protocol: "http", host: "www.a.com"},
		{name: "Host", port: 8443, protocol: "https", host: "other.a.com"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := httptest.NewRequest(http.MethodGet, challengeURL, nil)
			request.Host = test.host
			if _, _, _, handled := manager.ServeChallenge(httptest.NewRecorder(), request, test.port, test.protocol); handled {
				t.Fatal("不匹配的 challenge 应被拒绝")
			}
		})
	}

	manager.mu.Lock()
	manager.challenges[id].expiresAt = manager.nowTime().Add(-time.Second)
	manager.mu.Unlock()
	request := httptest.NewRequest(http.MethodGet, parsed.String(), nil)
	if _, _, _, handled := manager.ServeChallenge(httptest.NewRecorder(), request, 8443, "https"); handled {
		t.Fatal("过期 challenge 不应命中")
	}
}

func integerCode(t *testing.T, code string) int {
	t.Helper()
	var value int
	if _, err := fmt.Sscanf(code, "%d", &value); err != nil {
		t.Fatalf("解析验证码 %q: %v", code, err)
	}
	return value
}

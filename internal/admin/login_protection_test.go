package admin

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netedgemanager/internal/forward"
)

func TestAdminLoginGuardLimitWindowAndAutoBan(t *testing.T) {
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	guard := adminLoginGuard{now: func() time.Time { return current }}
	config := forward.AdminLoginProtectionConfig{
		Enabled:       true,
		WindowSeconds: 60,
		MaxFailures:   2,
	}
	ip := "203.0.113.10"
	guard.recordFailure(ip, config)
	if guard.blocked(ip, config) {
		t.Fatal("第一次登录失败后不应封禁")
	}
	guard.recordFailure(ip, config)
	if !guard.blocked(ip, config) {
		t.Fatal("达到失败次数后应限制登录")
	}
	if guard.blocked("203.0.113.11", config) {
		t.Fatal("不同来源 IP 不应共享登录失败计数")
	}
	current = current.Add(61 * time.Second)
	if guard.blocked(ip, config) {
		t.Fatal("失败统计窗口结束后应恢复登录")
	}

	config.AutoBan = forward.AdminLoginAutoBanConfig{Enabled: true, DurationSeconds: 3600}
	guard.recordFailure(ip, config)
	guard.recordFailure(ip, config)
	entries := guard.snapshot()
	if len(entries) != 1 ||
		entries[0].IP != ip ||
		entries[0].Permanent ||
		entries[0].DurationSeconds != 3600 ||
		entries[0].RemainingSeconds != 3600 {
		t.Fatalf("自动封禁列表 = %#v", entries)
	}
	if !guard.unban(ip) || guard.blocked(ip, config) {
		t.Fatal("手动解封后应立即恢复登录")
	}

	config.AutoBan = forward.AdminLoginAutoBanConfig{Enabled: true, DurationSeconds: 0}
	guard.recordFailure(ip, config)
	guard.recordFailure(ip, config)
	entries = guard.snapshot()
	if len(entries) != 1 || !entries[0].Permanent || entries[0].ExpiresAt != nil {
		t.Fatalf("永久登录封禁 = %#v", entries)
	}
}

func TestAdminLoginGuardNormalizesIPv6AndCleansExpiredEntries(t *testing.T) {
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	guard := adminLoginGuard{now: func() time.Time { return current }}
	config := forward.AdminLoginProtectionConfig{
		Enabled:       true,
		WindowSeconds: 60,
		MaxFailures:   2,
		AutoBan: forward.AdminLoginAutoBanConfig{
			Enabled:         true,
			DurationSeconds: 3600,
		},
	}
	guard.recordFailure("2001:0db8::0001", config)
	guard.recordFailure("2001:db8::1", config)
	entries := guard.snapshot()
	if len(entries) != 1 || entries[0].IP != "2001:db8::1" {
		t.Fatalf("IPv6 登录封禁 = %#v", entries)
	}
	if !guard.unban("2001:0db8::0001") {
		t.Fatal("规范化 IPv6 后应能解除登录封禁")
	}

	guard.reset()
	config.AutoBan = forward.AdminLoginAutoBanConfig{}
	guard.recordFailure("203.0.113.50", config)
	current = current.Add(61 * time.Second)
	guard.recordFailure("203.0.113.51", config)
	guard.mu.Lock()
	_, oldExists := guard.failures["203.0.113.50"]
	guard.mu.Unlock()
	if oldExists {
		t.Fatal("定期清理应删除早已过期的其他 IP 失败记录")
	}
}

func TestAdminLoginRateLimitAndAutoBanFlow(t *testing.T) {
	passwordHash, err := forward.HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	current := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	config := forward.Config{
		AdminPort:         9090,
		AdminPasswordHash: passwordHash,
		AdminLoginProtection: forward.AdminLoginProtectionConfig{
			Enabled:       true,
			WindowSeconds: 60,
			MaxFailures:   2,
		},
		Rules: []forward.Rule{},
	}
	server := NewServer(forward.NewManager(nil), nil, config, slog.New(slog.NewTextHandler(io.Discard, nil)))
	server.loginGuard.now = func() time.Time { return current }

	for attempt := 0; attempt < 2; attempt++ {
		recorder := postAdminLogin(server, "203.0.113.10", "wrong-password")
		if recorder.Code != http.StatusUnauthorized {
			t.Fatalf("第 %d 次错误登录状态 = %d", attempt+1, recorder.Code)
		}
	}
	current = current.Add(2 * time.Second)
	if recorder := postAdminLogin(server, "203.0.113.10", "secret-123"); recorder.Code != http.StatusUnauthorized ||
		strings.TrimSpace(recorder.Body.String()) != `{"error":"访问密码不正确"}` {
		t.Fatalf("限流后正确密码响应 = %d %q", recorder.Code, recorder.Body.String())
	}
	if recorder := postAdminLogin(server, "203.0.113.11", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("其他来源 IP 登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	current = current.Add(61 * time.Second)
	if recorder := postAdminLogin(server, "203.0.113.10", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("窗口结束后登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}

	loginConfig := server.configuredAdminLoginProtection()
	loginConfig.AutoBan = forward.AdminLoginAutoBanConfig{Enabled: true, DurationSeconds: 3600}
	server.adminLoginProtection = loginConfig
	server.loginGuard.reset()
	server.loginGuard.now = func() time.Time { return current }
	for attempt := 0; attempt < 2; attempt++ {
		postAdminLogin(server, "203.0.113.20", "wrong-password")
	}
	bans := server.loginGuard.snapshot()
	if len(bans) != 1 || bans[0].IP != "203.0.113.20" {
		t.Fatalf("登录自动封禁 = %#v", bans)
	}
	if recorder := postAdminLogin(server, "203.0.113.20", "secret-123"); recorder.Code != http.StatusUnauthorized {
		t.Fatalf("封禁期间登录状态 = %d", recorder.Code)
	}
	unbanRequest := httptest.NewRequest(
		http.MethodDelete,
		"/api/admin-login-bans",
		strings.NewReader(`{"ip":"203.0.113.20"}`),
	)
	unbanRecorder := httptest.NewRecorder()
	server.handleAdminLoginBans(unbanRecorder, unbanRequest)
	if unbanRecorder.Code != http.StatusNoContent {
		t.Fatalf("解除登录封禁状态 = %d body=%q", unbanRecorder.Code, unbanRecorder.Body.String())
	}
	if recorder := postAdminLogin(server, "203.0.113.20", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("解封后登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestAdminLoginProtectionDisabledDoesNotLimitAttempts(t *testing.T) {
	passwordHash, err := forward.HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer(
		forward.NewManager(nil),
		nil,
		forward.Config{
			AdminPort:         9090,
			AdminPasswordHash: passwordHash,
			AdminLoginProtection: forward.AdminLoginProtectionConfig{
				Enabled:       false,
				WindowSeconds: 60,
				MaxFailures:   1,
				AutoBan: forward.AdminLoginAutoBanConfig{
					Enabled:         true,
					DurationSeconds: 3600,
				},
			},
			Rules: []forward.Rule{},
		},
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	for attempt := 0; attempt < 8; attempt++ {
		if recorder := postAdminLogin(server, "203.0.113.40", "wrong-password"); recorder.Code != http.StatusUnauthorized {
			t.Fatalf("未开启保护第 %d 次错误状态 = %d", attempt+1, recorder.Code)
		}
	}
	if len(server.loginGuard.snapshot()) != 0 {
		t.Fatal("未开启登录保护时不应创建封禁")
	}
	if recorder := postAdminLogin(server, "203.0.113.40", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("未开启登录保护时正确密码状态 = %d", recorder.Code)
	}
}

func TestAdminLoginProtectionSettingsPersistAndDisable(t *testing.T) {
	database := openTestDatabase(t, filepath.Join(t.TempDir(), "config.db"))
	passwordHash, err := forward.HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	config := forward.Config{
		AdminPort:         9090,
		AdminPasswordHash: passwordHash,
		AdminLoginProtection: forward.
			DefaultAdminLoginProtectionConfig(),
		Rules: []forward.Rule{},
	}
	if err := database.SaveConfig(config); err != nil {
		t.Fatal(err)
	}
	server := NewServer(
		forward.NewManager(nil),
		database,
		config,
		slog.New(slog.NewTextHandler(io.Discard, nil)),
	)
	patch := map[string]any{
		"admin_login_protection": map[string]any{
			"enabled":        true,
			"window_seconds": 120,
			"max_failures":   3,
			"auto_ban": map[string]any{
				"enabled":          true,
				"duration_seconds": 0,
			},
		},
	}
	response := updateAdminSettingsForTest(t, server, patch)
	if response.Code != http.StatusOK {
		t.Fatalf("保存登录保护状态 = %d body=%q", response.Code, response.Body.String())
	}
	var saved settingsResponse
	if err := json.NewDecoder(response.Body).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if !saved.AdminLoginProtection.Enabled ||
		saved.AdminLoginProtection.WindowSeconds != 120 ||
		saved.AdminLoginProtection.MaxFailures != 3 ||
		!saved.AdminLoginProtection.AutoBan.Enabled ||
		saved.AdminLoginProtection.AutoBan.DurationSeconds != 0 {
		t.Fatalf("设置响应中的登录保护 = %#v", saved.AdminLoginProtection)
	}
	loaded, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AdminLoginProtection.Enabled != true ||
		loaded.AdminLoginProtection.WindowSeconds != 120 ||
		loaded.AdminLoginProtection.MaxFailures != 3 ||
		!loaded.AdminLoginProtection.AutoBan.Enabled ||
		loaded.AdminLoginProtection.AutoBan.DurationSeconds != 0 {
		t.Fatalf("持久化登录保护配置 = %#v", loaded.AdminLoginProtection)
	}

	for attempt := 0; attempt < loaded.AdminLoginProtection.MaxFailures; attempt++ {
		server.loginGuard.recordFailure(
			"203.0.113.30",
			loaded.AdminLoginProtection,
		)
	}
	if len(server.loginGuard.snapshot()) != 1 {
		t.Fatal("关闭保护前应存在运行态封禁")
	}
	disableResponse := updateAdminSettingsForTest(t, server, map[string]any{
		"admin_login_protection": map[string]any{
			"enabled":        false,
			"window_seconds": 120,
			"max_failures":   3,
			"auto_ban": map[string]any{
				"enabled":          true,
				"duration_seconds": 0,
			},
		},
	})
	if disableResponse.Code != http.StatusOK {
		t.Fatalf("关闭登录保护状态 = %d body=%q", disableResponse.Code, disableResponse.Body.String())
	}
	if len(server.loginGuard.snapshot()) != 0 {
		t.Fatalf("关闭登录保护后封禁应清空 = %#v", server.loginGuard.snapshot())
	}
}

func postAdminLogin(server *Server, ip, password string) *httptest.ResponseRecorder {
	body, _ := json.Marshal(map[string]string{"password": password})
	request := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewReader(body))
	request.RemoteAddr = net.JoinHostPort(ip, "12345")
	recorder := httptest.NewRecorder()
	server.handleLogin(recorder, request)
	return recorder
}

func updateAdminSettingsForTest(t *testing.T, server *Server, payload any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/settings", bytes.NewReader(body))
	recorder := httptest.NewRecorder()
	server.updateSettings(recorder, request)
	return recorder
}

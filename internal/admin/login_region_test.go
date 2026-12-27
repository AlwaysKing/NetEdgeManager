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

	"netedgemanager/internal/forward"
	"netedgemanager/internal/geoip"
)

type adminFakeGeoLocator map[string]geoip.Location

func (locator adminFakeGeoLocator) Lookup(ip net.IP) (geoip.Location, bool) {
	location, exists := locator[ip.String()]
	return location, exists
}

func TestAdminLoginRegionProtectionFlow(t *testing.T) {
	passwordHash, err := forward.HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	manager := forward.NewManager(nil)
	manager.SetGeoIP(adminFakeGeoLocator{
		"203.0.113.10": {Country: "CN", Subdivision: "GD", City: "Shenzhen"},
		"203.0.113.11": {Country: "US"},
	})
	config := forward.Config{
		AdminPort:         9090,
		AdminPasswordHash: passwordHash,
		AdminLoginProtection: forward.AdminLoginProtectionConfig{
			Enabled:       true,
			WindowSeconds: 60,
			MaxFailures:   1,
			AutoBan: forward.AdminLoginAutoBanConfig{
				Enabled:         true,
				DurationSeconds: 3600,
			},
		},
		AdminLoginRegionProtection: forward.AdminLoginRegionProtectionConfig{
			Enabled:        true,
			AllowedRegions: []string{"CN:GD"},
			AllowLAN:       true,
		},
		Rules: []forward.Rule{},
	}
	server := NewServer(manager, nil, config, slog.New(slog.NewTextHandler(io.Discard, nil)))

	if recorder := postAdminLogin(server, "203.0.113.10", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("允许地区登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder := postAdminLogin(server, "203.0.113.11", "secret-123"); recorder.Code != http.StatusForbidden ||
		!strings.Contains(recorder.Body.String(), "当前地区不允许登录") {
		t.Fatalf("禁用地区登录响应 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder := postAdminLogin(server, "203.0.113.99", "secret-123"); recorder.Code != http.StatusForbidden {
		t.Fatalf("GeoIP 无法定位时登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	if blocked := server.loginGuard.blocked("203.0.113.11", config.AdminLoginProtection); blocked {
		t.Fatal("地区拒绝不应计入密码失败次数或触发封禁")
	}
	if len(server.loginGuard.snapshot()) != 0 {
		t.Fatalf("地区拒绝后不应产生登录封禁: %#v", server.loginGuard.snapshot())
	}
	if recorder := postAdminLogin(server, "172.31.254.254", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("允许局域网时登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}

	regionConfig := config.AdminLoginRegionProtection
	regionConfig.AllowLAN = false
	server.adminLoginRegionProtection = regionConfig
	if recorder := postAdminLogin(server, "172.31.254.254", "secret-123"); recorder.Code != http.StatusForbidden {
		t.Fatalf("关闭局域网放行后登录状态 = %d body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder := postAdminLogin(server, "127.0.0.1", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("本机回环地址应始终允许登录: %d body=%q", recorder.Code, recorder.Body.String())
	}

	regionConfig.Enabled = true
	regionConfig.AllowedRegions = nil
	regionConfig.AllowLAN = true
	server.adminLoginRegionProtection = regionConfig
	if recorder := postAdminLogin(server, "203.0.113.99", "secret-123"); recorder.Code != http.StatusForbidden {
		t.Fatalf("未配置允许地区时公网登录应拒绝: %d body=%q", recorder.Code, recorder.Body.String())
	}
	if recorder := postAdminLogin(server, "172.31.254.254", "secret-123"); recorder.Code != http.StatusOK {
		t.Fatalf("未配置允许地区时局域网登录应放行: %d body=%q", recorder.Code, recorder.Body.String())
	}
}

func TestAdminLoginRegionProtectionSettingsPersistAndPreventSelfLock(t *testing.T) {
	database := openTestDatabase(t, filepath.Join(t.TempDir(), "config.db"))
	passwordHash, err := forward.HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	manager := forward.NewManager(nil)
	manager.SetGeoIP(adminFakeGeoLocator{
		"203.0.113.10": {Country: "CN", Subdivision: "GD", City: "Shenzhen"},
		"203.0.113.11": {Country: "US"},
	})
	config := forward.Config{
		AdminPort:         9090,
		AdminPasswordHash: passwordHash,
		Rules:             []forward.Rule{},
	}
	if err := database.SaveConfig(config); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, config, slog.New(slog.NewTextHandler(io.Discard, nil)))

	response := patchAdminSettingsFromIP(t, server, "203.0.113.11", map[string]any{
		"admin_login_region_protection": map[string]any{
			"enabled":         true,
			"allowed_regions": []string{"US"},
			"allow_lan":       false,
		},
	})
	if response.Code != http.StatusOK {
		t.Fatalf("保存登录区域保护状态 = %d body=%q", response.Code, response.Body.String())
	}
	var saved settingsResponse
	if err := json.NewDecoder(response.Body).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if !saved.AdminLoginRegionProtection.Enabled ||
		len(saved.AdminLoginRegionProtection.AllowedRegions) != 1 ||
		saved.AdminLoginRegionProtection.AllowedRegions[0] != "US" ||
		saved.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("设置响应中的登录区域保护 = %#v", saved.AdminLoginRegionProtection)
	}
	loaded, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.AdminLoginRegionProtection.Enabled ||
		loaded.AdminLoginRegionProtection.AllowedRegions[0] != "US" ||
		loaded.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("持久化登录区域保护 = %#v", loaded.AdminLoginRegionProtection)
	}

	blocked := patchAdminSettingsFromIP(t, server, "203.0.113.11", map[string]any{
		"admin_login_region_protection": map[string]any{
			"enabled":         true,
			"allowed_regions": []string{"CN:GD"},
			"allow_lan":       true,
		},
	})
	if blocked.Code != http.StatusConflict ||
		!strings.Contains(blocked.Body.String(), "已取消保存") {
		t.Fatalf("阻止自锁响应 = %d body=%q", blocked.Code, blocked.Body.String())
	}
	loaded, err = database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if loaded.AdminLoginRegionProtection.AllowedRegions[0] != "US" {
		t.Fatalf("自锁配置不应写入数据库: %#v", loaded.AdminLoginRegionProtection)
	}

	invalid := patchAdminSettingsFromIP(t, server, "203.0.113.11", map[string]any{
		"admin_login_region_protection": map[string]any{
			"enabled":         true,
			"allowed_regions": []string{"invalid-region"},
			"allow_lan":       true,
		},
	})
	if invalid.Code != http.StatusBadRequest ||
		!strings.Contains(invalid.Body.String(), "allowed_regions") {
		t.Fatalf("无效登录区域配置响应 = %d body=%q", invalid.Code, invalid.Body.String())
	}

	privateBlocked := patchAdminSettingsFromIP(t, server, "172.31.254.254", map[string]any{
		"admin_login_region_protection": map[string]any{
			"enabled":         true,
			"allowed_regions": []string{"CN:GD"},
			"allow_lan":       false,
		},
	})
	if privateBlocked.Code != http.StatusConflict {
		t.Fatalf("关闭局域网放行并排除当前内网来源状态 = %d body=%q", privateBlocked.Code, privateBlocked.Body.String())
	}

	lanOnly := patchAdminSettingsFromIP(t, server, "172.31.254.254", map[string]any{
		"admin_login_region_protection": map[string]any{
			"enabled":         true,
			"allowed_regions": []string{},
			"allow_lan":       false,
		},
	})
	if lanOnly.Code != http.StatusOK {
		t.Fatalf("保存仅局域网状态 = %d body=%q", lanOnly.Code, lanOnly.Body.String())
	}
	if err := json.NewDecoder(lanOnly.Body).Decode(&saved); err != nil {
		t.Fatal(err)
	}
	if !saved.AdminLoginRegionProtection.Enabled ||
		len(saved.AdminLoginRegionProtection.AllowedRegions) != 0 ||
		!saved.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("空允许地区应保存为仅局域网: %#v", saved.AdminLoginRegionProtection)
	}
}

func patchAdminSettingsFromIP(
	t *testing.T,
	server *Server,
	ip string,
	payload any,
) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPatch, "/api/settings", bytes.NewReader(body))
	request.RemoteAddr = net.JoinHostPort(ip, "12345")
	recorder := httptest.NewRecorder()
	server.updateSettings(recorder, request)
	return recorder
}

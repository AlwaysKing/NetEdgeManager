package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"nettransfer/internal/forward"
	"nettransfer/internal/geoip"
)

func openTestDatabase(t *testing.T, path string) *forward.Database {
	t.Helper()
	database, err := forward.OpenDatabase(path)
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error = %v", err)
		}
	})
	return database
}

func TestServerManagesRulesAndPersistsConfiguration(t *testing.T) {
	ports := reservePorts(t, 3)
	adminPort := ports[0]
	localPort := ports[1]
	conflictingPort := ports[2]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("server.Close() error = %v", err)
		}
		if err := manager.Close(); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))

	indexResponse, err := client.Get(baseURL + "/")
	if err != nil {
		t.Fatalf("打开管理页面失败: %v", err)
	}
	indexBody, err := io.ReadAll(indexResponse.Body)
	indexResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if indexResponse.StatusCode != http.StatusOK || !bytes.Contains(indexBody, []byte("NetTransfer 端口转发")) {
		t.Fatalf("管理页面状态 = %d, body = %q", indexResponse.StatusCode, indexBody)
	}

	regionsResponse, err := client.Get(baseURL + "/api/china-regions")
	if err != nil {
		t.Fatalf("读取中国省市数据失败: %v", err)
	}
	regionsBody, err := io.ReadAll(regionsResponse.Body)
	regionsResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if regionsResponse.StatusCode != http.StatusOK || !bytes.Contains(regionsBody, []byte("广东省")) || !bytes.Contains(regionsBody, []byte("深圳市")) {
		t.Fatalf("中国省市数据状态 = %d, body = %q", regionsResponse.StatusCode, regionsBody)
	}

	target := startHalfCloseServer(t)
	payload := map[string]any{
		"name":       "api-rule",
		"local_port": localPort,
		"target":     target.Addr().String(),
	}
	response := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", payload)
	response.Body.Close()
	if response.StatusCode != http.StatusCreated {
		t.Fatalf("新增规则状态 = %d, want %d", response.StatusCode, http.StatusCreated)
	}

	verifyForwarding(t, localPort, []byte("managed through api"))
	saved, err := database.LoadConfig()
	if err != nil {
		t.Fatalf("读取持久化配置失败: %v", err)
	}
	if len(saved.Rules) != 1 || saved.Rules[0].Name != "api-rule" {
		t.Fatalf("持久化规则 = %#v", saved.Rules)
	}

	conflictResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", map[string]any{
		"local_port": conflictingPort,
		"target":     target.Addr().String(),
	})
	conflictResponse.Body.Close()
	if conflictResponse.StatusCode != http.StatusCreated {
		t.Fatalf("新增第二条规则状态 = %d, want %d", conflictResponse.StatusCode, http.StatusCreated)
	}

	deleteRequest, err := http.NewRequest(http.MethodDelete, baseURL+"/api/rules/"+strconv.Itoa(conflictingPort), nil)
	if err != nil {
		t.Fatal(err)
	}
	deleteResponse, err := client.Do(deleteRequest)
	if err != nil {
		t.Fatalf("删除规则失败: %v", err)
	}
	deleteResponse.Body.Close()
	if deleteResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("删除规则状态 = %d, want %d", deleteResponse.StatusCode, http.StatusNoContent)
	}

	saved, err = database.LoadConfig()
	if err != nil {
		t.Fatalf("读取删除后的持久化配置失败: %v", err)
	}
	if len(saved.Rules) != 1 || len(saved.Rules[0].Mappings) != 1 || saved.Rules[0].Mappings[0].LocalPort != localPort {
		t.Fatalf("删除后的持久化规则 = %#v", saved.Rules)
	}

	rulesResponse, err := client.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatalf("读取规则 API 失败: %v", err)
	}
	rulesBody, err := io.ReadAll(rulesResponse.Body)
	rulesResponse.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	var currentRules []forward.Rule
	if err := json.Unmarshal(rulesBody, &currentRules); err != nil {
		t.Fatalf("解析规则 API 响应失败: %v, body = %q", err, rulesBody)
	}
	if len(currentRules) != 1 || len(currentRules[0].Mappings) != 1 || currentRules[0].Mappings[0].LocalPort != localPort {
		t.Fatalf("规则 API 响应 = %#v", currentRules)
	}
}

func TestServerMultiMappingRuleByID(t *testing.T) {
	target := startHalfCloseServer(t)
	targetPort := target.Addr().(*net.TCPAddr).Port
	ports := reservePorts(t, 4)
	adminPort := ports[0]
	firstLocalPort := ports[1]
	secondLocalPort := ports[2]
	movedLocalPort := ports[3]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Close(ctx)
		_ = manager.Close()
	})

	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	client := &http.Client{Timeout: 5 * time.Second}
	createResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", map[string]any{
		"name": "multi",
		"mappings": []map[string]any{
			{"local_port": firstLocalPort, "target_host": "127.0.0.1", "target_port": targetPort},
			{"local_port": secondLocalPort, "target_host": "127.0.0.1", "target_port": targetPort},
		},
	})
	var created forward.Rule
	if err := json.NewDecoder(createResponse.Body).Decode(&created); err != nil {
		createResponse.Body.Close()
		t.Fatal(err)
	}
	createResponse.Body.Close()
	if createResponse.StatusCode != http.StatusCreated || created.ID < 1 || len(created.Mappings) != 2 {
		t.Fatalf("新增多映射规则响应 = %d %#v", createResponse.StatusCode, created)
	}
	verifyForwarding(t, firstLocalPort, []byte("first mapping"))
	verifyForwarding(t, secondLocalPort, []byte("second mapping"))

	ruleURL := baseURL + "/api/rules/" + strconv.Itoa(created.ID)
	updateResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"mappings": []map[string]any{
			{"local_port": firstLocalPort, "target_host": "127.0.0.1", "target_port": targetPort},
			{"local_port": movedLocalPort, "target_host": "127.0.0.1", "target_port": targetPort},
		},
	})
	var updated forward.Rule
	if err := json.NewDecoder(updateResponse.Body).Decode(&updated); err != nil {
		updateResponse.Body.Close()
		t.Fatal(err)
	}
	updateResponse.Body.Close()
	if updateResponse.StatusCode != http.StatusOK || updated.ID != created.ID || len(updated.Mappings) != 2 {
		t.Fatalf("修改多映射规则响应 = %d %#v", updateResponse.StatusCode, updated)
	}
	assertPortClosed(t, secondLocalPort)
	verifyForwarding(t, firstLocalPort, []byte("kept mapping"))
	verifyForwarding(t, movedLocalPort, []byte("moved mapping"))

	invalidResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"mappings": []map[string]any{
			{"local_port": firstLocalPort, "target_host": "127.0.0.1", "target_port": targetPort},
			{"local_port": firstLocalPort, "target_host": "127.0.0.1", "target_port": targetPort},
		},
	})
	invalidResponse.Body.Close()
	if invalidResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("重复本地端口多映射状态 = %d, want %d", invalidResponse.StatusCode, http.StatusBadRequest)
	}

	deleteResponse := doJSONRequest(t, client, http.MethodDelete, ruleURL, nil)
	deleteResponse.Body.Close()
	if deleteResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("按规则 ID 删除状态 = %d, want %d", deleteResponse.StatusCode, http.StatusNoContent)
	}
	assertPortClosed(t, firstLocalPort)
	assertPortClosed(t, movedLocalPort)
}

func doJSONRequest(t *testing.T, client *http.Client, method, url string, payload any) *http.Response {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("%s %s 失败: %v", method, url, err)
	}
	return response
}

func TestServerSettingsAndAdminPortPersistence(t *testing.T) {
	ports := reservePorts(t, 3)
	adminPort := ports[0]
	nextAdminPort := ports[1]
	rulePort := ports[2]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("server.Close() error = %v", err)
		}
		if err := manager.Close(); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	settingsURL := baseURL + "/api/settings"

	absoluteConfigPath, err := filepath.Abs(configPath)
	if err != nil {
		t.Fatal(err)
	}
	readSettings := func() settingsResponse {
		t.Helper()
		response, err := client.Get(settingsURL)
		if err != nil {
			t.Fatalf("读取配置 API 失败: %v", err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("读取配置 API 状态 = %d", response.StatusCode)
		}
		var settings settingsResponse
		if err := json.NewDecoder(response.Body).Decode(&settings); err != nil {
			t.Fatalf("解析配置 API 失败: %v", err)
		}
		return settings
	}

	settings := readSettings()
	if settings.AdminPort != adminPort || settings.ActiveAdminPort != adminPort {
		t.Fatalf("初始配置端口 = %#v", settings)
	}
	if len(settings.AdminProtectionRuleIDs) != 0 || settings.PasswordEnabled {
		t.Fatalf("初始管理安全配置 = %#v", settings)
	}
	if settings.ConfigPath != absoluteConfigPath || settings.GeoIPPath != filepath.Join(filepath.Dir(absoluteConfigPath), "geoip.mmdb") {
		t.Fatalf("配置路径信息 = %#v", settings)
	}

	for _, test := range []struct {
		name    string
		payload map[string]any
		want    int
	}{
		{name: "invalid port", payload: map[string]any{"admin_port": 0}, want: http.StatusBadRequest},
		{name: "unknown field", payload: map[string]any{"admin_port": nextAdminPort, "other": 1}, want: http.StatusBadRequest},
		{name: "missing field", payload: map[string]any{}, want: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := doJSONRequest(t, client, http.MethodPatch, settingsURL, test.payload)
			response.Body.Close()
			if response.StatusCode != test.want {
				t.Fatalf("状态 = %d, want %d", response.StatusCode, test.want)
			}
		})
	}

	createResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", map[string]any{
		"local_port": rulePort,
		"target":     "127.0.0.1:9000",
	})
	createResponse.Body.Close()
	if createResponse.StatusCode != http.StatusCreated {
		t.Fatalf("新增规则状态 = %d, want %d", createResponse.StatusCode, http.StatusCreated)
	}

	conflictRuleResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{"admin_port": rulePort})
	conflictRuleResponse.Body.Close()
	if conflictRuleResponse.StatusCode != http.StatusConflict {
		t.Fatalf("与转发规则端口冲突状态 = %d, want %d", conflictRuleResponse.StatusCode, http.StatusConflict)
	}

	occupied, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(nextAdminPort)))
	if err != nil {
		t.Fatal(err)
	}
	occupiedResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{"admin_port": nextAdminPort})
	occupiedResponse.Body.Close()
	occupied.Close()
	if occupiedResponse.StatusCode != http.StatusConflict {
		t.Fatalf("端口占用状态 = %d, want %d", occupiedResponse.StatusCode, http.StatusConflict)
	}

	updateResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{"admin_port": nextAdminPort})
	var updated settingsResponse
	if err := json.NewDecoder(updateResponse.Body).Decode(&updated); err != nil {
		updateResponse.Body.Close()
		t.Fatal(err)
	}
	updateResponse.Body.Close()
	if updateResponse.StatusCode != http.StatusOK {
		t.Fatalf("保存管理端口状态 = %d, want %d", updateResponse.StatusCode, http.StatusOK)
	}
	if updated.AdminPort != nextAdminPort || updated.ActiveAdminPort != adminPort {
		t.Fatalf("保存管理端口响应 = %#v", updated)
	}
	saved, err := database.LoadConfig()
	if err != nil {
		t.Fatalf("读取保存后的配置失败: %v", err)
	}
	if saved.AdminPort != nextAdminPort {
		t.Fatalf("持久化 admin_port = %d, want %d", saved.AdminPort, nextAdminPort)
	}

	reservedResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", map[string]any{
		"local_port": nextAdminPort,
		"target":     "127.0.0.1:9000",
	})
	reservedResponse.Body.Close()
	if reservedResponse.StatusCode != http.StatusConflict {
		t.Fatalf("新管理端口仍应禁止被规则使用，状态 = %d", reservedResponse.StatusCode)
	}

	revertResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{"admin_port": adminPort})
	var reverted settingsResponse
	if err := json.NewDecoder(revertResponse.Body).Decode(&reverted); err != nil {
		revertResponse.Body.Close()
		t.Fatal(err)
	}
	revertResponse.Body.Close()
	if revertResponse.StatusCode != http.StatusOK {
		t.Fatalf("恢复当前管理端口状态 = %d, want %d", revertResponse.StatusCode, http.StatusOK)
	}
	if reverted.AdminPort != adminPort || reverted.ActiveAdminPort != adminPort {
		t.Fatalf("恢复管理端口响应 = %#v", reverted)
	}
	saved, err = database.LoadConfig()
	if err != nil {
		t.Fatalf("读取恢复后的配置失败: %v", err)
	}
	if saved.AdminPort != adminPort {
		t.Fatalf("恢复后 admin_port = %d, want %d", saved.AdminPort, adminPort)
	}
}

func TestServerManagementPasswordSession(t *testing.T) {
	ports := reservePorts(t, 1)
	adminPort := ports[0]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Close(ctx)
		_ = manager.Close()
	})

	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	settingsURL := baseURL + "/api/settings"
	client := &http.Client{Timeout: 5 * time.Second}

	updateResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{
		"new_password": "secret-123",
	})
	if updateResponse.StatusCode != http.StatusOK {
		t.Fatalf("设置密码状态 = %d", updateResponse.StatusCode)
	}
	var updated settingsResponse
	if err := json.NewDecoder(updateResponse.Body).Decode(&updated); err != nil {
		updateResponse.Body.Close()
		t.Fatal(err)
	}
	updateResponse.Body.Close()
	if !updated.PasswordEnabled {
		t.Fatalf("设置密码响应 = %#v", updated)
	}
	setCookie := updateResponse.Header.Get("Set-Cookie")
	if !strings.Contains(setCookie, sessionCookieName+"=") ||
		!strings.Contains(setCookie, "HttpOnly") ||
		!strings.Contains(setCookie, "SameSite=Strict") {
		t.Fatalf("设置密码后 Cookie = %q", setCookie)
	}
	saved, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if saved.AdminPasswordHash == "" || !forward.VerifyAdminPassword("secret-123", saved.AdminPasswordHash) {
		t.Fatalf("持久化密码哈希无效: %q", saved.AdminPasswordHash)
	}

	freshClient := &http.Client{Timeout: 5 * time.Second}
	rulesResponse, err := freshClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	rulesResponse.Body.Close()
	if rulesResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("未登录访问规则状态 = %d, want %d", rulesResponse.StatusCode, http.StatusUnauthorized)
	}

	sessionResponseValue := func() sessionResponse {
		t.Helper()
		response, err := freshClient.Get(baseURL + "/api/session")
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("读取会话状态 = %d", response.StatusCode)
		}
		var session sessionResponse
		if err := json.NewDecoder(response.Body).Decode(&session); err != nil {
			t.Fatal(err)
		}
		return session
	}
	if session := sessionResponseValue(); session.Authenticated || !session.PasswordEnabled {
		t.Fatalf("未登录会话 = %#v", session)
	}

	wrongLogin := doJSONRequest(t, freshClient, http.MethodPost, baseURL+"/api/login", map[string]any{"password": "wrong-password"})
	wrongLogin.Body.Close()
	if wrongLogin.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误密码状态 = %d, want %d", wrongLogin.StatusCode, http.StatusUnauthorized)
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	authenticatedClient := &http.Client{Timeout: 5 * time.Second, Jar: jar}
	loginResponse := doJSONRequest(t, authenticatedClient, http.MethodPost, baseURL+"/api/login", map[string]any{"password": "secret-123"})
	loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		t.Fatalf("正确密码登录状态 = %d", loginResponse.StatusCode)
	}
	authenticatedRules, err := authenticatedClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	authenticatedRules.Body.Close()
	if authenticatedRules.StatusCode != http.StatusOK {
		t.Fatalf("登录后访问规则状态 = %d", authenticatedRules.StatusCode)
	}

	secondJar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	secondClient := &http.Client{Timeout: 5 * time.Second, Jar: secondJar}
	secondLogin := doJSONRequest(t, secondClient, http.MethodPost, baseURL+"/api/login", map[string]any{"password": "secret-123"})
	secondLogin.Body.Close()
	if secondLogin.StatusCode != http.StatusOK {
		t.Fatalf("第二人登录状态 = %d", secondLogin.StatusCode)
	}
	firstAfterSecondLogin, err := authenticatedClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	firstAfterSecondLogin.Body.Close()
	if firstAfterSecondLogin.StatusCode != http.StatusOK {
		t.Fatalf("第二人登录后第一人会话状态 = %d", firstAfterSecondLogin.StatusCode)
	}
	secondRules, err := secondClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	secondRules.Body.Close()
	if secondRules.StatusCode != http.StatusOK {
		t.Fatalf("第二人访问规则状态 = %d", secondRules.StatusCode)
	}

	missingOldPassword := doJSONRequest(t, authenticatedClient, http.MethodPatch, settingsURL, map[string]any{
		"new_password": "new-secret-456",
	})
	missingOldPassword.Body.Close()
	if missingOldPassword.StatusCode != http.StatusUnauthorized {
		t.Fatalf("缺少旧密码状态 = %d, want %d", missingOldPassword.StatusCode, http.StatusUnauthorized)
	}

	wrongOldPassword := doJSONRequest(t, authenticatedClient, http.MethodPatch, settingsURL, map[string]any{
		"old_password": "wrong-password",
		"new_password": "new-secret-456",
	})
	wrongOldPassword.Body.Close()
	if wrongOldPassword.StatusCode != http.StatusUnauthorized {
		t.Fatalf("错误旧密码状态 = %d, want %d", wrongOldPassword.StatusCode, http.StatusUnauthorized)
	}

	changePasswordResponse := doJSONRequest(t, authenticatedClient, http.MethodPatch, settingsURL, map[string]any{
		"old_password": "secret-123",
		"new_password": "new-secret-456",
	})
	changePasswordResponse.Body.Close()
	if changePasswordResponse.StatusCode != http.StatusOK {
		t.Fatalf("修改密码状态 = %d", changePasswordResponse.StatusCode)
	}
	saved, err = database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !forward.VerifyAdminPassword("new-secret-456", saved.AdminPasswordHash) ||
		forward.VerifyAdminPassword("secret-123", saved.AdminPasswordHash) {
		t.Fatalf("修改后的密码哈希无效: %q", saved.AdminPasswordHash)
	}
	secondAfterPasswordChange, err := secondClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	secondAfterPasswordChange.Body.Close()
	if secondAfterPasswordChange.StatusCode != http.StatusUnauthorized {
		t.Fatalf("修改密码后其他会话状态 = %d, want %d", secondAfterPasswordChange.StatusCode, http.StatusUnauthorized)
	}

	clearResponse := doJSONRequest(t, authenticatedClient, http.MethodPatch, settingsURL, map[string]any{
		"old_password":         "new-secret-456",
		"clear_admin_password": true,
	})
	clearResponse.Body.Close()
	if clearResponse.StatusCode != http.StatusOK {
		t.Fatalf("清除密码状态 = %d", clearResponse.StatusCode)
	}
	saved, err = database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if saved.AdminPasswordHash != "" {
		t.Fatalf("清除密码后仍保留哈希: %q", saved.AdminPasswordHash)
	}
	afterClear, err := freshClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	afterClear.Body.Close()
	if afterClear.StatusCode != http.StatusOK {
		t.Fatalf("清除密码后访问规则状态 = %d", afterClear.StatusCode)
	}
}

func TestServerPersistentLoginAcrossRestartAndToggle(t *testing.T) {
	ports := reservePorts(t, 3)
	database := openTestDatabase(t, filepath.Join(t.TempDir(), "config.db"))
	passwordHash, err := forward.HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	initialConfig := forward.Config{AdminPort: ports[0], AdminPasswordHash: passwordHash, PersistentSessions: true, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	startServer := func(port int, config forward.Config) (*Server, *forward.Manager, string) {
		config.AdminPort = port
		manager := forward.NewManager(logger)
		server := NewServer(manager, database, config, logger)
		if err := server.Start(); err != nil {
			t.Fatalf("server.Start() error = %v", err)
		}
		return server, manager, "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	stopServer := func(server *Server, manager *forward.Manager) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Fatalf("server.Close() error = %v", err)
		}
		if err := manager.Close(); err != nil {
			t.Fatalf("manager.Close() error = %v", err)
		}
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Jar: jar}
	server, manager, baseURL := startServer(ports[0], initialConfig)
	loginResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/login", map[string]any{"password": "secret-123"})
	loginResponse.Body.Close()
	if loginResponse.StatusCode != http.StatusOK {
		t.Fatalf("登录状态 = %d", loginResponse.StatusCode)
	}
	stopServer(server, manager)

	sessions, err := database.LoadAdminSessions(time.Now())
	if err != nil {
		t.Fatalf("LoadAdminSessions() error = %v", err)
	}
	if len(sessions) != 1 {
		t.Fatalf("持久化会话数 = %d, want 1", len(sessions))
	}

	restartedConfig, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	server, manager, baseURL = startServer(ports[1], restartedConfig)
	persistedResponse, err := client.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	persistedResponse.Body.Close()
	if persistedResponse.StatusCode != http.StatusOK {
		t.Fatalf("重启后持久化会话状态 = %d, want %d", persistedResponse.StatusCode, http.StatusOK)
	}

	disableResponse := doJSONRequest(t, client, http.MethodPatch, baseURL+"/api/settings", map[string]any{"persistent_sessions": false})
	var disabledSettings settingsResponse
	if err := json.NewDecoder(disableResponse.Body).Decode(&disabledSettings); err != nil {
		disableResponse.Body.Close()
		t.Fatal(err)
	}
	disableResponse.Body.Close()
	if disableResponse.StatusCode != http.StatusOK || disabledSettings.PersistentSessions {
		t.Fatalf("关闭持久化登录响应 = %d %#v", disableResponse.StatusCode, disabledSettings)
	}
	sessions, err = database.LoadAdminSessions(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if len(sessions) != 0 {
		t.Fatalf("关闭持久化后仍保留会话: %#v", sessions)
	}
	stopServer(server, manager)

	nonPersistentConfig, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	server, manager, baseURL = startServer(ports[2], nonPersistentConfig)
	expiredResponse, err := client.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	expiredResponse.Body.Close()
	if expiredResponse.StatusCode != http.StatusUnauthorized {
		t.Fatalf("关闭持久化并重启后的会话状态 = %d, want %d", expiredResponse.StatusCode, http.StatusUnauthorized)
	}
	stopServer(server, manager)
}

func TestServerManagementProtectionRules(t *testing.T) {
	ports := reservePorts(t, 1)
	adminPort := ports[0]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Close(ctx)
		_ = manager.Close()
	})

	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Jar: jar}

	createProtectionResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/protection-rules", map[string]any{
		"name":       "deny-admin",
		"conditions": []map[string]any{{"type": "all"}},
		"on_match":   map[string]any{"behavior": "deny"},
		"on_miss":    map[string]any{"behavior": "pass"},
	})
	var protectionRule forward.ProtectionRule
	if err := json.NewDecoder(createProtectionResponse.Body).Decode(&protectionRule); err != nil {
		createProtectionResponse.Body.Close()
		t.Fatal(err)
	}
	createProtectionResponse.Body.Close()
	if createProtectionResponse.StatusCode != http.StatusCreated {
		t.Fatalf("新增防护规则状态 = %d", createProtectionResponse.StatusCode)
	}

	settingsURL := baseURL + "/api/settings"
	invalidResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{
		"admin_protection_rule_ids": []int{9999},
	})
	invalidResponse.Body.Close()
	if invalidResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("无效管理防护规则状态 = %d", invalidResponse.StatusCode)
	}

	updateResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{
		"admin_protection_rule_ids": []int{protectionRule.ID},
	})
	var updated settingsResponse
	if err := json.NewDecoder(updateResponse.Body).Decode(&updated); err != nil {
		updateResponse.Body.Close()
		t.Fatal(err)
	}
	updateResponse.Body.Close()
	if updateResponse.StatusCode != http.StatusOK ||
		len(updated.AdminProtectionRuleIDs) != 1 ||
		updated.AdminProtectionRuleIDs[0] != protectionRule.ID {
		t.Fatalf("保存管理防护规则响应 = %d %#v", updateResponse.StatusCode, updated)
	}
	saved, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(saved.AdminProtectionRuleIDs) != 1 || saved.AdminProtectionRuleIDs[0] != protectionRule.ID {
		t.Fatalf("持久化管理防护规则 = %#v", saved.AdminProtectionRuleIDs)
	}

	freshClient := &http.Client{Timeout: 5 * time.Second}
	deniedSession, err := freshClient.Get(baseURL + "/api/session")
	if err != nil {
		t.Fatal(err)
	}
	deniedBody, err := io.ReadAll(deniedSession.Body)
	deniedSession.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if deniedSession.StatusCode != http.StatusForbidden || !bytes.Contains(deniedBody, []byte("deny-admin")) {
		t.Fatalf("管理防护拒绝状态 = %d, body = %q", deniedSession.StatusCode, deniedBody)
	}

	unauthenticatedRules, err := freshClient.Get(baseURL + "/api/rules")
	if err != nil {
		t.Fatal(err)
	}
	unauthenticatedRules.Body.Close()
	if unauthenticatedRules.StatusCode != http.StatusUnauthorized {
		t.Fatalf("无管理会话访问规则状态 = %d, want %d", unauthenticatedRules.StatusCode, http.StatusUnauthorized)
	}

	deleteReferenced := doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/protection-rules/"+strconv.Itoa(protectionRule.ID), nil)
	deleteReferenced.Body.Close()
	if deleteReferenced.StatusCode != http.StatusConflict {
		t.Fatalf("删除管理界面引用的防护规则状态 = %d, want %d", deleteReferenced.StatusCode, http.StatusConflict)
	}

	clearResponse := doJSONRequest(t, client, http.MethodPatch, settingsURL, map[string]any{
		"admin_protection_rule_ids": []int{},
	})
	clearResponse.Body.Close()
	if clearResponse.StatusCode != http.StatusOK {
		t.Fatalf("清除管理防护规则状态 = %d", clearResponse.StatusCode)
	}
	allowedSession, err := freshClient.Get(baseURL + "/api/session")
	if err != nil {
		t.Fatal(err)
	}
	allowedSession.Body.Close()
	if allowedSession.StatusCode != http.StatusOK {
		t.Fatalf("清除管理防护后会话状态 = %d", allowedSession.StatusCode)
	}
}

func TestServerGeoIPUpdateEndpoint(t *testing.T) {
	ports := reservePorts(t, 1)
	adminPort := ports[0]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	updateCalls := 0
	server.geoIPUpdater = func(_ context.Context, path string) (*geoip.DB, error) {
		updateCalls++
		if path != server.geoIPPath() {
			t.Fatalf("更新路径 = %q, want %q", path, server.geoIPPath())
		}
		return nil, nil
	}
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Close(ctx)
		_ = manager.Close()
	})

	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	client := &http.Client{Timeout: 5 * time.Second}
	response, err := client.Post(baseURL+"/api/geoip/update", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	var settings settingsResponse
	if err := json.NewDecoder(response.Body).Decode(&settings); err != nil {
		response.Body.Close()
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusOK || updateCalls != 1 || settings.GeoIPReady {
		t.Fatalf("GeoIP 更新响应 = %d calls=%d settings=%#v", response.StatusCode, updateCalls, settings)
	}

	server.geoIPUpdater = func(context.Context, string) (*geoip.DB, error) {
		return nil, errors.New("download failed")
	}
	failed, err := client.Post(baseURL+"/api/geoip/update", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	failed.Body.Close()
	if failed.StatusCode != http.StatusBadGateway {
		t.Fatalf("GeoIP 更新失败状态 = %d, want %d", failed.StatusCode, http.StatusBadGateway)
	}
}

func TestServerStartsGeoIPBackgroundSync(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: 9090, Rules: []forward.Rule{}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	server := NewServer(manager, database, initialConfig, logger)

	calls := 0
	server.geoIPEnsurer = func(_ context.Context, path string) (*geoip.DB, error) {
		calls++
		if path != server.geoIPPath() {
			t.Fatalf("后台同步路径 = %q, want %q", path, server.geoIPPath())
		}
		return nil, nil
	}

	done := server.StartGeoIPBackgroundSync(context.Background())
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("GeoIP 后台同步未完成")
	}
	if calls != 1 {
		t.Fatalf("GeoIP 后台同步调用次数 = %d, want 1", calls)
	}
}

func verifyForwarding(t *testing.T, localPort int, payload []byte) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)), time.Second)
	if err != nil {
		t.Fatalf("连接转发端口失败: %v", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := connection.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := connection.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	response, err := io.ReadAll(connection)
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	want := append([]byte("received:"), payload...)
	if !bytes.Equal(response, want) {
		t.Fatalf("response = %q, want %q", response, want)
	}
}

func reservePorts(t *testing.T, count int) []int {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	for range count {
		listener, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	for _, listener := range listeners {
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return ports
}

func startHalfCloseServer(t *testing.T) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
	})
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				data, err := io.ReadAll(connection)
				if err != nil {
					return
				}
				connection.Write(append([]byte("received:"), data...))
			}()
		}
	}()
	return listener
}

func TestServerNewRuleCannotUseAdminPort(t *testing.T) {
	ports := reservePorts(t, 2)
	adminPort := ports[0]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	config := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(config); err != nil {
		t.Fatal(err)
	}
	manager := forward.NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.Start(config); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, config, nil)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		server.Close(ctx)
		manager.Close()
	})

	client := &http.Client{Timeout: 3 * time.Second}
	response := doJSONRequest(t, client, http.MethodPost,
		"http://"+net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))+"/api/rules",
		map[string]any{"local_port": adminPort, "target": "127.0.0.1:9000"})
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if response.StatusCode != http.StatusConflict || !strings.Contains(string(body), "admin_port") {
		t.Fatalf("admin 端口冲突响应 = %d %q", response.StatusCode, body)
	}
}

func TestServerUpdatesRulesAndPersistsState(t *testing.T) {
	ports := reservePorts(t, 3)
	adminPort := ports[0]
	localPort := ports[1]
	movedPort := ports[2]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("server.Close() error = %v", err)
		}
		if err := manager.Close(); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	target := startHalfCloseServer(t)

	createResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", map[string]any{
		"name":       "before",
		"local_port": localPort,
		"target":     target.Addr().String(),
	})
	createResponse.Body.Close()
	if createResponse.StatusCode != http.StatusCreated {
		t.Fatalf("新增规则状态 = %d, want %d", createResponse.StatusCode, http.StatusCreated)
	}
	verifyForwarding(t, localPort, []byte("before update"))

	ruleURL := baseURL + "/api/rules/" + strconv.Itoa(localPort)
	disableResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"disabled": true,
	})
	var disabledRule forward.Rule
	if err := json.NewDecoder(disableResponse.Body).Decode(&disabledRule); err != nil {
		t.Fatalf("解析停用响应失败: %v", err)
	}
	disableResponse.Body.Close()
	if disableResponse.StatusCode != http.StatusOK || !disabledRule.Disabled {
		t.Fatalf("停用规则响应 = %d %#v", disableResponse.StatusCode, disabledRule)
	}
	assertPortClosed(t, localPort)
	saved, err := database.LoadConfig()
	if err != nil {
		t.Fatalf("读取停用后的配置失败: %v", err)
	}
	if len(saved.Rules) != 1 || !saved.Rules[0].Disabled {
		t.Fatalf("停用后的持久化规则 = %#v", saved.Rules)
	}

	enableResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"disabled": false,
	})
	enableResponse.Body.Close()
	if enableResponse.StatusCode != http.StatusOK {
		t.Fatalf("启用规则状态 = %d, want %d", enableResponse.StatusCode, http.StatusOK)
	}
	verifyForwarding(t, localPort, []byte("after enable"))

	updateResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"name":       "after",
		"local_port": movedPort,
		"target":     target.Addr().String(),
	})
	var updatedRule forward.Rule
	if err := json.NewDecoder(updateResponse.Body).Decode(&updatedRule); err != nil {
		t.Fatalf("解析修改响应失败: %v", err)
	}
	updateResponse.Body.Close()
	if updateResponse.StatusCode != http.StatusOK ||
		updatedRule.Name != "after" ||
		len(updatedRule.Mappings) != 1 ||
		updatedRule.Mappings[0].LocalPort != movedPort {
		t.Fatalf("修改规则响应 = %d %#v", updateResponse.StatusCode, updatedRule)
	}
	assertPortClosed(t, localPort)
	verifyForwarding(t, movedPort, []byte("after update"))

	saved, err = database.LoadConfig()
	if err != nil {
		t.Fatalf("读取修改后的配置失败: %v", err)
	}
	if len(saved.Rules) != 1 ||
		saved.Rules[0].Name != "after" ||
		len(saved.Rules[0].Mappings) != 1 ||
		saved.Rules[0].Mappings[0].LocalPort != movedPort ||
		saved.Rules[0].Disabled {
		t.Fatalf("修改后的持久化规则 = %#v", saved.Rules)
	}

	adminConflictResponse := doJSONRequest(t, client, http.MethodPatch, baseURL+"/api/rules/"+strconv.Itoa(movedPort), map[string]any{
		"local_port": adminPort,
	})
	adminConflictResponse.Body.Close()
	if adminConflictResponse.StatusCode != http.StatusConflict {
		t.Fatalf("修改为 admin 端口状态 = %d, want %d", adminConflictResponse.StatusCode, http.StatusConflict)
	}

	unknownFieldResponse := doJSONRequest(t, client, http.MethodPatch, baseURL+"/api/rules/"+strconv.Itoa(movedPort), map[string]any{
		"listen": "127.0.0.1:1234",
	})
	unknownFieldResponse.Body.Close()
	if unknownFieldResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("未知字段响应状态 = %d, want %d", unknownFieldResponse.StatusCode, http.StatusBadRequest)
	}

	missingResponse := doJSONRequest(t, client, http.MethodPatch, baseURL+"/api/rules/"+strconv.Itoa(localPort), map[string]any{
		"disabled": true,
	})
	missingResponse.Body.Close()
	if missingResponse.StatusCode != http.StatusNotFound {
		t.Fatalf("修改不存在规则状态 = %d, want %d", missingResponse.StatusCode, http.StatusNotFound)
	}
}

func TestServerManagesProtectionRulesAndRecords(t *testing.T) {
	ports := reservePorts(t, 2)
	adminPort := ports[0]
	localPort := ports[1]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	initialConfig := forward.Config{AdminPort: adminPort, Rules: []forward.Rule{}}
	if err := database.SaveConfig(initialConfig); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(initialConfig); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	server := NewServer(manager, database, initialConfig, logger)
	if err := server.Start(); err != nil {
		t.Fatalf("server.Start() error = %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := server.Close(ctx); err != nil {
			t.Errorf("server.Close() error = %v", err)
		}
		if err := manager.Close(); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})

	client := &http.Client{Timeout: 3 * time.Second}
	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	target := startHalfCloseServer(t)

	createRuleResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/rules", map[string]any{
		"name":       "protected",
		"local_port": localPort,
		"target":     target.Addr().String(),
	})
	createRuleResponse.Body.Close()
	if createRuleResponse.StatusCode != http.StatusCreated {
		t.Fatalf("新增转发规则状态 = %d, want %d", createRuleResponse.StatusCode, http.StatusCreated)
	}

	denyResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/protection-rules", map[string]any{
		"name":       "拒绝本机",
		"conditions": []map[string]any{{"type": "ip", "value": "127.0.0.0/8"}},
		"on_match":   map[string]any{"behavior": "deny"},
		"on_miss":    map[string]any{"behavior": "pass"},
	})
	var denyRule forward.ProtectionRule
	if err := json.NewDecoder(denyResponse.Body).Decode(&denyRule); err != nil {
		t.Fatalf("解析防护规则响应失败: %v", err)
	}
	denyResponse.Body.Close()
	if denyResponse.StatusCode != http.StatusCreated || denyRule.ID == 0 || len(denyRule.Conditions) != 1 || denyRule.Conditions[0].Value != "127.0.0.0/8" || denyRule.OnMatch.Behavior != forward.ProtectionBehaviorDeny {
		t.Fatalf("新增防护规则响应 = %d %#v", denyResponse.StatusCode, denyRule)
	}

	ruleURL := baseURL + "/api/rules/" + strconv.Itoa(localPort)
	attachResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"protection_rule_ids": []int{denyRule.ID},
	})
	attachResponse.Body.Close()
	if attachResponse.StatusCode != http.StatusOK {
		t.Fatalf("引用防护规则状态 = %d, want %d", attachResponse.StatusCode, http.StatusOK)
	}

	saved, err := database.LoadConfig()
	if err != nil {
		t.Fatalf("读取防护配置失败: %v", err)
	}
	if len(saved.ProtectionRules) != 1 || saved.ProtectionRules[0].Conditions[0].Value != "127.0.0.0/8" {
		t.Fatalf("持久化防护规则 = %#v", saved.ProtectionRules)
	}
	if len(saved.Rules) != 1 || len(saved.Rules[0].ProtectionRuleIDs) != 1 || saved.Rules[0].ProtectionRuleIDs[0] != denyRule.ID {
		t.Fatalf("持久化规则引用 = %#v", saved.Rules)
	}

	blockedConnection, dialErr := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)), time.Second)
	if dialErr == nil {
		if err := blockedConnection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if received, readErr := blockedConnection.Read(make([]byte, 1)); readErr == nil || received > 0 {
			blockedConnection.Close()
			t.Fatal("被防护规则拦截的连接不应收到数据")
		}
		blockedConnection.Close()
	}

	records := waitForServerRecords(t, client, baseURL, 1)
	if records[0].Result != forward.RecordResultBlocked || !strings.Contains(records[0].Detail, "拒绝") {
		t.Fatalf("拦截记录 = %#v", records[0])
	}
	if records[0].ClientLocation != "局域网" || records[0].ClientLocationType != forward.ClientLocationTypePrivate {
		t.Fatalf("拦截记录归属地 = %#v", records[0])
	}

	protectionURL := baseURL + "/api/protection-rules/" + strconv.Itoa(denyRule.ID)

	referencedDeleteRequest, err := http.NewRequest(http.MethodDelete, protectionURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	referencedDeleteResponse, err := client.Do(referencedDeleteRequest)
	if err != nil {
		t.Fatalf("删除被引用防护规则失败: %v", err)
	}
	referencedDeleteResponse.Body.Close()
	if referencedDeleteResponse.StatusCode != http.StatusConflict {
		t.Fatalf("删除被引用防护规则状态 = %d, want %d", referencedDeleteResponse.StatusCode, http.StatusConflict)
	}

	detachResponse := doJSONRequest(t, client, http.MethodPatch, ruleURL, map[string]any{
		"protection_rule_ids": []int{},
	})
	var detachedRule forward.Rule
	if err := json.NewDecoder(detachResponse.Body).Decode(&detachedRule); err != nil {
		t.Fatalf("解析移除防护引用响应失败: %v", err)
	}
	detachResponse.Body.Close()
	if detachResponse.StatusCode != http.StatusOK || len(detachedRule.ProtectionRuleIDs) != 0 {
		t.Fatalf("移除防护引用响应 = %d %#v", detachResponse.StatusCode, detachedRule)
	}

	verifyForwarding(t, localPort, []byte("protection reference removed"))
	records = waitForServerRecords(t, client, baseURL, 2)
	if records[0].Result != forward.RecordResultSuccess {
		t.Fatalf("移除防护引用后的转发记录 = %#v", records[0])
	}

	deleteRequest, err := http.NewRequest(http.MethodDelete, protectionURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	deleteResponse, err := client.Do(deleteRequest)
	if err != nil {
		t.Fatalf("删除防护规则失败: %v", err)
	}
	deleteResponse.Body.Close()
	if deleteResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("删除防护规则状态 = %d, want %d", deleteResponse.StatusCode, http.StatusNoContent)
	}

	invalidLimitResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/protection-rules", map[string]any{
		"conditions": []map[string]any{{"type": "all"}},
		"on_match": map[string]any{
			"behavior":   "rate_limit",
			"rate_limit": map[string]any{"window_seconds": 60, "max_attempts": 0},
		},
		"on_miss": map[string]any{"behavior": "pass"},
	})
	invalidLimitResponse.Body.Close()
	if invalidLimitResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("无效频率限制状态 = %d, want %d", invalidLimitResponse.StatusCode, http.StatusBadRequest)
	}

	limitResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/protection-rules", map[string]any{
		"name":       "频率限制",
		"conditions": []map[string]any{{"type": "all"}},
		"on_match": map[string]any{
			"behavior":   "rate_limit",
			"rate_limit": map[string]any{"window_seconds": 60, "max_attempts": 2},
		},
		"on_miss": map[string]any{"behavior": "pass"},
	})
	var limitRule forward.ProtectionRule
	if err := json.NewDecoder(limitResponse.Body).Decode(&limitRule); err != nil {
		t.Fatalf("解析频率限制响应失败: %v", err)
	}
	limitResponse.Body.Close()
	if limitResponse.StatusCode != http.StatusCreated || limitRule.OnMatch.Behavior != forward.ProtectionBehaviorRateLimit || limitRule.OnMatch.RateLimit == nil || limitRule.OnMatch.RateLimit.MaxAttempts != 2 {
		t.Fatalf("新增频率限制响应 = %d %#v", limitResponse.StatusCode, limitRule)
	}

	clearRequest, err := http.NewRequest(http.MethodDelete, baseURL+"/api/records", nil)
	if err != nil {
		t.Fatal(err)
	}
	clearResponse, err := client.Do(clearRequest)
	if err != nil {
		t.Fatalf("清空记录失败: %v", err)
	}
	clearResponse.Body.Close()
	if clearResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("清空记录状态 = %d, want %d", clearResponse.StatusCode, http.StatusNoContent)
	}

	rulesResponse, err := client.Get(baseURL + "/api/protection-rules")
	if err != nil {
		t.Fatalf("读取防护规则失败: %v", err)
	}
	var currentRules []forward.ProtectionRule
	if err := json.NewDecoder(rulesResponse.Body).Decode(&currentRules); err != nil {
		t.Fatalf("解析防护规则列表失败: %v", err)
	}
	rulesResponse.Body.Close()
	if len(currentRules) != 2 ||
		currentRules[0].ID != forward.BuiltinBlacklistRuleID ||
		currentRules[1].OnMatch.Behavior != forward.ProtectionBehaviorRateLimit {
		t.Fatalf("当前防护规则 = %#v", currentRules)
	}

	recordsResponse, err := client.Get(baseURL + "/api/records")
	if err != nil {
		t.Fatalf("读取清空后的记录失败: %v", err)
	}
	var clearedPage forward.ForwardRecordPage
	if err := json.NewDecoder(recordsResponse.Body).Decode(&clearedPage); err != nil {
		t.Fatalf("解析清空后的记录失败: %v", err)
	}
	recordsResponse.Body.Close()
	if len(clearedPage.Records) != 0 || clearedPage.Total != 0 || clearedPage.AllTotal != 0 {
		t.Fatalf("清空后的记录 = %#v", clearedPage)
	}
}

func TestServerBuiltinBlacklistAndDynamicBlacklist(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	adminPort := ports[0]
	localPort := ports[1]
	configPath := filepath.Join(t.TempDir(), "config.db")
	database := openTestDatabase(t, configPath)
	config := forward.Config{
		AdminPort: adminPort,
		Rules: []forward.Rule{{
			Name:              "protected",
			LocalPort:         localPort,
			Target:            target.Addr().String(),
			ProtectionRuleIDs: []int{1},
		}},
		ProtectionRules: []forward.ProtectionRule{{
			ID:         1,
			Name:       "限频自动拉黑",
			Conditions: []forward.ProtectionCondition{{Type: forward.ProtectionConditionAll}},
			OnMatch: forward.ProtectionBranch{
				Behavior: forward.ProtectionBehaviorRateLimit,
				RateLimit: &forward.ProtectionRateLimit{
					WindowSeconds: 60,
					MaxAttempts:   1,
					AutoBlacklist: &forward.AutoBlacklistConfig{Enabled: true, DurationSeconds: 60},
				},
			},
			OnMiss: forward.ProtectionBranch{Behavior: forward.ProtectionBehaviorPass},
		}},
	}
	if err := database.SaveConfig(config); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	manager := forward.NewManager(logger)
	if err := manager.Start(config); err != nil {
		t.Fatal(err)
	}
	server := NewServer(manager, database, config, logger)
	if err := server.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = server.Close(ctx)
		_ = manager.Close()
	})

	baseURL := "http://" + net.JoinHostPort("127.0.0.1", strconv.Itoa(adminPort))
	client := &http.Client{Timeout: 5 * time.Second}

	protectionResponse, err := client.Get(baseURL + "/api/protection-rules")
	if err != nil {
		t.Fatal(err)
	}
	var protectionRules []forward.ProtectionRule
	if err := json.NewDecoder(protectionResponse.Body).Decode(&protectionRules); err != nil {
		protectionResponse.Body.Close()
		t.Fatal(err)
	}
	protectionResponse.Body.Close()
	if len(protectionRules) != 2 ||
		protectionRules[0].ID != forward.BuiltinBlacklistRuleID ||
		protectionRules[0].Name != "黑名单" ||
		protectionRules[0].Conditions[0].Type != forward.ProtectionConditionBlacklist {
		t.Fatalf("内置黑名单规则 = %#v", protectionRules)
	}

	for _, method := range []string{http.MethodPatch, http.MethodDelete} {
		response := doJSONRequest(t, client, method, baseURL+"/api/protection-rules/0", map[string]any{})
		response.Body.Close()
		if response.StatusCode != http.StatusConflict {
			t.Fatalf("%s 内置黑名单规则状态 = %d, want %d", method, response.StatusCode, http.StatusConflict)
		}
	}

	verifyForwarding(t, localPort, []byte("first allowed"))
	blockedConnection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := blockedConnection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if received, readErr := blockedConnection.Read(make([]byte, 1)); readErr == nil || received > 0 {
		blockedConnection.Close()
		t.Fatal("频率超限连接不应收到转发数据")
	}
	blockedConnection.Close()

	updateRuleResponse := doJSONRequest(t, client, http.MethodPatch, baseURL+"/api/rules/"+strconv.Itoa(localPort), map[string]any{
		"protection_rule_ids": []int{forward.BuiltinBlacklistRuleID},
	})
	updateRuleResponse.Body.Close()
	if updateRuleResponse.StatusCode != http.StatusOK {
		t.Fatalf("引用内置黑名单规则状态 = %d", updateRuleResponse.StatusCode)
	}

	builtinBlocked, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := builtinBlocked.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if received, readErr := builtinBlocked.Read(make([]byte, 1)); readErr == nil || received > 0 {
		builtinBlocked.Close()
		t.Fatal("内置黑名单规则不应放行已封禁 IP")
	}
	builtinBlocked.Close()

	blacklistResponse, err := client.Get(baseURL + "/api/blacklist")
	if err != nil {
		t.Fatal(err)
	}
	var entries []forward.BlacklistEntry
	if err := json.NewDecoder(blacklistResponse.Body).Decode(&entries); err != nil {
		blacklistResponse.Body.Close()
		t.Fatal(err)
	}
	blacklistResponse.Body.Close()
	if len(entries) != 1 ||
		entries[0].IP != "127.0.0.1" ||
		entries[0].RuleID != 1 ||
		entries[0].DurationSeconds != 60 ||
		entries[0].Permanent ||
		entries[0].RemainingSeconds <= 0 {
		t.Fatalf("动态黑名单 = %#v", entries)
	}

	removeResponse := doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/blacklist", map[string]any{
		"rule_id": 1,
		"ip":      "127.0.0.1",
	})
	removeResponse.Body.Close()
	if removeResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("解除黑名单状态 = %d", removeResponse.StatusCode)
	}
	verifyForwarding(t, localPort, []byte("allowed after unblock"))

	invalidManualResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/blacklist", map[string]any{
		"ip":               "not-an-ip",
		"duration_seconds": 60,
	})
	invalidManualResponse.Body.Close()
	if invalidManualResponse.StatusCode != http.StatusBadRequest {
		t.Fatalf("无效手动黑名单状态 = %d, want %d", invalidManualResponse.StatusCode, http.StatusBadRequest)
	}

	manualResponse := doJSONRequest(t, client, http.MethodPost, baseURL+"/api/blacklist", map[string]any{
		"ip":               "127.0.0.1",
		"duration_seconds": 0,
	})
	var manualEntry forward.BlacklistEntry
	if err := json.NewDecoder(manualResponse.Body).Decode(&manualEntry); err != nil {
		manualResponse.Body.Close()
		t.Fatal(err)
	}
	manualResponse.Body.Close()
	if manualResponse.StatusCode != http.StatusCreated ||
		manualEntry.IP != "127.0.0.1" ||
		manualEntry.RuleID != forward.ManualBlacklistSourceID ||
		manualEntry.RuleName != "手动添加" ||
		!manualEntry.Manual ||
		!manualEntry.Permanent {
		t.Fatalf("手动黑名单响应 = %d %#v", manualResponse.StatusCode, manualEntry)
	}

	manualBlocked, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(localPort)), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := manualBlocked.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if received, readErr := manualBlocked.Read(make([]byte, 1)); readErr == nil || received > 0 {
		manualBlocked.Close()
		t.Fatal("内置黑名单规则不应放行手动封禁 IP")
	}
	manualBlocked.Close()

	manualListResponse, err := client.Get(baseURL + "/api/blacklist")
	if err != nil {
		t.Fatal(err)
	}
	var manualEntries []forward.BlacklistEntry
	if err := json.NewDecoder(manualListResponse.Body).Decode(&manualEntries); err != nil {
		manualListResponse.Body.Close()
		t.Fatal(err)
	}
	manualListResponse.Body.Close()
	if len(manualEntries) != 1 || !manualEntries[0].Manual {
		t.Fatalf("手动黑名单列表 = %#v", manualEntries)
	}

	removeManualResponse := doJSONRequest(t, client, http.MethodDelete, baseURL+"/api/blacklist", map[string]any{
		"rule_id": forward.ManualBlacklistSourceID,
		"ip":      "127.0.0.1",
	})
	removeManualResponse.Body.Close()
	if removeManualResponse.StatusCode != http.StatusNoContent {
		t.Fatalf("解除手动黑名单状态 = %d", removeManualResponse.StatusCode)
	}
	verifyForwarding(t, localPort, []byte("allowed after manual unblock"))
}

func waitForServerRecords(t *testing.T, client *http.Client, baseURL string, count int) []forward.ForwardRecord {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		response, err := client.Get(baseURL + "/api/records?page=1&page_size=100")
		if err != nil {
			t.Fatalf("读取记录 API 失败: %v", err)
		}
		var page forward.ForwardRecordPage
		err = json.NewDecoder(response.Body).Decode(&page)
		response.Body.Close()
		if err != nil {
			t.Fatalf("解析记录 API 失败: %v", err)
		}
		completed := make([]forward.ForwardRecord, 0, len(page.Records))
		for _, record := range page.Records {
			if record.Result != forward.RecordResultActive {
				completed = append(completed, record)
			}
		}
		if len(completed) >= count {
			return completed
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("等待 %d 条转发记录超时", count)
	return nil
}

func assertPortClosed(t *testing.T, port int) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 300*time.Millisecond)
	if err == nil {
		connection.Close()
		t.Fatalf("端口 %d 仍可连接", port)
	}
}

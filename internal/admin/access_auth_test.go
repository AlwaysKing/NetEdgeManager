package admin

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"netedgemanager/internal/authgate"
	"netedgemanager/internal/forward"
)

func requestAccessAuth(
	server *Server,
	method string,
	path string,
	body string,
) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, bytes.NewBufferString(body))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := httptest.NewRecorder()
	switch {
	case path == "/api/access-auth":
		server.handleAccessAuth(recorder, request)
	case path == "/api/access-auth/bark-test":
		server.handleAccessAuthBarkTest(recorder, request)
	case path == "/api/access-auth/test-page":
		server.handleAccessAuthTestLink(recorder, request)
	case path == "/api/access-auth/users":
		server.handleAccessAuthUsers(recorder, request)
	case strings.HasPrefix(path, "/access-auth-test/"):
		server.handleAccessAuthTestPage(recorder, request)
	default:
		server.handleAccessAuthUser(recorder, request)
	}
	return recorder
}

func TestServerAccessAuthSettingsAndUsers(t *testing.T) {
	database, err := forward.OpenDatabase(filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error = %v", err)
		}
	})
	authManager, err := authgate.NewManager(database.SQLDB(), nil)
	if err != nil {
		t.Fatalf("authgate.NewManager() error = %v", err)
	}
	server := &Server{accessAuthManager: authManager}

	getRecorder := requestAccessAuth(server, http.MethodGet, "/api/access-auth", "")
	if getRecorder.Code != http.StatusOK {
		t.Fatalf("GET 状态=%d body=%q", getRecorder.Code, getRecorder.Body.String())
	}
	var snapshot accessAuthSnapshot
	if err := json.Unmarshal(getRecorder.Body.Bytes(), &snapshot); err != nil {
		t.Fatalf("解析 GET 响应: %v", err)
	}
	if snapshot.UserCount != 0 ||
		len(snapshot.Users) != 0 {
		t.Fatalf("初始认证配置 = %#v", snapshot)
	}

	createPassword := requestAccessAuth(
		server,
		http.MethodPost,
		"/api/access-auth/users",
		`{"username":"alice"}`,
	)
	if createPassword.Code != http.StatusCreated {
		t.Fatalf("创建密码用户状态=%d body=%q", createPassword.Code, createPassword.Body.String())
	}
	var passwordUser authgate.UserView
	if err := json.Unmarshal(createPassword.Body.Bytes(), &passwordUser); err != nil {
		t.Fatal(err)
	}
	if passwordUser.PasswordEnabled || passwordUser.BarkEnabled {
		t.Fatalf("新用户应为未配置状态: %#v", passwordUser)
	}
	configurePassword := requestAccessAuth(
		server,
		http.MethodPatch,
		"/api/access-auth/users/"+strconv.Itoa(passwordUser.ID),
		`{"password_enabled":true,"password":"test-password"}`,
	)
	if configurePassword.Code != http.StatusOK {
		t.Fatalf("配置密码用户状态=%d body=%q", configurePassword.Code, configurePassword.Body.String())
	}
	createBark := requestAccessAuth(
		server,
		http.MethodPost,
		"/api/access-auth/users",
		`{"username":"bob"}`,
	)
	if createBark.Code != http.StatusCreated {
		t.Fatalf("创建 Bark 用户状态=%d body=%q", createBark.Code, createBark.Body.String())
	}
	var barkUser authgate.UserView
	if err := json.Unmarshal(createBark.Body.Bytes(), &barkUser); err != nil {
		t.Fatal(err)
	}
	if barkUser.PasswordEnabled || barkUser.BarkEnabled {
		t.Fatalf("Bark 用户 = %#v", barkUser)
	}
	configureBark := requestAccessAuth(
		server,
		http.MethodPatch,
		"/api/access-auth/users/"+strconv.Itoa(barkUser.ID),
		`{"bark_enabled":true,"bark_url":"https://api.day.app/key"}`,
	)
	if configureBark.Code != http.StatusOK {
		t.Fatalf("配置 Bark 用户状态=%d body=%q", configureBark.Code, configureBark.Body.String())
	}
	if recorder := requestAccessAuth(
		server,
		http.MethodPost,
		"/api/access-auth/users",
		`{"username":"alice"}`,
	); recorder.Code != http.StatusBadRequest {
		t.Fatalf("重复用户名状态=%d body=%q", recorder.Code, recorder.Body.String())
	}
	ttlRecorder := requestAccessAuth(
		server,
		http.MethodPatch,
		"/api/access-auth/users/"+strconv.Itoa(passwordUser.ID),
		`{"token_ttl_seconds":1800}`,
	)
	if ttlRecorder.Code != http.StatusOK {
		t.Fatalf("单独保存 Token 有效期状态=%d body=%q", ttlRecorder.Code, ttlRecorder.Body.String())
	}
	testBarkRecorder := requestAccessAuth(
		server,
		http.MethodPost,
		"/api/access-auth/bark-test",
		`{"bark_url":""}`,
	)
	if testBarkRecorder.Code != http.StatusBadRequest {
		t.Fatalf("无效 Bark 测试地址状态=%d body=%q", testBarkRecorder.Code, testBarkRecorder.Body.String())
	}

	updateUser := requestAccessAuth(
		server,
		http.MethodPatch,
		"/api/access-auth/users/"+strconv.Itoa(passwordUser.ID),
		`{"password":"next-password"}`,
	)
	if updateUser.Code != http.StatusOK {
		t.Fatalf("修改用户状态=%d body=%q", updateUser.Code, updateUser.Body.String())
	}
	deleteRecorder := requestAccessAuth(
		server, http.MethodDelete, "/api/access-auth/users/"+strconv.Itoa(barkUser.ID), "",
	)
	if deleteRecorder.Code != http.StatusNoContent {
		t.Fatalf("删除用户状态=%d body=%q", deleteRecorder.Code, deleteRecorder.Body.String())
	}

	settings := authManager.Settings()
	if settings.UserCount != 1 {
		t.Fatalf("更新后的认证配置 = %#v", settings)
	}
	users := authManager.ListUsers()
	if len(users) != 1 ||
		users[0].Username != "alice" ||
		!users[0].PasswordEnabled ||
		users[0].BarkEnabled ||
		users[0].TokenTTLSeconds != 1800 {
		t.Fatalf("认证用户列表 = %#v", users)
	}
	testLink := requestAccessAuth(
		server, http.MethodPost, "/api/access-auth/test-page", "",
	)
	if testLink.Code != http.StatusOK {
		t.Fatalf("创建测试验证页状态=%d body=%q", testLink.Code, testLink.Body.String())
	}
	var link struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(testLink.Body.Bytes(), &link); err != nil || link.Path == "" {
		t.Fatalf("测试验证页链接 = %q, %v", testLink.Body.String(), err)
	}
	testPage := requestAccessAuth(server, http.MethodGet, link.Path, "")
	if testPage.Code != http.StatusOK ||
		!strings.Contains(testPage.Body.String(), "访问认证") {
		t.Fatalf("测试验证页状态=%d body=%q", testPage.Code, testPage.Body.String())
	}
}

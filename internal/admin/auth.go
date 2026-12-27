package admin

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"netedgemanager/internal/forward"
)

const (
	sessionCookieName = "netedgemanager_session"
	sessionTTL        = 12 * time.Hour
)

type sessionResponse struct {
	Authenticated   bool `json:"authenticated"`
	PasswordEnabled bool `json:"password_enabled"`
}

type managementSession struct {
	clientIP  string
	expiresAt time.Time
}

type sessionStore struct {
	mu         sync.Mutex
	sessions   map[string]managementSession
	database   *forward.Database
	persistent bool
	logger     *slog.Logger
}

func newSessionStore(database *forward.Database, logger *slog.Logger) *sessionStore {
	if logger == nil {
		logger = slog.Default()
	}
	return &sessionStore{
		sessions: make(map[string]managementSession),
		database: database,
		logger:   logger,
	}
}

func sessionTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func (store *sessionStore) initialize(persistent bool, now time.Time) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked(now)
	if store.database == nil {
		store.persistent = persistent
		return nil
	}
	if !persistent {
		if err := store.database.ClearAdminSessions(); err != nil {
			return err
		}
		store.persistent = false
		return nil
	}
	sessions, err := store.database.LoadAdminSessions(now)
	if err != nil {
		return err
	}
	for _, session := range sessions {
		store.sessions[session.TokenHash] = managementSession{clientIP: session.ClientIP, expiresAt: session.ExpiresAt}
	}
	store.persistent = true
	return nil
}

func (store *sessionStore) setPersistent(persistent bool, now time.Time) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	if store.persistent == persistent {
		return nil
	}
	if store.database == nil {
		if persistent {
			return errors.New("配置数据库未初始化")
		}
		store.persistent = false
		return nil
	}
	if !persistent {
		if err := store.database.ClearAdminSessions(); err != nil {
			return err
		}
		store.persistent = false
		return nil
	}
	store.pruneLocked(now)
	sessions := make([]forward.AdminSession, 0, len(store.sessions))
	for tokenHash, session := range store.sessions {
		sessions = append(sessions, forward.AdminSession{TokenHash: tokenHash, ClientIP: session.clientIP, ExpiresAt: session.expiresAt})
	}
	if err := store.database.ReplaceAdminSessions(sessions); err != nil {
		return err
	}
	store.persistent = true
	return nil
}

func (store *sessionStore) create(clientIP string, now time.Time) (string, error) {
	rawToken := make([]byte, 32)
	if _, err := rand.Read(rawToken); err != nil {
		return "", fmt.Errorf("生成管理会话失败: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(rawToken)
	tokenHash := sessionTokenHash(token)
	session := managementSession{
		clientIP:  clientIP,
		expiresAt: now.Add(sessionTTL),
	}
	store.mu.Lock()
	store.pruneLocked(now)
	store.sessions[tokenHash] = session
	persistent := store.persistent
	database := store.database
	store.mu.Unlock()
	if persistent && database != nil {
		if err := database.SaveAdminSession(tokenHash, clientIP, session.expiresAt); err != nil {
			store.mu.Lock()
			delete(store.sessions, tokenHash)
			store.mu.Unlock()
			return "", err
		}
		if err := database.PruneAdminSessions(now); err != nil {
			store.logger.Warn("清理过期管理会话失败", "error", err)
		}
	}
	return token, nil
}

func (store *sessionStore) valid(token, clientIP string, now time.Time) bool {
	if token == "" {
		return false
	}
	tokenHash := sessionTokenHash(token)
	store.mu.Lock()
	session, exists := store.sessions[tokenHash]
	if !exists {
		store.mu.Unlock()
		return false
	}
	if !now.Before(session.expiresAt) {
		delete(store.sessions, tokenHash)
		persistent := store.persistent
		database := store.database
		store.mu.Unlock()
		if persistent && database != nil {
			if err := database.DeleteAdminSession(tokenHash); err != nil {
				store.logger.Warn("删除过期管理会话失败", "error", err)
			}
		}
		return false
	}
	store.mu.Unlock()
	return session.clientIP == clientIP
}

func (store *sessionStore) delete(token string) {
	if token == "" {
		return
	}
	tokenHash := sessionTokenHash(token)
	store.mu.Lock()
	delete(store.sessions, tokenHash)
	persistent := store.persistent
	database := store.database
	store.mu.Unlock()
	if persistent && database != nil {
		if err := database.DeleteAdminSession(tokenHash); err != nil {
			store.logger.Warn("删除管理会话失败", "error", err)
		}
	}
}

func (store *sessionStore) clearExcept(token string) error {
	keepTokenHash := ""
	if token != "" {
		keepTokenHash = sessionTokenHash(token)
	}
	store.mu.Lock()
	for candidate := range store.sessions {
		if candidate != keepTokenHash {
			delete(store.sessions, candidate)
		}
	}
	persistent := store.persistent
	database := store.database
	store.mu.Unlock()
	if persistent && database != nil {
		return database.DeleteOtherAdminSessions(keepTokenHash)
	}
	return nil
}

func (store *sessionStore) pruneLocked(now time.Time) {
	for token, session := range store.sessions {
		if !now.Before(session.expiresAt) {
			delete(store.sessions, token)
		}
	}
}

func isPublicAuthEndpoint(path string) bool {
	return path == "/api/session" || path == "/api/login" || path == "/api/logout"
}

func requestClientIP(request *http.Request) string {
	host, _, err := net.SplitHostPort(request.RemoteAddr)
	if err == nil {
		return host
	}
	return request.RemoteAddr
}

func (server *Server) requiresManagementSession() bool {
	server.configMu.RLock()
	defer server.configMu.RUnlock()
	return server.adminPasswordHash != ""
}

func (server *Server) currentSessionToken(request *http.Request) (string, bool) {
	cookie, err := request.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return "", false
	}
	if !server.sessions.valid(cookie.Value, requestClientIP(request), time.Now()) {
		server.sessions.delete(cookie.Value)
		return "", false
	}
	return cookie.Value, true
}

func (server *Server) hasValidSession(request *http.Request) bool {
	_, valid := server.currentSessionToken(request)
	return valid
}

func (server *Server) createManagementSession(writer http.ResponseWriter, request *http.Request) (string, error) {
	token, err := server.sessions.create(requestClientIP(request), time.Now())
	if err != nil {
		return "", err
	}
	http.SetCookie(writer, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		MaxAge:   int(sessionTTL / time.Second),
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
	return token, nil
}

func clearManagementSessionCookie(writer http.ResponseWriter) {
	http.SetCookie(writer, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func (server *Server) refreshSessionsAfterSettingsChange(writer http.ResponseWriter, request *http.Request) error {
	if !server.requiresManagementSession() {
		return server.sessions.clearExcept("")
	}
	token, valid := server.currentSessionToken(request)
	if !valid {
		var err error
		token, err = server.createManagementSession(writer, request)
		if err != nil {
			return err
		}
	}
	return server.sessions.clearExcept(token)
}

func (server *Server) handleSession(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	writer.Header().Set("Cache-Control", "no-store")

	passwordEnabled := server.configuredAdminPasswordHash() != ""
	if _, valid := server.currentSessionToken(request); valid {
		writeJSON(writer, http.StatusOK, sessionResponse{Authenticated: true, PasswordEnabled: passwordEnabled})
		return
	}
	if passwordEnabled {
		writeJSON(writer, http.StatusOK, sessionResponse{Authenticated: false, PasswordEnabled: true})
		return
	}
	writeJSON(writer, http.StatusOK, sessionResponse{Authenticated: true, PasswordEnabled: false})
}

func (server *Server) adminLoginRegionAllowed(
	clientIP string,
	config forward.AdminLoginRegionProtectionConfig,
) bool {
	if !config.Enabled || len(config.AllowedRegions) == 0 {
		return true
	}
	if server.manager == nil {
		return false
	}
	return server.manager.ClientIPAllowedByRegions(clientIP, config.AllowedRegions, config.AllowLAN)
}

func (server *Server) handleLogin(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	passwordHash := server.configuredAdminPasswordHash()
	if passwordHash == "" {
		writeError(writer, http.StatusBadRequest, "当前未设置访问密码")
		return
	}
	clientIP := requestClientIP(request)
	loginRegionProtection := server.configuredAdminLoginRegionProtection()
	if !server.adminLoginRegionAllowed(clientIP, loginRegionProtection) {
		writeError(writer, http.StatusForbidden, "当前地区不允许登录管理面板")
		return
	}
	loginProtection := server.configuredAdminLoginProtection()
	if server.loginGuard.blocked(clientIP, loginProtection) {
		writeError(writer, http.StatusUnauthorized, "访问密码不正确")
		return
	}

	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var payload struct {
		Password string `json:"password"`
	}
	if err := decoder.Decode(&payload); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析登录请求失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}

	server.loginMu.Lock()
	passwordHash = server.configuredAdminPasswordHash()
	if passwordHash == "" {
		server.loginMu.Unlock()
		writeError(writer, http.StatusBadRequest, "当前未设置访问密码")
		return
	}
	loginRegionProtection = server.configuredAdminLoginRegionProtection()
	if !server.adminLoginRegionAllowed(clientIP, loginRegionProtection) {
		server.loginMu.Unlock()
		writeError(writer, http.StatusForbidden, "当前地区不允许登录管理面板")
		return
	}
	loginProtection = server.configuredAdminLoginProtection()
	if server.loginGuard.blocked(clientIP, loginProtection) {
		server.loginMu.Unlock()
		writeError(writer, http.StatusUnauthorized, "访问密码不正确")
		return
	}
	if !forward.VerifyAdminPassword(payload.Password, passwordHash) {
		server.loginGuard.recordFailure(clientIP, loginProtection)
		server.loginMu.Unlock()
		writeError(writer, http.StatusUnauthorized, "访问密码不正确")
		return
	}
	server.loginGuard.resetFailures(clientIP)
	server.loginMu.Unlock()

	if _, err := server.createManagementSession(writer, request); err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, sessionResponse{Authenticated: true, PasswordEnabled: true})
}

func (server *Server) handleLogout(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if token, err := request.Cookie(sessionCookieName); err == nil {
		server.sessions.delete(token.Value)
	}
	clearManagementSessionCookie(writer)
	writer.WriteHeader(http.StatusNoContent)
}

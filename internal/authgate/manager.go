package authgate

import (
	"bytes"
	"crypto/hmac"
	rand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"

	"netedgemanager/internal/forward"
)

const (
	HeaderName               = "X-Access-Token"
	CookieName               = "netedgemanager_access"
	ChallengeTTL             = 5 * time.Minute
	DefaultTokenTTLSeconds   = 12 * 60 * 60
	MinTokenTTLSeconds       = 60
	MaxTokenTTLSeconds       = 30 * 24 * 60 * 60
	BarkCodeExpiry           = time.Minute
	BarkCodeCooldown         = 30 * time.Second
	BarkCodeLength           = 4
	challengePathPrefix      = "/.netedgemanager-auth/"
	maxChallengeBody         = 4096
	barkRequestTimeout       = 10 * time.Second
	barkNotificationTitle    = "网络边界管理"
	maxBarkResponseBodyBytes = 4096
)

// Settings 描述认证管理全局配置。
type Settings struct {
	HeaderName string `json:"header_name"`
	CookieName string `json:"cookie_name"`
	UserCount  int    `json:"user_count"`
}

// ProtectionBlacklistProvider 提供防护规则动态黑名单的写入和检查能力。
type ProtectionBlacklistProvider interface {
	AddAutomaticBlacklistEntry(ruleID int, ruleName, clientIP string, durationSeconds int, now time.Time) bool
	RuleBlacklistActive(ruleID int, clientIP string, now time.Time) bool
}

type config struct {
	signingKey []byte
}

type challenge struct {
	port         int
	protocol     string
	host         string
	originalURL  string
	authRuleID   int
	authRuleName string
	authConfig   forward.ProtectionAuthConfig
	expiresAt    time.Time
}

type authFailureKey struct {
	ruleID int
	client string
}

type authFailure struct {
	first  time.Time
	count  int
	window time.Duration
}

type otpState struct {
	codeMAC    []byte
	expiresAt  time.Time
	nextSendAt time.Time
}

type tokenClaims struct {
	userID       int
	tokenVersion int
	expiresAt    int64
}

// Manager 管理认证用户、短期挑战、验证码和访问 Token。
type Manager struct {
	database   *sql.DB
	logger     *slog.Logger
	barkClient *http.Client
	now        func() time.Time

	mu                  sync.Mutex
	config              config
	users               map[int]*authUser
	usernameIDs         map[string]int
	challenges          map[string]*challenge
	failures            map[authFailureKey]authFailure
	otps                map[int]*otpState
	protectionBlacklist ProtectionBlacklistProvider
}

// NewManager 初始化认证配置表和认证用户表。
func NewManager(database *sql.DB, logger *slog.Logger) (*Manager, error) {
	if database == nil {
		return nil, errors.New("认证管理数据库未初始化")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if _, err := database.Exec(`CREATE TABLE IF NOT EXISTS access_auth_config (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		password_hash TEXT NOT NULL DEFAULT '',
		token_ttl_seconds INTEGER NOT NULL,
		signing_key BLOB NOT NULL,
		updated_at INTEGER NOT NULL
	)`); err != nil {
		return nil, fmt.Errorf("初始化认证管理配置表: %w", err)
	}
	if err := ensureAuthUsersSchema(database); err != nil {
		return nil, err
	}

	signingKey, err := randomBytes(32)
	if err != nil {
		return nil, fmt.Errorf("生成认证 Token 签名密钥: %w", err)
	}
	if _, err := database.Exec(
		`INSERT INTO access_auth_config (
			id, password_hash, token_ttl_seconds, signing_key, updated_at
		) VALUES (1, '', ?, ?, ?) ON CONFLICT(id) DO NOTHING`,
		DefaultTokenTTLSeconds,
		signingKey,
		time.Now().Unix(),
	); err != nil {
		return nil, fmt.Errorf("创建默认认证管理配置: %w", err)
	}

	var loaded config
	if err := database.QueryRow(
		`SELECT signing_key FROM access_auth_config WHERE id = 1`,
	).Scan(&loaded.signingKey); err != nil {
		return nil, fmt.Errorf("读取认证管理配置: %w", err)
	}
	if len(loaded.signingKey) < 32 {
		return nil, errors.New("认证管理配置中的签名密钥无效")
	}
	users, usernameIDs, err := loadAuthUsers(database)
	if err != nil {
		return nil, err
	}

	return &Manager{
		database:    database,
		logger:      logger,
		barkClient:  &http.Client{Timeout: barkRequestTimeout},
		now:         time.Now,
		config:      loaded,
		users:       users,
		usernameIDs: usernameIDs,
		challenges:  make(map[string]*challenge),
		failures:    make(map[authFailureKey]authFailure),
		otps:        make(map[int]*otpState),
	}, nil
}

func (manager *Manager) nowTime() time.Time {
	if manager.now != nil {
		return manager.now()
	}
	return time.Now()
}

// SetProtectionBlacklistProvider 设置用于记录认证失败自动拉黑的黑名单提供器。
func (manager *Manager) SetProtectionBlacklistProvider(provider ProtectionBlacklistProvider) {
	manager.mu.Lock()
	manager.protectionBlacklist = provider
	manager.mu.Unlock()
}

func normalizeProtectionAuthConfig(config forward.ProtectionAuthConfig) forward.ProtectionAuthConfig {
	if !config.Enabled() {
		return forward.ProtectionAuthConfig{}
	}
	if config.AutoBlacklist != nil {
		autoBlacklist := *config.AutoBlacklist
		if autoBlacklist.Enabled {
			config.AutoBlacklist = &autoBlacklist
		} else {
			config.AutoBlacklist = nil
		}
	}
	return config
}

// Settings 返回当前认证管理全局配置。
func (manager *Manager) Settings() Settings {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	return manager.settingsLocked()
}

func (manager *Manager) settingsLocked() Settings {
	return Settings{
		HeaderName: HeaderName,
		CookieName: CookieName,
		UserCount:  len(manager.users),
	}
}

// ValidRequest 判断请求是否携带仍有效的访问 Token。
func (manager *Manager) ValidRequest(request *http.Request) bool {
	manager.mu.Lock()
	signingKey := append([]byte(nil), manager.config.signingKey...)
	now := manager.nowTime()
	manager.mu.Unlock()

	tokens := requestTokens(request)
	for _, token := range tokens {
		claims, ok := parseToken(token, signingKey, now)
		if !ok {
			continue
		}
		manager.mu.Lock()
		user, exists := manager.users[claims.userID]
		valid := exists && user.TokenVersion == claims.tokenVersion
		manager.mu.Unlock()
		if valid {
			return true
		}
	}
	return false
}

func requestTokens(request *http.Request) []string {
	tokens := make([]string, 0, 3)
	if token := strings.TrimSpace(request.Header.Get(HeaderName)); token != "" {
		tokens = append(tokens, token)
	}
	authorization := strings.TrimSpace(request.Header.Get("Authorization"))
	if len(authorization) > len("Bearer ") &&
		strings.EqualFold(authorization[:len("Bearer ")], "Bearer ") {
		if token := strings.TrimSpace(authorization[len("Bearer "):]); token != "" {
			tokens = append(tokens, token)
		}
	}
	if cookie, err := request.Cookie(CookieName); err == nil && cookie.Value != "" {
		tokens = append(tokens, cookie.Value)
	}
	return tokens
}

// StripRequestCredentials 从转发给上游的请求中移除网关自身的认证凭据。
func (manager *Manager) StripRequestCredentials(request *http.Request) {
	request.Header.Del(HeaderName)
	authorization := strings.TrimSpace(request.Header.Get("Authorization"))
	if len(authorization) > len("Bearer ") &&
		strings.EqualFold(authorization[:len("Bearer ")], "Bearer ") {
		token := strings.TrimSpace(authorization[len("Bearer "):])
		manager.mu.Lock()
		signingKey := append([]byte(nil), manager.config.signingKey...)
		now := manager.nowTime()
		manager.mu.Unlock()
		if _, ok := parseToken(token, signingKey, now); ok {
			request.Header.Del("Authorization")
		}
	}
	stripCookie(request, CookieName)
}

// CreateChallenge 为一次认证跳转创建同源随机 Challenge。
func (manager *Manager) CreateChallenge(
	port int,
	protocol string,
	host string,
	originalURL string,
	authRuleID int,
	authRuleName string,
	authConfig forward.ProtectionAuthConfig,
) (string, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	now := manager.nowTime()
	manager.pruneLocked(now)

	rawID, err := randomBytes(24)
	if err != nil {
		return "", fmt.Errorf("生成认证页面地址: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(rawID)
	manager.challenges[id] = &challenge{
		port:         port,
		protocol:     protocol,
		host:         requestHost(host),
		originalURL:  originalURL,
		authRuleID:   authRuleID,
		authRuleName: authRuleName,
		authConfig:   normalizeProtectionAuthConfig(authConfig),
		expiresAt:    now.Add(ChallengeTTL),
	}

	location := url.URL{
		Scheme:   protocol,
		Host:     host,
		Path:     challengePathPrefix + id,
		RawQuery: url.Values{"return_to": {originalURL}}.Encode(),
	}
	return location.String(), nil
}

// CreateTestChallenge 为认证管理页创建一个独立测试 Challenge。
func (manager *Manager) CreateTestChallenge(returnURL string) (string, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	now := manager.nowTime()
	manager.pruneLocked(now)

	rawID, err := randomBytes(24)
	if err != nil {
		return "", fmt.Errorf("生成测试认证页面地址: %w", err)
	}
	id := base64.RawURLEncoding.EncodeToString(rawID)
	manager.challenges[id] = &challenge{
		port:        0,
		protocol:    "test",
		host:        "test",
		originalURL: returnURL,
		expiresAt:   now.Add(ChallengeTTL),
	}
	return id, nil
}

// ServeChallenge 在认证 Challenge 命中时直接返回验证页或处理验证提交。
func (manager *Manager) ServeChallenge(
	writer http.ResponseWriter,
	request *http.Request,
	port int,
	protocol string,
) (int, string, string, bool) {
	id, exists := challengeID(request.URL.Path)
	if !exists {
		return 0, "", "", false
	}
	host := strings.ToLower(requestHost(request.Host))
	now := manager.nowTime()
	manager.mu.Lock()
	manager.pruneLocked(now)
	current, matched := manager.activeChallengeLocked(id, port, protocol, host, now)
	authRuleID := 0
	authRuleName := ""
	originalURL := ""
	if matched {
		authRuleID = current.authRuleID
		authRuleName = current.authRuleName
		originalURL = current.originalURL
	}
	manager.mu.Unlock()
	if !matched {
		return 0, "", "", false
	}
	return authRuleID, authRuleName, originalURL, manager.serveChallenge(writer, request, id, port, protocol, host)
}

// ServeTestChallenge 提供认证管理页发起的测试验证页面。
func (manager *Manager) ServeTestChallenge(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
) bool {
	if id == "" || strings.Contains(id, "/") || len(id) > 64 {
		return false
	}
	now := manager.nowTime()
	manager.mu.Lock()
	manager.pruneLocked(now)
	_, matched := manager.activeChallengeLocked(id, 0, "test", "test", now)
	manager.mu.Unlock()
	if !matched {
		return false
	}
	return manager.serveChallenge(writer, request, id, 0, "test", "test")
}

func (manager *Manager) serveChallenge(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
	port int,
	protocol string,
	host string,
) bool {
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

	clientKey := requestHost(request.RemoteAddr)
	now := manager.nowTime()
	manager.mu.Lock()
	manager.pruneLocked(now)
	current, active := manager.activeChallengeLocked(id, port, protocol, host, now)
	if !active {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusGone, map[string]string{"error": "认证页面已失效，请重新访问原页面"})
		return true
	}
	if manager.challengeBlockedLocked(current, clientKey, now) {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证失败"})
		return true
	}
	manager.mu.Unlock()

	if request.Method != http.MethodPost {
		if request.Method != http.MethodGet && request.Method != http.MethodHead {
			writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
			http.Error(writer, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return true
		}
		writer.Header().Set("Content-Type", "text/html; charset=utf-8")
		if request.Method != http.MethodHead {
			_, _ = writer.Write(verificationPageHTML)
		}
		return true
	}

	request.Body = http.MaxBytesReader(writer, request.Body, maxChallengeBody)
	var payload struct {
		Action   string `json:"action"`
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	decoder := json.NewDecoder(request.Body)
	if err := decoder.Decode(&payload); err != nil {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "验证请求格式无效"})
		return true
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "验证请求只能包含一个 JSON 对象"})
		return true
	}

	switch strings.ToLower(strings.TrimSpace(payload.Action)) {
	case "lookup":
		manager.handleLookup(writer, id, port, protocol, host, payload.Username, clientKey)
	case "password":
		manager.handlePassword(
			writer, request, id, port, protocol, host,
			payload.Username, payload.Password, clientKey,
		)
	case "send_code":
		manager.handleSendBarkCode(
			writer, request, id, port, protocol, host,
			payload.Username, clientKey,
		)
	case "verify_code":
		manager.handleVerifyBarkCode(
			writer, request, id, port, protocol, host,
			payload.Username, payload.Code, clientKey,
		)
	default:
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "不支持的认证操作"})
	}
	return true
}

func (manager *Manager) handleLookup(
	writer http.ResponseWriter,
	id string,
	port int,
	protocol string,
	host string,
	username string,
	clientKey string,
) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	now := manager.nowTime()
	current, active := manager.activeChallengeLocked(id, port, protocol, host, now)
	if !active {
		writeJSON(writer, http.StatusGone, map[string]string{"error": "认证页面已失效，请重新访问原页面"})
		return
	}
	if manager.challengeBlockedLocked(current, clientKey, now) {
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证失败"})
		return
	}
	user := manager.findUserByUsernameLocked(username)
	displayName := strings.TrimSpace(username)
	methods := []string{MethodPassword}
	if user != nil && user.BarkURL != "" {
		methods = append(methods, MethodBark)
	}
	if user != nil {
		displayName = user.Username
	}
	writeJSON(writer, http.StatusOK, map[string]any{
		"username": displayName,
		"methods":  methods,
	})
}

func (manager *Manager) handlePassword(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
	port int,
	protocol string,
	host string,
	username string,
	password string,
	clientKey string,
) {
	manager.mu.Lock()
	now := manager.nowTime()
	current, active := manager.activeChallengeLocked(id, port, protocol, host, now)
	if !active {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusGone, map[string]string{"error": "认证页面已失效，请重新访问原页面"})
		return
	}
	if manager.challengeBlockedLocked(current, clientKey, now) {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证失败"})
		return
	}
	user := manager.findUserByUsernameLocked(username)
	if user == nil || user.PasswordHash == "" {
		manager.recordFailureLocked(current.authRuleID, current.authRuleName, clientKey, current.authConfig, now)
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "用户名或密码不正确"})
		return
	}
	if !forward.VerifyAdminPassword(password, user.PasswordHash) {
		manager.recordFailureLocked(current.authRuleID, current.authRuleName, clientKey, current.authConfig, now)
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "用户名或密码不正确"})
		return
	}

	userID := user.ID
	tokenVersion := user.TokenVersion
	originalURL := current.originalURL
	signingKey := append([]byte(nil), manager.config.signingKey...)
	tokenTTL := user.TokenTTLSeconds
	delete(manager.challenges, id)
	delete(manager.otps, userID)
	delete(manager.failures, authFailureKey{ruleID: current.authRuleID, client: clientKey})
	manager.mu.Unlock()
	if protocol == "test" {
		writeJSON(writer, http.StatusOK, map[string]any{
			"success": true,
			"test":    true,
			"message": "验证通过",
		})
		return
	}
	manager.finishAuthentication(
		writer, request, originalURL, userID, tokenVersion,
		signingKey, tokenTTL, now,
	)
}

func (manager *Manager) handleSendBarkCode(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
	port int,
	protocol string,
	host string,
	username string,
	clientKey string,
) {
	code, err := generateBarkCode()
	if err != nil {
		manager.logger.Error("生成 Bark 验证码失败", "error", err)
		writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "生成验证码失败"})
		return
	}

	manager.mu.Lock()
	now := manager.nowTime()
	current, active := manager.activeChallengeLocked(id, port, protocol, host, now)
	if !active {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusGone, map[string]string{"error": "认证页面已失效，请重新访问原页面"})
		return
	}
	if manager.challengeBlockedLocked(current, clientKey, now) {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证失败"})
		return
	}
	user := manager.findUserByUsernameLocked(username)
	if user == nil {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusNotFound, map[string]string{"error": "用户名不存在"})
		return
	}
	if user.BarkURL == "" {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "该用户不是 Bark 认证用户"})
		return
	}
	previous := cloneOTPState(manager.otps[user.ID])
	if previous != nil && now.Before(previous.nextSendAt) {
		retryAfter := int((previous.nextSendAt.Sub(now) + time.Second - 1) / time.Second)
		manager.mu.Unlock()
		writeJSON(writer, http.StatusTooManyRequests, map[string]any{
			"error":       "验证码发送过于频繁，请稍后再试",
			"retry_after": retryAfter,
		})
		return
	}
	reservation := &otpState{nextSendAt: now.Add(BarkCodeCooldown)}
	manager.otps[user.ID] = reservation
	userID := user.ID
	userVersion := user.TokenVersion
	barkURL := user.BarkURL
	signingKey := append([]byte(nil), manager.config.signingKey...)
	manager.mu.Unlock()

	if err := manager.sendBarkCode(barkURL, code); err != nil {
		manager.mu.Lock()
		if currentUser, exists := manager.users[userID]; exists &&
			currentUser.TokenVersion == userVersion &&
			manager.otps[userID] == reservation {
			if previous == nil {
				delete(manager.otps, userID)
			} else {
				manager.otps[userID] = previous
			}
		}
		manager.mu.Unlock()
		manager.logger.Warn("发送 Bark 认证验证码失败", "user_id", userID, "error", err)
		writeJSON(writer, http.StatusBadGateway, map[string]string{"error": "Bark 通知发送失败，请检查 Bark 地址"})
		return
	}

	manager.mu.Lock()
	now = manager.nowTime()
	current, active = manager.activeChallengeLocked(id, port, protocol, host, now)
	if !active {
		if manager.otps[userID] == reservation {
			delete(manager.otps, userID)
		}
		manager.mu.Unlock()
		writeJSON(writer, http.StatusGone, map[string]string{"error": "认证页面已失效，请重新访问原页面"})
		return
	}
	if manager.challengeBlockedLocked(current, clientKey, now) {
		if manager.otps[userID] == reservation {
			delete(manager.otps, userID)
		}
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证失败"})
		return
	}
	currentUser, exists := manager.users[userID]
	if !exists || currentUser.TokenVersion != userVersion || currentUser.BarkURL == "" {
		if manager.otps[userID] == reservation {
			delete(manager.otps, userID)
		}
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证用户配置已变化，请重新验证"})
		return
	}
	if manager.otps[userID] != reservation {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证请求已变化，请重新验证"})
		return
	}
	manager.otps[userID] = &otpState{
		codeMAC:    manager.otpMACLocked(signingKey, userID, code),
		expiresAt:  now.Add(BarkCodeExpiry),
		nextSendAt: now.Add(BarkCodeCooldown),
	}
	manager.mu.Unlock()
	writeJSON(writer, http.StatusOK, map[string]any{
		"sent":         true,
		"expires_in":   int(BarkCodeExpiry / time.Second),
		"resend_after": int(BarkCodeCooldown / time.Second),
	})
}

func (manager *Manager) handleVerifyBarkCode(
	writer http.ResponseWriter,
	request *http.Request,
	id string,
	port int,
	protocol string,
	host string,
	username string,
	code string,
	clientKey string,
) {
	code = strings.TrimSpace(code)

	manager.mu.Lock()
	now := manager.nowTime()
	currentChallenge, active := manager.activeChallengeLocked(id, port, protocol, host, now)
	if !active {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusGone, map[string]string{"error": "认证页面已失效，请重新访问原页面"})
		return
	}
	if manager.challengeBlockedLocked(currentChallenge, clientKey, now) {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "认证失败"})
		return
	}
	if len(code) != BarkCodeLength || strings.IndexFunc(code, func(value rune) bool {
		return value < '0' || value > '9'
	}) >= 0 {
		manager.mu.Unlock()
		writeJSON(writer, http.StatusBadRequest, map[string]string{"error": "请输入 4 位数字验证码"})
		return
	}
	user := manager.findUserByUsernameLocked(username)
	if user == nil || user.BarkURL == "" {
		manager.recordFailureLocked(currentChallenge.authRuleID, currentChallenge.authRuleName, clientKey, currentChallenge.authConfig, now)
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "验证码不正确"})
		return
	}
	state := manager.otps[user.ID]
	if state == nil || state.codeMAC == nil || !now.Before(state.expiresAt) {
		if state != nil && state.codeMAC != nil && !now.Before(state.expiresAt) {
			delete(manager.otps, user.ID)
		}
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "验证码不存在或已过期"})
		return
	}
	expected := manager.otpMACLocked(manager.config.signingKey, user.ID, code)
	if subtle.ConstantTimeCompare(state.codeMAC, expected) != 1 {
		manager.recordFailureLocked(currentChallenge.authRuleID, currentChallenge.authRuleName, clientKey, currentChallenge.authConfig, now)
		manager.mu.Unlock()
		writeJSON(writer, http.StatusUnauthorized, map[string]string{"error": "验证码不正确"})
		return
	}

	userID := user.ID
	tokenVersion := user.TokenVersion
	originalURL := currentChallenge.originalURL
	signingKey := append([]byte(nil), manager.config.signingKey...)
	tokenTTL := user.TokenTTLSeconds
	delete(manager.challenges, id)
	delete(manager.otps, userID)
	delete(manager.failures, authFailureKey{ruleID: currentChallenge.authRuleID, client: clientKey})
	manager.mu.Unlock()
	if protocol == "test" {
		writeJSON(writer, http.StatusOK, map[string]any{
			"success": true,
			"test":    true,
			"message": "验证通过",
		})
		return
	}
	manager.finishAuthentication(
		writer, request, originalURL, userID, tokenVersion,
		signingKey, tokenTTL, now,
	)
}

func (manager *Manager) finishAuthentication(
	writer http.ResponseWriter,
	request *http.Request,
	originalURL string,
	userID int,
	tokenVersion int,
	signingKey []byte,
	tokenTTL int,
	now time.Time,
) {
	token, err := createToken(
		signingKey,
		userID,
		tokenVersion,
		now.Add(time.Duration(tokenTTL)*time.Second),
	)
	if err != nil {
		manager.logger.Error("签发反向代理访问 Token 失败", "user_id", userID, "error", err)
		writeJSON(writer, http.StatusInternalServerError, map[string]string{"error": "签发访问 Token 失败"})
		return
	}
	http.SetCookie(writer, &http.Cookie{
		Name:     CookieName,
		Value:    token,
		Path:     "/",
		Domain:   cookieDomain(request.Host),
		MaxAge:   tokenTTL,
		HttpOnly: true,
		Secure:   request.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
	writeJSON(writer, http.StatusOK, map[string]string{"redirect_url": originalURL})
}

func (manager *Manager) activeChallengeLocked(
	id string,
	port int,
	protocol string,
	host string,
	now time.Time,
) (*challenge, bool) {
	current, exists := manager.challenges[id]
	if !exists ||
		current.port != port ||
		current.protocol != protocol ||
		current.host != strings.ToLower(requestHost(host)) ||
		!now.Before(current.expiresAt) {
		return nil, false
	}
	return current, true
}

func (manager *Manager) challengeBlockedLocked(current *challenge, clientKey string, now time.Time) bool {
	if current == nil || !current.authConfig.Enabled() {
		return false
	}
	if manager.protectionBlacklist != nil &&
		manager.protectionBlacklist.RuleBlacklistActive(current.authRuleID, clientKey, now) {
		return true
	}
	return manager.failureBlockedLocked(current.authRuleID, clientKey, current.authConfig, now)
}

func (manager *Manager) failureBlockedLocked(
	ruleID int,
	clientKey string,
	config forward.ProtectionAuthConfig,
	now time.Time,
) bool {
	config = normalizeProtectionAuthConfig(config)
	if !config.Enabled() {
		return false
	}
	failure, blocked := manager.failures[authFailureKey{ruleID: ruleID, client: clientKey}]
	window := time.Duration(config.FailureWindowSeconds) * time.Second
	return blocked && failure.count >= config.MaxFailures && now.Sub(failure.first) < window
}

func (manager *Manager) recordFailureLocked(
	ruleID int,
	ruleName string,
	clientKey string,
	config forward.ProtectionAuthConfig,
	now time.Time,
) {
	config = normalizeProtectionAuthConfig(config)
	if !config.Enabled() {
		return
	}
	key := authFailureKey{ruleID: ruleID, client: clientKey}
	window := time.Duration(config.FailureWindowSeconds) * time.Second
	failure := manager.failures[key]
	if failure.first.IsZero() || now.Sub(failure.first) >= window {
		failure = authFailure{first: now, window: window}
	}
	failure.count++
	failure.window = window
	manager.failures[key] = failure

	if failure.count < config.MaxFailures {
		return
	}
	autoBlacklist := config.AutoBlacklist
	if autoBlacklist == nil || !autoBlacklist.Enabled || manager.protectionBlacklist == nil {
		return
	}
	if manager.protectionBlacklist.AddAutomaticBlacklistEntry(
		ruleID,
		ruleName,
		clientKey,
		autoBlacklist.DurationSeconds,
		now,
	) {
		delete(manager.failures, key)
	}
}

func (manager *Manager) pruneLocked(now time.Time) {
	for id, candidate := range manager.challenges {
		if !now.Before(candidate.expiresAt) {
			delete(manager.challenges, id)
		}
	}
	for key, failure := range manager.failures {
		window := failure.window
		if window <= 0 {
			window = time.Duration(forward.DefaultAuthFailureWindowSeconds) * time.Second
		}
		if now.Sub(failure.first) >= window {
			delete(manager.failures, key)
		}
	}
	for userID, state := range manager.otps {
		if !state.expiresAt.IsZero() && !now.Before(state.expiresAt) {
			delete(manager.otps, userID)
		}
	}
}

func (manager *Manager) sendBarkCode(baseURL string, code string) error {
	return manager.sendBarkNotification(baseURL, code)
}

// TestBark 向指定 Bark 地址发送一条测试通知。
func (manager *Manager) TestBark(baseURL string) error {
	normalized, err := normalizeBarkURL(baseURL)
	if err != nil {
		return err
	}
	return manager.sendBarkNotification(normalized, "测试通知")
}

func (manager *Manager) sendBarkNotification(baseURL string, message string) error {
	target, err := url.Parse(baseURL)
	if err != nil {
		return err
	}
	deviceKey, pushURL := barkPushEndpoint(target)
	payload, err := json.Marshal(struct {
		DeviceKey string `json:"device_key,omitempty"`
		Title     string `json:"title"`
		Body      string `json:"body"`
	}{
		DeviceKey: deviceKey,
		Title:     barkNotificationTitle,
		Body:      message,
	})
	if err != nil {
		return err
	}
	request, err := http.NewRequest(http.MethodPost, pushURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := manager.barkClient.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxBarkResponseBodyBytes))
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Bark 返回状态码 %d", response.StatusCode)
	}
	return nil
}

func barkPushEndpoint(target *url.URL) (string, string) {
	endpoint := *target
	trimmedPath := strings.Trim(endpoint.Path, "/")
	if trimmedPath == "" {
		return "", endpoint.String()
	}
	segments := strings.Split(trimmedPath, "/")
	deviceKey := segments[len(segments)-1]
	prefix := segments[:len(segments)-1]
	prefix = append(prefix, "push")
	endpoint.Path = "/" + strings.Join(prefix, "/")
	return deviceKey, endpoint.String()
}

func (manager *Manager) otpMACLocked(signingKey []byte, userID int, code string) []byte {
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write([]byte(fmt.Sprintf("%d:%s", userID, code)))
	return mac.Sum(nil)
}

func cloneOTPState(state *otpState) *otpState {
	if state == nil {
		return nil
	}
	cloned := *state
	cloned.codeMAC = append([]byte(nil), state.codeMAC...)
	return &cloned
}

func generateBarkCode() (string, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(10000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%04d", value.Int64()), nil
}

func challengeID(path string) (string, bool) {
	if !strings.HasPrefix(path, challengePathPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(path, challengePathPrefix)
	if id == "" || strings.Contains(id, "/") || len(id) > 64 {
		return "", false
	}
	return id, true
}

func createToken(signingKey []byte, userID int, tokenVersion int, expiresAt time.Time) (string, error) {
	nonce, err := randomBytes(18)
	if err != nil {
		return "", err
	}
	payload := fmt.Sprintf(
		"v2:%d:%d:%d:%s",
		expiresAt.Unix(),
		userID,
		tokenVersion,
		base64.RawURLEncoding.EncodeToString(nonce),
	)
	encodedPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write([]byte(encodedPayload))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encodedPayload + "." + signature, nil
}

func parseToken(token string, signingKey []byte, now time.Time) (tokenClaims, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return tokenClaims{}, false
	}
	mac := hmac.New(sha256.New, signingKey)
	_, _ = mac.Write([]byte(parts[0]))
	expected := mac.Sum(nil)
	actual, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || subtle.ConstantTimeCompare(actual, expected) != 1 {
		return tokenClaims{}, false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return tokenClaims{}, false
	}
	payloadParts := strings.Split(string(decoded), ":")
	if len(payloadParts) != 5 || payloadParts[0] != "v2" {
		return tokenClaims{}, false
	}
	expiresAt, err := strconv.ParseInt(payloadParts[1], 10, 64)
	if err != nil {
		return tokenClaims{}, false
	}
	userID, err := strconv.Atoi(payloadParts[2])
	if err != nil || userID < 1 {
		return tokenClaims{}, false
	}
	tokenVersion, err := strconv.Atoi(payloadParts[3])
	if err != nil || tokenVersion < 1 || payloadParts[4] == "" {
		return tokenClaims{}, false
	}
	if now.Unix() >= expiresAt {
		return tokenClaims{}, false
	}
	return tokenClaims{
		userID:       userID,
		tokenVersion: tokenVersion,
		expiresAt:    expiresAt,
	}, true
}

func cookieDomain(hostPort string) string {
	host := requestHost(hostPort)
	if host == "" || net.ParseIP(host) != nil {
		return ""
	}
	root, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil || root == host {
		return ""
	}
	return root
}

func requestHost(hostPort string) string {
	host := strings.TrimSpace(hostPort)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return ip.String()
	}
	return host
}

func stripCookie(request *http.Request, name string) {
	lines := request.Header.Values("Cookie")
	if len(lines) == 0 {
		return
	}
	request.Header.Del("Cookie")
	for _, line := range lines {
		parts := strings.Split(line, ";")
		kept := make([]string, 0, len(parts))
		for _, part := range parts {
			trimmed := strings.TrimSpace(part)
			cookieName, _, found := strings.Cut(trimmed, "=")
			if found && strings.TrimSpace(cookieName) == name {
				continue
			}
			if trimmed != "" {
				kept = append(kept, trimmed)
			}
		}
		if len(kept) > 0 {
			request.Header.Add("Cookie", strings.Join(kept, "; "))
		}
	}
}

func randomBytes(size int) ([]byte, error) {
	value := make([]byte, size)
	if _, err := rand.Read(value); err != nil {
		return nil, err
	}
	return value, nil
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.WriteHeader(status)
	_ = json.NewEncoder(writer).Encode(value)
}

package admin

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"netedgemanager/internal/authgate"
	"netedgemanager/internal/certmanager"
	"netedgemanager/internal/ddns"
	"netedgemanager/internal/dnsprovider"
	"netedgemanager/internal/forward"
	"netedgemanager/internal/geoip"
	"netedgemanager/internal/reverseproxy"
	"netedgemanager/internal/stats"
)

const maxRequestBodySize = 1 << 20

//go:embed web/index.html
var indexHTML []byte

//go:embed web/china-regions.json
var chinaRegionsJSON []byte

//go:embed web/vendor/chart.umd.js
var chartJS []byte

type certificateManager interface {
	List() []certmanager.CertificateView
	Create(certmanager.CertificateInput) (certmanager.CertificateView, error)
	Update(int, certmanager.CertificatePatch) (certmanager.CertificateView, error)
	Delete(int) error
	Issue(int) (certmanager.CertificateView, error)
	Download(int) (string, []byte, error)
	DNSProviders() []certmanager.DNSProviderOption
	DefaultEmail() string
	SetDefaultEmail(string) error
}

type reverseProxyManager interface {
	List() []reverseproxy.SiteView
	Create(reverseproxy.SiteInput) (reverseproxy.SiteView, error)
	Update(int, reverseproxy.SitePatch) (reverseproxy.SiteView, error)
	Delete(int) error
	ListRules(int) ([]reverseproxy.RuleView, error)
	CreateRule(int, reverseproxy.RuleInput) (reverseproxy.RuleView, error)
	UpdateRule(int, int, reverseproxy.RulePatch) (reverseproxy.RuleView, error)
	DeleteRule(int, int) error
	PortOwner(int, int) string
	CertificateInUse(int) (string, bool)
	ProtectionRuleInUse(int) (string, bool)
}

type ddnsManager interface {
	ProviderTypes() []dnsprovider.Option
	ListProviders() []ddns.ProviderView
	CreateProvider(ddns.ProviderInput) (ddns.ProviderView, error)
	UpdateProvider(int, ddns.ProviderPatch) (ddns.ProviderView, error)
	DeleteProvider(int) error
	SyncDomains(int) (ddns.ProviderView, error)
	ListRecords(int) ([]ddns.Record, error)
	CreateRecord(int, ddns.RecordInput) (ddns.Record, error)
	UpdateRecord(int, string, ddns.RecordInput) (ddns.Record, error)
	DeleteRecord(int, string) error
	SyncRecord(int, string) (ddns.Record, error)
	PublicIP(context.Context) ddns.PublicIP
}

// Server 提供内嵌管理页面和规则管理 API。
type Server struct {
	manager                    *forward.Manager
	database                   *forward.Database
	certManager                certificateManager
	proxyManager               reverseProxyManager
	ddnsManager                ddnsManager
	statsService               *stats.Service
	accessAuthManager          *authgate.Manager
	configPath                 string
	dataDir                    string
	adminPort                  int
	activePort                 int
	adminPasswordHash          string
	persistentSessions         bool
	adminLoginProtection       forward.AdminLoginProtectionConfig
	adminLoginRegionProtection forward.AdminLoginRegionProtectionConfig
	loginGuard                 adminLoginGuard
	logger                     *slog.Logger

	configMu      sync.RWMutex
	opsMu         sync.Mutex
	loginMu       sync.Mutex
	geoIPUpdateMu sync.Mutex
	geoIPEnsurer  func(context.Context, string) (*geoip.DB, error)
	geoIPUpdater  func(context.Context, string) (*geoip.DB, error)
	sessions      *sessionStore

	lifecycleMu sync.Mutex
	httpServer  *http.Server
	listener    net.Listener
}

// NewServer 创建管理页面服务。
func NewServer(manager *forward.Manager, database *forward.Database, config forward.Config, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	configPath := ""
	if database != nil {
		configPath = database.Path()
	}
	loginProtection := config.AdminLoginProtection
	if err := forward.NormalizeAndValidateAdminLoginProtection(&loginProtection); err != nil {
		loginProtection = forward.DefaultAdminLoginProtectionConfig()
	}
	loginRegionProtection := config.AdminLoginRegionProtection
	if err := forward.NormalizeAndValidateAdminLoginRegionProtection(&loginRegionProtection); err != nil {
		loginRegionProtection = forward.DefaultAdminLoginRegionProtectionConfig()
	}
	server := &Server{
		manager:                    manager,
		database:                   database,
		configPath:                 configPath,
		adminPort:                  config.AdminPort,
		activePort:                 config.AdminPort,
		adminPasswordHash:          config.AdminPasswordHash,
		persistentSessions:         config.PersistentSessions,
		adminLoginProtection:       loginProtection,
		adminLoginRegionProtection: loginRegionProtection,
		sessions:                   newSessionStore(database, logger),
		logger:                     logger,
	}
	server.geoIPEnsurer = func(ctx context.Context, path string) (*geoip.DB, error) {
		return geoip.EnsureDatabase(ctx, server.logger, path, nil)
	}
	server.geoIPUpdater = func(ctx context.Context, path string) (*geoip.DB, error) {
		return geoip.UpdateDatabase(ctx, server.logger, path, nil)
	}
	return server
}

// SetDataDirectory 设置数据目录，用于定位 GeoIP 等运行数据文件。
func (server *Server) SetDataDirectory(directory string) {
	server.dataDir = strings.TrimSpace(directory)
}

// SetCertificateManager 设置证书管理服务。
func (server *Server) SetCertificateManager(manager *certmanager.Manager) {
	server.certManager = manager
}

// SetReverseProxyManager 设置反向代理管理服务。
func (server *Server) SetReverseProxyManager(manager *reverseproxy.Manager) {
	server.proxyManager = manager
}

// SetDDNSManager 设置 DDNS 管理服务。
func (server *Server) SetDDNSManager(manager *ddns.Manager) {
	server.ddnsManager = manager
}

// SetAccessAuthManager 设置反向代理访问认证管理服务。
func (server *Server) SetAccessAuthManager(manager *authgate.Manager) {
	server.accessAuthManager = manager
}

// SetStatsService 设置统计查询服务。
func (server *Server) SetStatsService(service *stats.Service) {
	server.statsService = service
}

// Start 在 0.0.0.0:<adminPort> 上启动管理页面。
func (server *Server) Start() error {
	server.lifecycleMu.Lock()
	defer server.lifecycleMu.Unlock()
	if server.httpServer != nil {
		return errors.New("管理页面服务已启动")
	}
	if err := server.sessions.initialize(server.persistentSessions, time.Now()); err != nil {
		return fmt.Errorf("初始化管理页面登录会话失败: %w", err)
	}

	address := net.JoinHostPort("0.0.0.0", strconv.Itoa(server.activePort))
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		return fmt.Errorf("管理页面监听 %s 失败: %w", address, err)
	}

	httpServer := &http.Server{
		Handler:           server.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	server.listener = listener
	server.httpServer = httpServer

	go func() {
		err := httpServer.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			server.logger.Error("管理页面服务异常停止", "listen", address, "error", err)
		}
	}()
	server.logger.Info("管理页面监听已启动", "listen", address)
	return nil
}

// Close 停止管理页面服务。
func (server *Server) Close(ctx context.Context) error {
	server.lifecycleMu.Lock()
	httpServer := server.httpServer
	server.lifecycleMu.Unlock()
	if httpServer == nil {
		return nil
	}
	return httpServer.Shutdown(ctx)
}

func (server *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/rules", server.handleRules)
	mux.HandleFunc("/api/rules/", server.handleRule)
	mux.HandleFunc("/api/records", server.handleRecords)
	mux.HandleFunc("/api/stats/summary", server.handleStatsSummary)
	mux.HandleFunc("/api/stats/rules", server.handleStatsRules)
	mux.HandleFunc("/api/stats/recent30s", server.handleStatsRecent30s)
	mux.HandleFunc("/api/stats/recent-activity", server.handleStatsRecentActivity)
	mux.HandleFunc("/api/stats/process", server.handleStatsProcess)
	mux.HandleFunc("/api/stats/rule", server.handleStatsRule)
	mux.HandleFunc("/api/certificates/dns-providers", server.handleCertificateDNSProviders)
	mux.HandleFunc("/api/certificate-email", server.handleCertificateEmail)
	mux.HandleFunc("/api/certificates", server.handleCertificates)
	mux.HandleFunc("/api/certificates/", server.handleCertificate)
	mux.HandleFunc("/api/reverse-proxies", server.handleReverseProxies)
	mux.HandleFunc("/api/reverse-proxies/", server.handleReverseProxy)
	mux.HandleFunc("/api/ddns/provider-types", server.handleDDNSProviderTypes)
	mux.HandleFunc("/api/ddns/providers", server.handleDDNSProviders)
	mux.HandleFunc("/api/ddns/providers/", server.handleDDNSProvider)
	mux.HandleFunc("/api/ddns/domains/", server.handleDDNSDomain)
	mux.HandleFunc("/api/ddns/public-ip", server.handleDDNSPublicIP)
	mux.HandleFunc("/api/blacklist", server.handleBlacklist)
	mux.HandleFunc("/api/protection-rules", server.handleProtectionRules)
	mux.HandleFunc("/api/protection-rules/", server.handleProtectionRule)
	mux.HandleFunc("/api/access-auth", server.handleAccessAuth)
	mux.HandleFunc("/api/access-auth/bark-test", server.handleAccessAuthBarkTest)
	mux.HandleFunc("/api/access-auth/test-page", server.handleAccessAuthTestLink)
	mux.HandleFunc("/api/access-auth/users", server.handleAccessAuthUsers)
	mux.HandleFunc("/api/access-auth/users/", server.handleAccessAuthUser)
	mux.HandleFunc("/access-auth-test/", server.handleAccessAuthTestPage)
	mux.HandleFunc("/api/china-regions", server.handleChinaRegions)
	mux.HandleFunc("/api/admin-login-bans", server.handleAdminLoginBans)
	mux.HandleFunc("/api/settings", server.handleSettings)
	mux.HandleFunc("/api/session", server.handleSession)
	mux.HandleFunc("/api/login", server.handleLogin)
	mux.HandleFunc("/api/logout", server.handleLogout)
	mux.HandleFunc("/api/geoip/update", server.handleGeoIPUpdate)
	mux.HandleFunc("/assets/chart.umd.js", server.handleChartJS)
	mux.HandleFunc("/", server.handleIndex)
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasPrefix(request.URL.Path, "/api/") &&
			!isPublicAuthEndpoint(request.URL.Path) &&
			server.requiresManagementSession() &&
			!server.hasValidSession(request) {
			writeError(writer, http.StatusUnauthorized, "管理页面会话已失效，请重新载入页面")
			return
		}
		mux.ServeHTTP(writer, request)
	})
}

func (server *Server) handleIndex(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Path != "/" {
		http.NotFound(writer, request)
		return
	}
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'")
	writer.Write(indexHTML)
}

func (server *Server) handleChartJS(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet && request.Method != http.MethodHead {
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodHead)
		http.Error(writer, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	writer.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	writer.Header().Set("Cache-Control", "public, max-age=86400")
	writer.Header().Set("Content-Length", strconv.Itoa(len(chartJS)))
	if request.Method == http.MethodGet {
		writer.Write(chartJS)
	}
}

func (server *Server) handleChinaRegions(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "public, max-age=3600")
	writer.Write(chinaRegionsJSON)
}

type settingsResponse struct {
	AdminPort                  int                                      `json:"admin_port"`
	ActiveAdminPort            int                                      `json:"active_admin_port"`
	PasswordEnabled            bool                                     `json:"password_enabled"`
	PersistentSessions         bool                                     `json:"persistent_sessions"`
	AdminLoginProtection       forward.AdminLoginProtectionConfig       `json:"admin_login_protection"`
	AdminLoginRegionProtection forward.AdminLoginRegionProtectionConfig `json:"admin_login_region_protection"`
	AdminLoginBans             []AdminLoginBanView                      `json:"admin_login_bans"`
	ConfigPath                 string                                   `json:"config_path"`
	GeoIPPath                  string                                   `json:"geoip_path"`
	GeoIPReady                 bool                                     `json:"geoip_ready"`
	GeoIPDatabaseType          string                                   `json:"geoip_database_type"`
	GeoIPVersion               string                                   `json:"geoip_version"`
}

func (server *Server) adminConfigSnapshot() (
	int,
	string,
	bool,
	forward.AdminLoginProtectionConfig,
	forward.AdminLoginRegionProtectionConfig,
) {
	server.configMu.RLock()
	defer server.configMu.RUnlock()
	return server.adminPort,
		server.adminPasswordHash,
		server.persistentSessions,
		server.adminLoginProtection,
		server.adminLoginRegionProtection
}

func (server *Server) configuredAdminPort() int {
	port, _, _, _, _ := server.adminConfigSnapshot()
	return port
}

// ConfiguredAdminPort 返回当前已保存、重启后生效的管理端口。
func (server *Server) ConfiguredAdminPort() int {
	return server.configuredAdminPort()
}

func (server *Server) configuredAdminPasswordHash() string {
	_, passwordHash, _, _, _ := server.adminConfigSnapshot()
	return passwordHash
}

func (server *Server) configuredAdminLoginProtection() forward.AdminLoginProtectionConfig {
	_, _, _, config, _ := server.adminConfigSnapshot()
	return config
}

func (server *Server) configuredAdminLoginRegionProtection() forward.AdminLoginRegionProtectionConfig {
	_, _, _, _, config := server.adminConfigSnapshot()
	return config
}

func (server *Server) updateAdminConfig(
	port int,
	passwordHash string,
	persistentSessions bool,
	loginProtection forward.AdminLoginProtectionConfig,
	loginRegionProtection forward.AdminLoginRegionProtectionConfig,
) {
	server.configMu.Lock()
	server.adminPort = port
	server.adminPasswordHash = passwordHash
	server.persistentSessions = persistentSessions
	server.adminLoginProtection = loginProtection
	server.adminLoginRegionProtection = loginRegionProtection
	server.configMu.Unlock()
}

func (server *Server) absoluteConfigPath() string {
	configPath := server.configPath
	if absolute, err := filepath.Abs(configPath); err == nil {
		return absolute
	}
	return configPath
}

func (server *Server) geoIPPath() string {
	if server.dataDir != "" {
		return filepath.Join(server.dataDir, "geoip.mmdb")
	}
	return filepath.Join(filepath.Dir(server.absoluteConfigPath()), "geoip.mmdb")
}

func geoIPDatabaseInfo(path string) (bool, string, string) {
	database, err := geoip.OpenCityDatabase(path)
	if err != nil {
		return false, "", ""
	}
	defer database.Close()
	version := ""
	if buildTime := database.BuildTime(); !buildTime.IsZero() {
		version = buildTime.UTC().Format("2006-01-02")
	}
	return true, database.DatabaseType(), version
}

func (server *Server) settingsSnapshot() settingsResponse {
	adminPort, passwordHash, persistentSessions, loginProtection, loginRegionProtection := server.adminConfigSnapshot()
	geoIPPath := server.geoIPPath()
	geoIPReady, databaseType, version := geoIPDatabaseInfo(geoIPPath)
	loginBans := []AdminLoginBanView{}
	if loginProtection.Enabled {
		loginBans = server.loginGuard.snapshot()
	}
	return settingsResponse{
		AdminPort:                  adminPort,
		ActiveAdminPort:            server.activePort,
		PasswordEnabled:            passwordHash != "",
		PersistentSessions:         persistentSessions,
		AdminLoginProtection:       loginProtection,
		AdminLoginRegionProtection: loginRegionProtection,
		AdminLoginBans:             loginBans,
		ConfigPath:                 server.absoluteConfigPath(),
		GeoIPPath:                  geoIPPath,
		GeoIPReady:                 geoIPReady,
		GeoIPDatabaseType:          databaseType,
		GeoIPVersion:               version,
	}
}

func (server *Server) handleSettings(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.settingsSnapshot())
	case http.MethodPatch:
		server.updateSettings(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPatch)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) updateSettings(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var patch struct {
		AdminPort                  *int                                      `json:"admin_port"`
		OldPassword                *string                                   `json:"old_password"`
		NewPassword                *string                                   `json:"new_password"`
		ClearPassword              *bool                                     `json:"clear_admin_password"`
		PersistentSessions         *bool                                     `json:"persistent_sessions"`
		AdminLoginProtection       *forward.AdminLoginProtectionConfig       `json:"admin_login_protection"`
		AdminLoginRegionProtection *forward.AdminLoginRegionProtectionConfig `json:"admin_login_region_protection"`
	}
	if err := decoder.Decode(&patch); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析配置修改失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	if patch.AdminPort == nil &&
		patch.NewPassword == nil &&
		patch.ClearPassword == nil &&
		patch.PersistentSessions == nil &&
		patch.AdminLoginProtection == nil &&
		patch.AdminLoginRegionProtection == nil {
		writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的配置项")
		return
	}
	if patch.ClearPassword != nil && *patch.ClearPassword {
		writeError(writer, http.StatusBadRequest, "不允许清除访问密码，请修改为新密码")
		return
	}

	server.opsMu.Lock()
	defer server.opsMu.Unlock()

	currentPort,
		currentPasswordHash,
		currentPersistentSessions,
		currentLoginProtection,
		currentLoginRegionProtection := server.adminConfigSnapshot()
	nextPort := currentPort
	nextPasswordHash := currentPasswordHash
	nextPersistentSessions := currentPersistentSessions
	nextLoginProtection := currentLoginProtection
	nextLoginRegionProtection := currentLoginRegionProtection
	passwordChangeRequested := patch.NewPassword != nil && *patch.NewPassword != ""

	if patch.AdminPort != nil {
		nextPort = *patch.AdminPort
		if nextPort < 1 || nextPort > 65535 {
			writeError(writer, http.StatusBadRequest, "管理端口必须是 1 到 65535 之间的整数")
			return
		}
	}
	if patch.PersistentSessions != nil {
		nextPersistentSessions = *patch.PersistentSessions
	}
	if patch.AdminLoginProtection != nil {
		nextLoginProtection = *patch.AdminLoginProtection
		if err := forward.NormalizeAndValidateAdminLoginProtection(&nextLoginProtection); err != nil {
			writeError(writer, http.StatusBadRequest, fmt.Sprintf("管理面板登录保护无效: %v", err))
			return
		}
	}
	if patch.AdminLoginRegionProtection != nil {
		nextLoginRegionProtection = *patch.AdminLoginRegionProtection
		if err := forward.NormalizeAndValidateAdminLoginRegionProtection(&nextLoginRegionProtection); err != nil {
			writeError(writer, http.StatusBadRequest, fmt.Sprintf("管理面板登录区域保护无效: %v", err))
			return
		}
		if nextLoginRegionProtection.Enabled &&
			!server.adminLoginRegionAllowed(requestClientIP(request), nextLoginRegionProtection) {
			writeError(writer, http.StatusConflict, "当前访问来源不在新配置允许的登录地区内，已取消保存以避免无法再次登录")
			return
		}
	}
	if passwordChangeRequested && currentPasswordHash != "" {
		oldPassword := ""
		if patch.OldPassword != nil {
			oldPassword = *patch.OldPassword
		}
		if !forward.VerifyAdminPassword(oldPassword, currentPasswordHash) {
			writeError(writer, http.StatusUnauthorized, "旧密码不正确")
			return
		}
	}
	if patch.NewPassword != nil && *patch.NewPassword != "" {
		passwordHash, err := forward.HashAdminPassword(*patch.NewPassword)
		if err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		nextPasswordHash = passwordHash
	}

	if nextPort != currentPort {
		for _, rule := range server.manager.Snapshot() {
			if forward.RuleUsesPort(rule, nextPort) {
				writeError(writer, http.StatusConflict, fmt.Sprintf("本地端口 %d 正在被流量转发“%s”使用，不能设为管理端口", nextPort, rule.Name))
				return
			}
		}
		if server.proxyManager != nil {
			if owner := server.proxyManager.PortOwner(nextPort, 0); owner != "" {
				writeError(writer, http.StatusConflict, fmt.Sprintf("管理端口 %d 已被%s占用", nextPort, owner))
				return
			}
		}
		if nextPort != server.activePort {
			if err := probeAdminPort(nextPort); err != nil {
				writeError(writer, http.StatusConflict, fmt.Sprintf("管理端口 %d 当前不可用: %v", nextPort, err))
				return
			}
		}
	}
	if err := server.saveConfigurationWithAdminSettings(
		nextPort,
		nextPasswordHash,
		nextPersistentSessions,
		nextLoginProtection,
		nextLoginRegionProtection,
	); err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}

	passwordChanged := nextPasswordHash != currentPasswordHash
	portChanged := nextPort != currentPort
	persistentChanged := nextPersistentSessions != currentPersistentSessions
	loginProtectionChanged := nextLoginProtection != currentLoginProtection
	server.loginMu.Lock()
	server.updateAdminConfig(
		nextPort,
		nextPasswordHash,
		nextPersistentSessions,
		nextLoginProtection,
		nextLoginRegionProtection,
	)
	if passwordChanged || loginProtectionChanged {
		server.loginGuard.reset()
	}
	server.loginMu.Unlock()
	if persistentChanged {
		if err := server.sessions.setPersistent(nextPersistentSessions, time.Now()); err != nil {
			server.logger.Error("更新登录状态持久化设置失败", "error", err)
			writeError(writer, http.StatusInternalServerError, fmt.Sprintf("更新登录状态持久化失败: %v", err))
			return
		}
	}
	if passwordChanged {
		if err := server.refreshSessionsAfterSettingsChange(writer, request); err != nil {
			server.logger.Error("更新管理页面会话失败", "error", err)
		}
	}
	if portChanged {
		server.logger.Info("管理端口配置已更新", "admin_port", nextPort, "active_admin_port", server.activePort)
	}
	writeJSON(writer, http.StatusOK, server.settingsSnapshot())
}

func probeAdminPort(port int) error {
	listener, err := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	return listener.Close()
}

func (server *Server) handleRules(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.manager.Snapshot())
	case http.MethodPost:
		server.createRule(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleRule(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodDelete, http.MethodPatch:
	default:
		writer.Header().Set("Allow", http.MethodDelete+", "+http.MethodPatch)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}

	identifierText := strings.TrimPrefix(request.URL.Path, "/api/rules/")
	if identifierText == "" || strings.Contains(identifierText, "/") {
		writeError(writer, http.StatusBadRequest, "流量转发地址无效")
		return
	}
	identifier, err := strconv.Atoi(identifierText)
	if err != nil || identifier < 1 {
		writeError(writer, http.StatusBadRequest, "流量转发 ID 无效")
		return
	}

	if request.Method == http.MethodPatch {
		server.updateRule(writer, request, identifier)
		return
	}
	server.deleteRule(writer, identifier)
}

func (server *Server) deleteRule(writer http.ResponseWriter, identifier int) {
	server.opsMu.Lock()
	defer server.opsMu.Unlock()

	removed, exists, err := server.manager.RemoveRule(identifier)
	if !exists {
		writeError(writer, http.StatusNotFound, "流量转发不存在")
		return
	}
	if err != nil {
		server.restoreRule(removed)
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("停止流量转发失败: %v", err))
		return
	}
	if err := server.saveConfiguration(); err != nil {
		if restoreErr := server.restoreRule(removed); restoreErr != nil {
			server.logger.Error("恢复流量转发失败", "rule_id", removed.ID, "error", restoreErr)
		}
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

type rulePatch struct {
	Name              *string                `json:"name"`
	Mappings          *[]forward.RuleMapping `json:"mappings"`
	LocalPort         *int                   `json:"local_port"`
	Target            *string                `json:"target"`
	Disabled          *bool                  `json:"disabled"`
	ProtectionRuleIDs *[]int                 `json:"protection_rule_ids"`
}

func (server *Server) updateRule(writer http.ResponseWriter, request *http.Request, identifier int) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var patch rulePatch
	if err := decoder.Decode(&patch); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析流量转发修改失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	if patch.Name == nil && patch.Mappings == nil && patch.LocalPort == nil && patch.Target == nil &&
		patch.Disabled == nil && patch.ProtectionRuleIDs == nil {
		writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
		return
	}
	if patch.Mappings != nil && (patch.LocalPort != nil || patch.Target != nil) {
		writeError(writer, http.StatusBadRequest, "mappings 不能与旧版 local_port/target 同时设置")
		return
	}

	server.opsMu.Lock()
	defer server.opsMu.Unlock()

	current, exists := server.manager.Rule(identifier)
	if !exists {
		writeError(writer, http.StatusNotFound, "流量转发不存在")
		return
	}
	updated := current
	if patch.Name != nil {
		updated.Name = *patch.Name
	}
	if patch.Mappings != nil {
		updated.Mappings = append([]forward.RuleMapping(nil), (*patch.Mappings)...)
		updated.LocalPort = 0
		updated.Target = ""
	} else if patch.LocalPort != nil || patch.Target != nil {
		if len(updated.Mappings) != 1 {
			writeError(writer, http.StatusBadRequest, "多映射流量转发请使用 mappings 字段修改")
			return
		}
		mapping := updated.Mappings[0]
		if patch.LocalPort != nil {
			mapping.LocalPort = *patch.LocalPort
			mapping.LocalPortEnd = 0
		}
		if patch.Target != nil {
			host, port, err := forward.ParseTargetAddress(*patch.Target)
			if err != nil {
				writeError(writer, http.StatusBadRequest, fmt.Sprintf("target 无效: %v", err))
				return
			}
			mapping.TargetHost = host
			mapping.TargetPort = port
			mapping.TargetPortEnd = 0
		}
		updated.Mappings = []forward.RuleMapping{mapping}
	}
	if patch.Disabled != nil {
		updated.Disabled = *patch.Disabled
	}
	if patch.ProtectionRuleIDs != nil {
		updated.ProtectionRuleIDs = append([]int{}, (*patch.ProtectionRuleIDs)...)
	}
	normalized, err := forward.NormalizeRule(updated)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	updated = normalized
	if forward.RuleUsesPort(updated, server.configuredAdminPort()) {
		writeError(writer, http.StatusConflict, fmt.Sprintf("流量转发映射不能包含 admin_port（%d）", server.configuredAdminPort()))
		return
	}
	if conflict := server.reverseProxyConflictForRule(updated); conflict != "" {
		writeError(writer, http.StatusConflict, conflict)
		return
	}

	previous, savedRule, exists, err := server.manager.UpdateRule(identifier, updated)
	if !exists {
		writeError(writer, http.StatusNotFound, "流量转发不存在")
		return
	}
	if err != nil {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	if err := server.saveConfiguration(); err != nil {
		if _, _, _, rollbackErr := server.manager.UpdateRule(savedRule.ID, previous); rollbackErr != nil {
			server.logger.Error("回滚修改流量转发失败", "rule_id", previous.ID, "error", rollbackErr)
		}
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, savedRule)
}

func (server *Server) createRule(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var rule forward.Rule
	if err := decoder.Decode(&rule); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析流量转发失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	rule.ID = 0
	normalized, err := forward.NormalizeRule(rule)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	rule = normalized
	server.opsMu.Lock()
	defer server.opsMu.Unlock()
	if forward.RuleUsesPort(rule, server.configuredAdminPort()) {
		writeError(writer, http.StatusConflict, fmt.Sprintf("流量转发映射不能包含 admin_port（%d）", server.configuredAdminPort()))
		return
	}
	if conflict := server.reverseProxyConflictForRule(rule); conflict != "" {
		writeError(writer, http.StatusConflict, conflict)
		return
	}

	created, err := server.manager.AddRule(rule)
	if err != nil {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	if err := server.saveConfiguration(); err != nil {
		if _, _, rollbackErr := server.manager.RemoveRule(created.ID); rollbackErr != nil {
			server.logger.Error("回滚新增流量转发失败", "rule_id", created.ID, "error", rollbackErr)
		}
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusCreated, created)
}

func (server *Server) handleRecords(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodGet:
		startAt, err := optionalRecordQueryTime(request, "start")
		if err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		endAt, err := optionalRecordQueryTime(request, "end")
		if err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
		if !startAt.IsZero() && !endAt.IsZero() && startAt.After(endAt) {
			writeError(writer, http.StatusBadRequest, "开始时间不能晚于结束时间")
			return
		}
		query := forward.ForwardRecordQuery{
			Page:     positiveQueryInt(request, "page", 1),
			PageSize: positiveQueryInt(request, "page_size", 10),
			Keyword:  strings.TrimSpace(request.URL.Query().Get("keyword")),
			Result:   strings.TrimSpace(request.URL.Query().Get("result")),
			Rule:     strings.TrimSpace(request.URL.Query().Get("rule")),
			Kind:     strings.TrimSpace(request.URL.Query().Get("kind")),
			StartAt:  startAt,
			EndAt:    endAt,
		}
		page, err := server.manager.QueryRecords(query)
		if err != nil {
			writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取转发记录失败: %v", err))
			return
		}
		writeJSON(writer, http.StatusOK, page)
	case http.MethodDelete:
		if err := server.manager.ClearRecords(); err != nil {
			writeError(writer, http.StatusInternalServerError, fmt.Sprintf("清空转发记录失败: %v", err))
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func optionalRecordQueryTime(request *http.Request, name string) (time.Time, error) {
	value := strings.TrimSpace(request.URL.Query().Get(name))
	if value == "" {
		return time.Time{}, nil
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, fmt.Errorf("%s 时间格式无效，应为 RFC3339", name)
	}
	return parsed, nil
}

func positiveQueryInt(request *http.Request, name string, fallback int) int {
	value, err := strconv.Atoi(strings.TrimSpace(request.URL.Query().Get(name)))
	if err != nil || value < 1 {
		return fallback
	}
	return value
}

func (server *Server) handleProtectionRules(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodGet:
		rules := append([]forward.ProtectionRule{forward.BuiltinBlacklistProtectionRule()}, server.manager.GetProtectionRules()...)
		writeJSON(writer, http.StatusOK, rules)
	case http.MethodPost:
		server.createProtectionRule(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleProtectionRule(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodPatch, http.MethodDelete:
	default:
		writer.Header().Set("Allow", http.MethodPatch+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}

	idText := strings.TrimPrefix(request.URL.Path, "/api/protection-rules/")
	if idText == "" || strings.Contains(idText, "/") {
		writeError(writer, http.StatusBadRequest, "防护规则地址无效")
		return
	}
	id, err := strconv.Atoi(idText)
	if err != nil || id < forward.BuiltinBlacklistRuleID {
		writeError(writer, http.StatusBadRequest, "防护规则 ID 无效")
		return
	}
	if id == forward.BuiltinBlacklistRuleID {
		writeError(writer, http.StatusConflict, "内置规则“黑名单”不能修改或删除")
		return
	}

	if request.Method == http.MethodDelete {
		server.deleteProtectionRule(writer, id)
		return
	}
	server.updateProtectionRule(writer, request, id)
}

type protectionRulePatch struct {
	Name       *string                        `json:"name"`
	Conditions *[]forward.ProtectionCondition `json:"conditions"`
	OnMatch    *forward.ProtectionBranch      `json:"on_match"`
	OnMiss     *forward.ProtectionBranch      `json:"on_miss"`
}

func (server *Server) createProtectionRule(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var rule forward.ProtectionRule
	if err := decoder.Decode(&rule); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析防护规则失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	rule.ID = 0

	server.opsMu.Lock()
	defer server.opsMu.Unlock()

	previous := server.manager.GetProtectionRules()
	next := append(append(make([]forward.ProtectionRule, 0, len(previous)+1), previous...), rule)
	normalized, err := server.manager.SetProtectionRules(next)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	if err := server.saveConfiguration(); err != nil {
		if _, rollbackErr := server.manager.SetProtectionRules(previous); rollbackErr != nil {
			server.logger.Error("回滚新增防护规则失败", "error", rollbackErr)
		}
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusCreated, normalized[len(normalized)-1])
}

func (server *Server) updateProtectionRule(writer http.ResponseWriter, request *http.Request, id int) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var patch protectionRulePatch
	if err := decoder.Decode(&patch); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析防护规则修改失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	if patch.Name == nil && patch.Conditions == nil && patch.OnMatch == nil && patch.OnMiss == nil {
		writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
		return
	}

	server.opsMu.Lock()
	defer server.opsMu.Unlock()

	previous := server.manager.GetProtectionRules()
	index := -1
	for candidate := range previous {
		if previous[candidate].ID == id {
			index = candidate
			break
		}
	}
	if index < 0 {
		writeError(writer, http.StatusNotFound, "防护规则不存在")
		return
	}

	updated := previous[index]
	if patch.Name != nil {
		updated.Name = *patch.Name
	}
	if patch.Conditions != nil {
		updated.Conditions = *patch.Conditions
	}
	if patch.OnMatch != nil {
		updated.OnMatch = *patch.OnMatch
	}
	if patch.OnMiss != nil {
		updated.OnMiss = *patch.OnMiss
	}
	if forward.ProtectionRuleHasAuth(updated) {
		for _, rule := range server.manager.Snapshot() {
			for _, protectionID := range rule.ProtectionRuleIDs {
				if protectionID == id {
					writeError(writer, http.StatusBadRequest, fmt.Sprintf("防护规则 %d 正被流量转发“%s”引用，不能设置为认证规则", id, rule.Name))
					return
				}
			}
		}
	}
	next := make([]forward.ProtectionRule, len(previous))
	copy(next, previous)
	next[index] = updated

	normalized, err := server.manager.SetProtectionRules(next)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	if err := server.saveConfiguration(); err != nil {
		if _, rollbackErr := server.manager.SetProtectionRules(previous); rollbackErr != nil {
			server.logger.Error("回滚修改防护规则失败", "protection_id", id, "error", rollbackErr)
		}
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, normalized[index])
}

func (server *Server) deleteProtectionRule(writer http.ResponseWriter, id int) {
	server.opsMu.Lock()
	defer server.opsMu.Unlock()

	previous := server.manager.GetProtectionRules()
	index := -1
	for candidate := range previous {
		if previous[candidate].ID == id {
			index = candidate
			break
		}
	}
	if index < 0 {
		writeError(writer, http.StatusNotFound, "防护规则不存在")
		return
	}
	if server.proxyManager != nil {
		if reference, used := server.proxyManager.ProtectionRuleInUse(id); used {
			writeError(writer, http.StatusConflict, fmt.Sprintf("防护规则 %d 正被%s引用，请先移除引用", id, reference))
			return
		}
	}

	next := make([]forward.ProtectionRule, 0, len(previous)-1)
	next = append(next, previous[:index]...)
	next = append(next, previous[index+1:]...)
	if _, err := server.manager.SetProtectionRules(next); err != nil {
		writeError(writer, http.StatusConflict, err.Error())
		return
	}
	if err := server.saveConfiguration(); err != nil {
		if _, rollbackErr := server.manager.SetProtectionRules(previous); rollbackErr != nil {
			server.logger.Error("回滚删除防护规则失败", "protection_id", id, "error", rollbackErr)
		}
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("保存配置失败: %v", err))
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (server *Server) saveConfiguration() error {
	adminPort, passwordHash, persistentSessions, loginProtection, loginRegionProtection := server.adminConfigSnapshot()
	return server.saveConfigurationWithAdminSettings(
		adminPort,
		passwordHash,
		persistentSessions,
		loginProtection,
		loginRegionProtection,
	)
}

func (server *Server) saveConfigurationWithAdminSettings(
	adminPort int,
	passwordHash string,
	persistentSessions bool,
	loginProtection forward.AdminLoginProtectionConfig,
	loginRegionProtection forward.AdminLoginRegionProtectionConfig,
) error {
	config := forward.Config{
		AdminPort:                  adminPort,
		AdminPasswordHash:          passwordHash,
		PersistentSessions:         persistentSessions,
		AdminLoginProtection:       loginProtection,
		AdminLoginRegionProtection: loginRegionProtection,
		Rules:                      server.manager.Snapshot(),
		ProtectionRules:            server.manager.GetProtectionRules(),
	}
	if server.database == nil {
		return errors.New("配置数据库未初始化")
	}
	return server.database.SaveConfig(config)
}

func (server *Server) restoreRule(rule forward.Rule) error {
	_, err := server.manager.AddRule(rule)
	return err
}

func writeJSON(writer http.ResponseWriter, status int, value any) {
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.WriteHeader(status)
	json.NewEncoder(writer).Encode(value)
}

func writeError(writer http.ResponseWriter, status int, message string) {
	writeJSON(writer, status, map[string]string{"error": message})
}

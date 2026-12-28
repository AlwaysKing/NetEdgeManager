package reverseproxy

import (
	"context"
	"crypto/tls"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/idna"

	"netedgemanager/internal/forward"
)

const (
	listenHost          = "0.0.0.0"
	readHeaderTimeout   = 10 * time.Second
	idleTimeout         = 60 * time.Second
	proxyFlushInterval  = 100 * time.Millisecond
	dialTimeout         = 10 * time.Second
	tlsHandshakeTimeout = 10 * time.Second

	upstreamMaxIdleConns        = 4096
	upstreamMaxIdleConnsPerHost = 4096
	proxyCopyBufferSize         = 32 * 1024
)

type upstreamProxyBufferPool struct {
	pool sync.Pool
}

func newUpstreamProxyBufferPool() *upstreamProxyBufferPool {
	return &upstreamProxyBufferPool{pool: sync.Pool{New: func() any { return make([]byte, proxyCopyBufferSize) }}}
}

func (pool *upstreamProxyBufferPool) Get() []byte {
	buffer, ok := pool.pool.Get().([]byte)
	if !ok || cap(buffer) < proxyCopyBufferSize {
		return make([]byte, proxyCopyBufferSize)
	}
	return buffer[:proxyCopyBufferSize]
}

func (pool *upstreamProxyBufferPool) Put(buffer []byte) {
	if cap(buffer) < proxyCopyBufferSize {
		return
	}
	pool.pool.Put(buffer[:proxyCopyBufferSize])
}

var upstreamProxyBuffers = newUpstreamProxyBufferPool()

// Manager 管理反向代理站点、子域名规则、监听端口和运行状态。
type Manager struct {
	database       *sql.DB
	logger         *slog.Logger
	portOwner      func(int) string
	transport      *http.Transport
	transportHTTP2 *http.Transport

	mu                 sync.RWMutex
	sites              []Site
	rules              map[int]ProxyRule
	runtimes           map[int]*siteRuntime
	ports              map[int]*portRuntime
	nextSiteID         int
	nextRuleID         int
	started            bool
	closed             bool
	certProvider       CertificateProvider
	protectionProvider ProtectionProvider
	accessAuthProvider AccessAuthProvider
	recordProvider     RecordProvider
	activeMu           sync.Mutex
	activeRequests     map[string]int64
}

// NewManager 创建反向代理管理器。
func NewManager(database *sql.DB, logger *slog.Logger, portOwner func(int) string) (*Manager, error) {
	if database == nil {
		return nil, errors.New("反向代理数据库未初始化")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := ensureReverseProxySchema(database); err != nil {
		return nil, err
	}
	sites, err := loadSitesFromDB(database)
	if err != nil {
		return nil, err
	}
	rules, err := loadRulesFromDB(database)
	if err != nil {
		return nil, err
	}
	nextSiteID, siteIDChanged, err := assignSiteIDs(sites)
	if err != nil {
		return nil, err
	}
	if siteIDChanged {
		for _, site := range sites {
			if err := saveSiteToDB(database, site); err != nil {
				return nil, err
			}
		}
	}
	nextRuleID, ruleIDChanged, err := assignRuleIDs(rules)
	if err != nil {
		return nil, err
	}
	if ruleIDChanged {
		for _, rule := range rules {
			if err := saveRuleToDB(database, rule); err != nil {
				return nil, err
			}
		}
	}
	for index := range rules {
		if strings.TrimSpace(rules[index].UID) != "" {
			continue
		}
		rules[index].UID = forward.EnsureRuleUID("")
		if err := saveRuleToDB(database, rules[index]); err != nil {
			return nil, err
		}
	}

	siteIDs := make(map[int]struct{}, len(sites))
	for _, site := range sites {
		siteIDs[site.ID] = struct{}{}
	}
	ruleMap := make(map[int]ProxyRule, len(rules))
	for _, rule := range rules {
		if _, exists := siteIDs[rule.SiteID]; !exists {
			if err := deleteRuleFromDB(database, rule.ID); err != nil {
				return nil, err
			}
			logger.Warn("已清理无对应站点的反向代理子域名规则", "rule_id", rule.ID, "site_id", rule.SiteID)
			continue
		}
		ruleMap[rule.ID] = rule
	}

	return &Manager{
		database:       database,
		logger:         logger,
		portOwner:      portOwner,
		transport:      newUpstreamTransport(false),
		transportHTTP2: newUpstreamTransport(true),
		sites:          sites,
		rules:          ruleMap,
		runtimes:       make(map[int]*siteRuntime),
		ports:          make(map[int]*portRuntime),
		nextSiteID:     nextSiteID,
		nextRuleID:     nextRuleID,
		activeRequests: make(map[string]int64),
	}, nil
}

func newUpstreamTransport(enableHTTP2 bool) *http.Transport {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     enableHTTP2,
		MaxIdleConns:          upstreamMaxIdleConns,
		MaxIdleConnsPerHost:   upstreamMaxIdleConnsPerHost,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   tlsHandshakeTimeout,
		ExpectContinueTimeout: time.Second,
	}
	if !enableHTTP2 {
		transport.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
	}
	return transport
}

// Start 启动所有启用的反向代理站点。
func (manager *Manager) Start(certProvider CertificateProvider, protectionProvider ProtectionProvider) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("反向代理管理器已关闭")
	}
	if manager.started {
		return errors.New("反向代理管理器已启动")
	}
	manager.started = true
	manager.certProvider = certProvider
	manager.protectionProvider = protectionProvider

	validSites := make(map[int]bool, len(manager.sites))
	normalizedRules := make(map[int]ProxyRule, len(manager.rules))
	for index := range manager.sites {
		site := cloneSite(manager.sites[index])
		rules := manager.rulesForSiteLocked(site.ID)
		if err := manager.normalizeSiteConfig(&site); err != nil {
			manager.runtimes[site.ID] = &siteRuntime{status: StatusError, message: err.Error()}
			manager.logger.Warn("反向代理站点配置无效", "site_id", site.ID, "error", err)
			continue
		}
		normalizedSiteRules, err := manager.normalizeRulesForSite(site, rules)
		if err != nil {
			manager.runtimes[site.ID] = &siteRuntime{status: StatusError, message: err.Error()}
			manager.logger.Warn("反向代理子域名规则无效", "site_id", site.ID, "error", err)
			continue
		}
		manager.sites[index] = site
		validSites[site.ID] = true
		for _, rule := range normalizedSiteRules {
			normalizedRules[rule.ID] = rule
		}
	}
	manager.rules = normalizedRules

	if err := validateSharedPortHosts(manager.sites, manager.rules); err != nil {
		for _, site := range manager.sites {
			if !site.Disabled {
				manager.runtimes[site.ID] = &siteRuntime{status: StatusError, message: err.Error()}
			}
		}
		manager.logger.Error("反向代理共享端口域名冲突", "error", err)
		return nil
	}
	configs, err := manager.buildPortConfigs(manager.sites, manager.rules, nil)
	if err != nil {
		manager.logger.Error("构建反向代理共享端口配置失败", "error", err)
		return err
	}
	ports := make([]int, 0, len(configs))
	for port := range configs {
		ports = append(ports, port)
	}
	sort.Ints(ports)
	portErrors := make(map[int]string)
	for _, port := range ports {
		if manager.portOwner != nil {
			if owner := strings.TrimSpace(manager.portOwner(port)); owner != "" {
				portErrors[port] = fmt.Sprintf("端口 %d 已被%s占用", port, owner)
				manager.logger.Warn("反向代理共享端口已被占用", "port", port, "owner", owner)
				continue
			}
		}
		runtime, err := manager.startPortRuntime(port, configs[port])
		if err != nil {
			portErrors[port] = err.Error()
			manager.logger.Error("启动反向代理共享端口失败", "port", port, "error", err)
			continue
		}
		manager.ports[port] = runtime
	}
	for _, site := range manager.sites {
		if !validSites[site.ID] || site.Disabled {
			continue
		}
		message := ""
		for _, listener := range site.Listeners {
			if errorMessage := portErrors[listener.Port]; errorMessage != "" {
				message = errorMessage
				break
			}
		}
		if message != "" {
			manager.runtimes[site.ID] = &siteRuntime{status: StatusError, message: message}
			continue
		}
		manager.runtimes[site.ID] = &siteRuntime{status: StatusRunning}
		manager.logger.Info(
			"反向代理站点已加载到共享端口",
			"site_id", site.ID,
			"name", site.Name,
			"ports", listenerPorts(site.Listeners),
			"rules", len(manager.rulesForSiteLocked(site.ID)),
		)
	}
	return nil
}

// SetAccessAuthProvider 设置反向代理访问认证提供器，必须在 Start 前调用。
func (manager *Manager) SetAccessAuthProvider(provider AccessAuthProvider) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.accessAuthProvider = provider
}

// SetRecordProvider 设置反向代理请求记录提供器，必须在 Start 前调用。
func (manager *Manager) SetRecordProvider(provider RecordProvider) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	manager.recordProvider = provider
}

// Close 停止所有反向代理监听器。
func (manager *Manager) Close(ctx context.Context) error {
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return nil
	}
	manager.closed = true
	runtimes := make([]*portRuntime, 0, len(manager.ports))
	for _, runtime := range manager.ports {
		runtimes = append(runtimes, runtime)
	}
	manager.ports = make(map[int]*portRuntime)
	manager.mu.Unlock()

	var errs []error
	for _, runtime := range runtimes {
		if err := runtime.closeGraceful(ctx); err != nil {
			errs = append(errs, fmt.Errorf("停止反向代理共享端口 %d 失败: %w", runtime.port, err))
		}
	}
	if manager.transport != nil {
		manager.transport.CloseIdleConnections()
	}
	if manager.transportHTTP2 != nil {
		manager.transportHTTP2.CloseIdleConnections()
	}
	return errors.Join(errs...)
}

// List 返回全部反向代理站点及运行状态。
func (manager *Manager) List() []SiteView {
	manager.mu.RLock()
	sites := make([]Site, len(manager.sites))
	copy(sites, manager.sites)
	rulesBySite := make(map[int][]ProxyRule, len(sites))
	for _, rule := range manager.rules {
		rulesBySite[rule.SiteID] = append(rulesBySite[rule.SiteID], cloneRule(rule))
	}
	runtimeStates := make(map[int]siteStatus, len(manager.runtimes))
	for id, runtime := range manager.runtimes {
		runtimeStates[id] = siteStatus{status: runtime.status, message: runtime.message}
	}
	started := manager.started
	manager.mu.RUnlock()

	views := make([]SiteView, 0, len(sites))
	for _, site := range sites {
		rules := rulesBySite[site.ID]
		views = append(views, buildSiteView(
			site,
			runtimeStates[site.ID],
			started,
			len(rules),
			siteDomainRuleCounts(site, rules),
		))
	}
	sort.Slice(views, func(left, right int) bool {
		return views[left].ID < views[right].ID
	})
	return views
}

// ListRules 返回指定站点下的子域名规则。
func (manager *Manager) ListRules(siteID int) ([]RuleView, error) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	_, site, exists := manager.siteByIDLocked(siteID)
	if !exists {
		return nil, ErrNotFound
	}
	rules := manager.sortedRulesForSiteLocked(siteID)
	views := make([]RuleView, 0, len(rules))
	runtime := manager.runtimes[siteID]
	for _, rule := range rules {
		views = append(views, buildRuleView(site, rule, runtime, manager.started))
	}
	return views, nil
}

type siteStatus struct {
	status  string
	message string
}

// PortOwner 返回占用指定端口的反向代理站点描述。
func (manager *Manager) PortOwner(port int, exceptSiteID int) string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	names := make([]string, 0)
	for _, site := range manager.sites {
		if site.ID == exceptSiteID {
			continue
		}
		for _, listener := range site.Listeners {
			if listener.Port == port {
				names = append(names, site.Name)
				break
			}
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	if len(names) == 1 {
		return fmt.Sprintf("反向代理站点“%s”", names[0])
	}
	return fmt.Sprintf("反向代理站点“%s”等 %d 个站点", names[0], len(names))
}

// CertificateInUse 返回引用指定证书的站点名称。
func (manager *Manager) CertificateInUse(certificateID int) (string, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, site := range manager.sites {
		for _, binding := range site.Domains {
			if binding.CertificateID == certificateID {
				return site.Name, true
			}
		}
	}
	return "", false
}

// ProtectionRuleInUse 返回引用指定防护规则的反向代理配置。
func (manager *Manager) ProtectionRuleInUse(protectionRuleID int) (string, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	for _, site := range manager.sites {
		if intSliceContains(site.ProtectionRuleIDs, protectionRuleID) {
			return fmt.Sprintf("反向代理站点“%s”", site.Name), true
		}
	}
	sitesByID := make(map[int]Site, len(manager.sites))
	for _, site := range manager.sites {
		sitesByID[site.ID] = site
	}
	for _, rule := range manager.rules {
		if !intSliceContains(rule.ProtectionRuleIDs, protectionRuleID) {
			continue
		}
		siteName := sitesByID[rule.SiteID].Name
		return fmt.Sprintf(
			"反向代理站点“%s”的子域名规则“%s”",
			siteName,
			ruleDisplaySubdomain(rule.Subdomain),
		), true
	}
	return "", false
}

// Create 保存并启动一个反向代理站点。
func (manager *Manager) Create(input SiteInput) (SiteView, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return SiteView{}, errors.New("反向代理管理器已关闭")
	}
	if !manager.started {
		return SiteView{}, errors.New("反向代理管理器尚未启动")
	}
	site := Site{
		Name:                input.Name,
		Disabled:            input.Disabled,
		Listeners:           append([]Listener(nil), input.Listeners...),
		Domains:             append([]DomainBinding(nil), input.Domains...),
		ProtectionRuleIDs:   append([]int(nil), input.ProtectionRuleIDs...),
		RedirectHTTPToHTTPS: input.RedirectHTTPToHTTPS,
		NotFoundPageEnabled: input.NotFoundPageEnabled,
	}
	if err := manager.normalizeSiteConfig(&site); err != nil {
		return SiteView{}, err
	}
	if err := manager.validatePortsLocked(site, 0); err != nil {
		return SiteView{}, err
	}
	manager.nextSiteID++
	site.ID = manager.nextSiteID
	now := time.Now()
	site.CreatedAt = now
	site.UpdatedAt = now

	nextSites := append(cloneSites(manager.sites), site)
	nextRules := cloneRulesMap(manager.rules)
	if err := validateSharedPortHosts(nextSites, nextRules); err != nil {
		return SiteView{}, err
	}
	affectedPorts := listenerPortSet(site)
	if err := manager.reconcilePortsLocked(nextSites, nextRules, affectedPorts); err != nil {
		return SiteView{}, err
	}
	if err := saveSiteToDB(manager.database, site); err != nil {
		if restoreErr := manager.reconcilePortsLocked(manager.sites, manager.rules, affectedPorts); restoreErr != nil {
			manager.logger.Error("回滚反向代理共享端口失败", "site_id", site.ID, "error", restoreErr)
		}
		return SiteView{}, err
	}
	manager.sites = nextSites
	if site.Disabled {
		delete(manager.runtimes, site.ID)
	} else {
		manager.runtimes[site.ID] = &siteRuntime{status: StatusRunning}
	}
	return buildSiteView(
		site,
		siteStatusFromRuntime(manager.runtimes[site.ID]),
		true,
		0,
		siteDomainRuleCounts(site, nil),
	), nil
}

// Update 修改并重启反向代理站点。
func (manager *Manager) Update(id int, patch SitePatch) (SiteView, error) {
	if patch.Empty() {
		return SiteView{}, validationError("至少需要提供一个要修改的字段")
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return SiteView{}, errors.New("反向代理管理器已关闭")
	}
	if !manager.started {
		return SiteView{}, errors.New("反向代理管理器尚未启动")
	}
	index, oldSite, exists := manager.siteByIDLocked(id)
	if !exists {
		return SiteView{}, ErrNotFound
	}
	oldRules := manager.sortedRulesForSiteLocked(id)
	updated := cloneSite(oldSite)
	applySitePatch(&updated, patch)
	if err := manager.normalizeSiteConfig(&updated); err != nil {
		return SiteView{}, err
	}
	cascadedRules := cascadeRuleDomainsForSite(oldRules, updated)
	normalizedRules, err := manager.normalizeRulesForSite(updated, cascadedRules)
	if err != nil {
		return SiteView{}, err
	}
	if err := manager.validatePortsLocked(updated, id); err != nil {
		return SiteView{}, err
	}
	updated.UpdatedAt = time.Now()

	nextSites := cloneSites(manager.sites)
	nextSites[index] = updated
	nextRules := cloneRulesMap(manager.rules)
	for _, rule := range normalizedRules {
		nextRules[rule.ID] = rule
	}
	if err := validateSharedPortHosts(nextSites, nextRules); err != nil {
		return SiteView{}, err
	}
	affectedPorts := listenerPortSet(oldSite, updated)
	if err := manager.reconcilePortsLocked(nextSites, nextRules, affectedPorts); err != nil {
		return SiteView{}, err
	}
	if err := saveSiteAndRulesToDB(manager.database, updated, normalizedRules); err != nil {
		if restoreErr := manager.reconcilePortsLocked(manager.sites, manager.rules, affectedPorts); restoreErr != nil {
			manager.logger.Error("回滚反向代理共享端口失败", "site_id", id, "error", restoreErr)
		}
		return SiteView{}, err
	}
	manager.sites = nextSites
	manager.rules = nextRules
	if updated.Disabled {
		delete(manager.runtimes, id)
	} else {
		manager.runtimes[id] = &siteRuntime{status: StatusRunning}
	}
	return buildSiteView(
		updated,
		siteStatusFromRuntime(manager.runtimes[id]),
		true,
		len(normalizedRules),
		siteDomainRuleCounts(updated, normalizedRules),
	), nil
}

// Delete 停止并删除反向代理站点及其全部子域名规则。
func (manager *Manager) Delete(id int) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("反向代理管理器已关闭")
	}
	index, oldSite, exists := manager.siteByIDLocked(id)
	if !exists {
		return ErrNotFound
	}
	oldRules := manager.sortedRulesForSiteLocked(id)
	nextSites := make([]Site, 0, len(manager.sites)-1)
	nextSites = append(nextSites, manager.sites[:index]...)
	nextSites = append(nextSites, manager.sites[index+1:]...)
	nextRules := cloneRulesMap(manager.rules)
	for _, rule := range oldRules {
		delete(nextRules, rule.ID)
	}
	affectedPorts := listenerPortSet(oldSite)
	if err := manager.reconcilePortsLocked(nextSites, nextRules, affectedPorts); err != nil {
		return err
	}
	if err := deleteSiteAndRulesFromDB(manager.database, id); err != nil {
		if restoreErr := manager.reconcilePortsLocked(manager.sites, manager.rules, affectedPorts); restoreErr != nil {
			manager.logger.Error("回滚反向代理共享端口失败", "site_id", id, "error", restoreErr)
		}
		return err
	}
	manager.sites = nextSites
	manager.rules = nextRules
	delete(manager.runtimes, id)
	return nil
}

// CreateRule 在站点下新增并应用一条子域名规则。
func (manager *Manager) CreateRule(siteID int, input RuleInput) (RuleView, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return RuleView{}, errors.New("反向代理管理器已关闭")
	}
	if !manager.started {
		return RuleView{}, errors.New("反向代理管理器尚未启动")
	}
	_, site, exists := manager.siteByIDLocked(siteID)
	if !exists {
		return RuleView{}, ErrNotFound
	}
	oldRules := manager.sortedRulesForSiteLocked(siteID)
	rule := ProxyRule{
		SiteID:                siteID,
		UID:                   forward.EnsureRuleUID(""),
		Subdomain:             input.Subdomain,
		Domains:               append([]string(nil), input.Domains...),
		Upstream:              input.Upstream,
		Disabled:              input.Disabled,
		RewriteHost:           input.RewriteHost,
		XForwarded:            cloneOptionalBool(input.XForwarded),
		InsecureSkipVerify:    input.InsecureSkipVerify,
		UpstreamHTTP2:         input.UpstreamHTTP2,
		DNSSync:               input.DNSSync,
		CustomRequestHeaders:  cloneCustomHeaders(input.CustomRequestHeaders),
		CustomResponseHeaders: cloneCustomHeaders(input.CustomResponseHeaders),
		ProtectionRuleIDs:     append([]int(nil), input.ProtectionRuleIDs...),
	}
	now := time.Now()
	rule.CreatedAt = now
	rule.UpdatedAt = now
	candidate := append(append([]ProxyRule(nil), oldRules...), rule)
	normalized, err := manager.normalizeRulesForSite(site, candidate)
	if err != nil {
		return RuleView{}, err
	}
	manager.nextRuleID++
	newIndex := -1
	for index := range normalized {
		if normalized[index].ID == 0 {
			normalized[index].ID = manager.nextRuleID
			newIndex = index
			break
		}
	}
	if newIndex < 0 {
		return RuleView{}, errors.New("新增反向代理子域名规则 ID 分配失败")
	}
	created := normalized[newIndex]
	sort.Slice(normalized, func(left, right int) bool {
		return normalized[left].ID < normalized[right].ID
	})

	nextRules := cloneRulesMap(manager.rules)
	nextRules[created.ID] = created
	if err := validateSharedPortHosts(manager.sites, nextRules); err != nil {
		return RuleView{}, err
	}
	affectedPorts := listenerPortSet(site)
	if err := manager.reconcilePortsLocked(manager.sites, nextRules, affectedPorts); err != nil {
		return RuleView{}, err
	}
	if err := saveRuleToDB(manager.database, created); err != nil {
		if restoreErr := manager.reconcilePortsLocked(manager.sites, manager.rules, affectedPorts); restoreErr != nil {
			manager.logger.Error("回滚反向代理共享端口失败", "rule_id", created.ID, "error", restoreErr)
		}
		return RuleView{}, err
	}
	manager.rules = nextRules
	if site.Disabled {
		delete(manager.runtimes, siteID)
	} else {
		manager.runtimes[siteID] = &siteRuntime{status: StatusRunning}
	}
	return buildRuleView(site, created, manager.runtimes[siteID], true), nil
}

// UpdateRule 修改站点下的一条子域名规则。
func (manager *Manager) UpdateRule(siteID int, ruleID int, patch RulePatch) (RuleView, error) {
	if patch.Empty() {
		return RuleView{}, validationError("至少需要提供一个要修改的字段")
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return RuleView{}, errors.New("反向代理管理器已关闭")
	}
	if !manager.started {
		return RuleView{}, errors.New("反向代理管理器尚未启动")
	}
	_, site, exists := manager.siteByIDLocked(siteID)
	if !exists {
		return RuleView{}, ErrNotFound
	}
	oldRule, exists := manager.rules[ruleID]
	if !exists || oldRule.SiteID != siteID {
		return RuleView{}, ErrRuleNotFound
	}
	oldRules := manager.sortedRulesForSiteLocked(siteID)
	updated := cloneRule(oldRule)
	applyRulePatch(&updated, patch)
	candidate := make([]ProxyRule, len(oldRules))
	for index := range oldRules {
		if oldRules[index].ID == ruleID {
			candidate[index] = updated
		} else {
			candidate[index] = oldRules[index]
		}
	}
	normalized, err := manager.normalizeRulesForSite(site, candidate)
	if err != nil {
		return RuleView{}, err
	}
	normalizedRule := ProxyRule{}
	for _, rule := range normalized {
		if rule.ID == ruleID {
			normalizedRule = rule
			break
		}
	}
	normalizedRule.UpdatedAt = time.Now()
	for index := range normalized {
		if normalized[index].ID == ruleID {
			normalized[index] = normalizedRule
			break
		}
	}

	nextRules := cloneRulesMap(manager.rules)
	nextRules[ruleID] = normalizedRule
	if err := validateSharedPortHosts(manager.sites, nextRules); err != nil {
		return RuleView{}, err
	}
	affectedPorts := listenerPortSet(site)
	if err := manager.reconcilePortsLocked(manager.sites, nextRules, affectedPorts); err != nil {
		return RuleView{}, err
	}
	if err := saveRuleToDB(manager.database, normalizedRule); err != nil {
		if restoreErr := manager.reconcilePortsLocked(manager.sites, manager.rules, affectedPorts); restoreErr != nil {
			manager.logger.Error("回滚反向代理共享端口失败", "rule_id", ruleID, "error", restoreErr)
		}
		return RuleView{}, err
	}
	manager.rules = nextRules
	if site.Disabled {
		delete(manager.runtimes, siteID)
	} else {
		manager.runtimes[siteID] = &siteRuntime{status: StatusRunning}
	}
	return buildRuleView(site, normalizedRule, manager.runtimes[siteID], true), nil
}

// DeleteRule 删除站点下的一条子域名规则。
func (manager *Manager) DeleteRule(siteID int, ruleID int) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("反向代理管理器已关闭")
	}
	if !manager.started {
		return errors.New("反向代理管理器尚未启动")
	}
	_, site, exists := manager.siteByIDLocked(siteID)
	if !exists {
		return ErrNotFound
	}
	oldRule, exists := manager.rules[ruleID]
	if !exists || oldRule.SiteID != siteID {
		return ErrRuleNotFound
	}
	nextRules := cloneRulesMap(manager.rules)
	delete(nextRules, ruleID)
	affectedPorts := listenerPortSet(site)
	if err := manager.reconcilePortsLocked(manager.sites, nextRules, affectedPorts); err != nil {
		return err
	}
	if err := deleteRuleFromDB(manager.database, ruleID); err != nil {
		if restoreErr := manager.reconcilePortsLocked(manager.sites, manager.rules, affectedPorts); restoreErr != nil {
			manager.logger.Error("回滚反向代理共享端口失败", "rule_id", ruleID, "error", restoreErr)
		}
		return err
	}
	manager.rules = nextRules
	if site.Disabled {
		delete(manager.runtimes, siteID)
	} else {
		manager.runtimes[siteID] = &siteRuntime{status: StatusRunning}
	}
	return nil
}

func siteStatusFromRuntime(runtime *siteRuntime) siteStatus {
	if runtime == nil {
		return siteStatus{}
	}
	return siteStatus{status: runtime.status, message: runtime.message}
}

func buildSiteView(
	site Site,
	status siteStatus,
	started bool,
	ruleCount int,
	domainRuleCounts map[string]int,
) SiteView {
	site = cloneSite(site)
	counts := make(map[string]int, len(site.Domains))
	for _, binding := range site.Domains {
		counts[binding.Domain] = domainRuleCounts[binding.Domain]
	}
	view := SiteView{
		Site:             site,
		RuleCount:        ruleCount,
		DomainRuleCounts: counts,
	}
	switch {
	case status.status == StatusError:
		view.Status = StatusError
		view.StatusMessage = status.message
	case site.Disabled:
		view.Status = StatusDisabled
	case status.status == StatusRunning:
		view.Status = StatusRunning
	case started:
		view.Status = StatusStopped
	default:
		view.Status = StatusStopped
	}
	return view
}

func buildRuleView(site Site, rule ProxyRule, runtime *siteRuntime, started bool) RuleView {
	view := RuleView{ProxyRule: cloneRule(rule)}
	siteStatus := buildSiteView(site, siteStatusFromRuntime(runtime), started, 0, nil)
	switch {
	case rule.Disabled:
		view.Status = StatusDisabled
	case siteStatus.Status == StatusDisabled:
		view.Status = StatusDisabled
		view.StatusMessage = "所属站点已停用"
	case siteStatus.Status == StatusError:
		view.Status = StatusError
		view.StatusMessage = siteStatus.StatusMessage
	case siteStatus.Status == StatusRunning:
		view.Status = StatusRunning
	default:
		view.Status = StatusStopped
		view.StatusMessage = siteStatus.StatusMessage
	}
	return view
}

func (manager *Manager) validatePortsLocked(site Site, _ int) error {
	for _, listener := range site.Listeners {
		if manager.portOwner != nil {
			if owner := strings.TrimSpace(manager.portOwner(listener.Port)); owner != "" {
				return portConflictError(fmt.Sprintf("端口 %d 已被%s占用", listener.Port, owner))
			}
		}
	}
	return nil
}

func (manager *Manager) normalizeSiteConfig(site *Site) error {
	if len(site.Listeners) == 0 {
		return validationError("至少需要配置一个监听端口")
	}
	usedPorts := make(map[int]struct{}, len(site.Listeners))
	hasHTTP := false
	hasHTTPS := false
	for index := range site.Listeners {
		listener := &site.Listeners[index]
		if listener.Port < 1 || listener.Port > 65535 {
			return validationError(fmt.Sprintf("第 %d 个监听端口无效", index+1))
		}
		if _, duplicate := usedPorts[listener.Port]; duplicate {
			return validationError(fmt.Sprintf("监听端口 %d 重复", listener.Port))
		}
		usedPorts[listener.Port] = struct{}{}
		listener.Protocol = strings.ToLower(strings.TrimSpace(listener.Protocol))
		switch listener.Protocol {
		case ProtocolHTTP:
			hasHTTP = true
		case ProtocolHTTPS:
			hasHTTPS = true
		default:
			return validationError(fmt.Sprintf("监听端口 %d 的协议必须为 http 或 https", listener.Port))
		}
	}
	if len(site.Domains) == 0 {
		return validationError("至少需要配置一个站点域名")
	}
	usedDomains := make(map[string]struct{}, len(site.Domains))
	for index := range site.Domains {
		binding := &site.Domains[index]
		domain, err := normalizeBaseDomain(binding.Domain)
		if err != nil {
			return err
		}
		binding.Domain = domain
		if _, duplicate := usedDomains[domain]; duplicate {
			return validationError(fmt.Sprintf("站点域名 %s 重复", domain))
		}
		usedDomains[domain] = struct{}{}
		if binding.CertificateID < 0 {
			return validationError(fmt.Sprintf("域名 %s 的证书 ID 无效", domain))
		}
	}
	site.Name = strings.TrimSpace(site.Name)
	if site.Name == "" {
		site.Name = site.Domains[0].Domain
	}
	if len([]rune(site.Name)) > 80 {
		return validationError("站点名称不能超过 80 个字符")
	}
	for _, character := range site.Name {
		if character < 32 || character == 127 {
			return validationError("站点名称包含无效字符")
		}
	}
	protectionIDs, err := normalizeProtectionRuleIDs(site.ProtectionRuleIDs)
	if err != nil {
		return err
	}
	site.ProtectionRuleIDs = protectionIDs
	if manager.protectionProvider != nil {
		if err := manager.protectionProvider.ValidateReverseProxyProtectionRuleIDs(protectionIDs); err != nil {
			return validationError(err.Error())
		}
	}
	if site.RedirectHTTPToHTTPS && (!hasHTTP || !hasHTTPS) {
		return validationError("启用 HTTP 跳转 HTTPS 时需要同时配置 HTTP 和 HTTPS 监听端口")
	}
	return nil
}

func (manager *Manager) normalizeRulesForSite(
	site Site,
	source []ProxyRule,
) ([]ProxyRule, error) {
	normalized := make([]ProxyRule, len(source))
	for index := range source {
		rule := cloneRule(source[index])
		rule.SiteID = site.ID
		if err := manager.normalizeRule(&rule, site); err != nil {
			return nil, err
		}
		normalized[index] = rule
	}
	sort.Slice(normalized, func(left, right int) bool {
		if normalized[left].ID == 0 || normalized[right].ID == 0 {
			return normalized[left].ID > normalized[right].ID
		}
		return normalized[left].ID < normalized[right].ID
	})
	usedHosts := make(map[string]ProxyRule)
	for _, rule := range normalized {
		for _, host := range ruleEffectiveHosts(rule) {
			if owner, exists := usedHosts[host]; exists {
				return nil, validationError(fmt.Sprintf(
					"域名 %s 同时被子域名规则“%s”和“%s”匹配",
					host,
					ruleDisplaySubdomain(owner.Subdomain),
					ruleDisplaySubdomain(rule.Subdomain),
				))
			}
			usedHosts[host] = rule
		}
	}
	return normalized, nil
}

func (manager *Manager) normalizeRule(rule *ProxyRule, site Site) error {
	subdomain, err := normalizeProxySubdomain(rule.Subdomain)
	if err != nil {
		return err
	}
	rule.Subdomain = subdomain
	siteDomains := make([]string, 0, len(site.Domains))
	for _, binding := range site.Domains {
		siteDomains = append(siteDomains, binding.Domain)
	}
	if len(siteDomains) == 0 {
		return validationError("站点至少需要配置一个域名")
	}
	if len(rule.Domains) == 0 {
		rule.Domains = siteDomains
	}
	allowedDomains := make(map[string]struct{}, len(siteDomains))
	for _, domain := range siteDomains {
		allowedDomains[domain] = struct{}{}
	}
	usedDomains := make(map[string]struct{}, len(rule.Domains))
	normalizedDomains := make([]string, 0, len(rule.Domains))
	for _, rawDomain := range rule.Domains {
		domain, err := normalizeBaseDomain(rawDomain)
		if err != nil {
			return err
		}
		if _, duplicate := usedDomains[domain]; duplicate {
			return validationError(fmt.Sprintf("子域名规则重复勾选站点域名 %s", domain))
		}
		if _, exists := allowedDomains[domain]; !exists {
			return validationError(fmt.Sprintf("域名 %s 不在站点支持的域名列表中", domain))
		}
		if rule.Subdomain != SubdomainRoot &&
			rule.Subdomain != SubdomainWildcard &&
			(rule.Subdomain == domain || strings.HasSuffix(rule.Subdomain, "."+domain)) {
			return validationError("子域名请只填写前缀，例如 www、* 或 @，不要包含完整站点域名")
		}
		usedDomains[domain] = struct{}{}
		normalizedDomains = append(normalizedDomains, domain)
	}
	rule.Domains = normalizedDomains
	upstream, err := validateUpstream(rule.Upstream)
	if err != nil {
		return err
	}
	rule.Upstream = upstream
	customRequestHeaders, err := normalizeCustomHeaders(rule.CustomRequestHeaders, headerPhaseRequest)
	if err != nil {
		return err
	}
	rule.CustomRequestHeaders = customRequestHeaders
	customResponseHeaders, err := normalizeCustomHeaders(rule.CustomResponseHeaders, headerPhaseResponse)
	if err != nil {
		return err
	}
	rule.CustomResponseHeaders = customResponseHeaders
	protectionIDs, err := normalizeProtectionRuleIDs(rule.ProtectionRuleIDs)
	if err != nil {
		return err
	}
	rule.ProtectionRuleIDs = protectionIDs
	if manager.protectionProvider != nil {
		if err := manager.protectionProvider.ValidateReverseProxyProtectionRuleIDs(protectionIDs); err != nil {
			return validationError(err.Error())
		}
	}
	return nil
}

func cascadeRuleDomainsForSite(rules []ProxyRule, site Site) []ProxyRule {
	allowed := make(map[string]struct{}, len(site.Domains))
	allDomains := make([]string, 0, len(site.Domains))
	for _, binding := range site.Domains {
		allowed[binding.Domain] = struct{}{}
		allDomains = append(allDomains, binding.Domain)
	}
	cascaded := make([]ProxyRule, len(rules))
	for index := range rules {
		rule := cloneRule(rules[index])
		filtered := make([]string, 0, len(rule.Domains))
		for _, domain := range rule.Domains {
			if _, exists := allowed[domain]; exists {
				filtered = append(filtered, domain)
			}
		}
		if len(filtered) == 0 {
			filtered = append(filtered, allDomains...)
		}
		rule.Domains = filtered
		cascaded[index] = rule
	}
	return cascaded
}

func listenSite(address string) (net.Listener, error) {
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		listener, err := net.Listen("tcp4", address)
		if err == nil {
			return listener, nil
		}
		lastErr = err
		if attempt == 4 || !isAddressInUseError(err) {
			return nil, err
		}
		time.Sleep(time.Duration(attempt+1) * 20 * time.Millisecond)
	}
	return nil, lastErr
}

func isAddressInUseError(err error) bool {
	message := strings.ToLower(err.Error())
	return strings.Contains(message, "address already in use") ||
		strings.Contains(message, "only one usage of each socket address")
}

func (manager *Manager) authorizeRequest(
	protectionIDs []int,
	remoteAddress string,
	scope string,
) (
	allowed bool,
	requiresAuth bool,
	authRuleID int,
	authRuleName string,
	authConfig forward.ProtectionAuthConfig,
	reason string,
) {
	if len(protectionIDs) == 0 || manager.protectionProvider == nil {
		return true, false, 0, "", forward.ProtectionAuthConfig{}, ""
	}
	allowed, requiresAuth, authRuleID, authRuleName, authConfig, reason = manager.protectionProvider.AuthorizeReverseProxy(
		protectionIDs,
		remoteClientIP(remoteAddress),
		scope,
	)
	if allowed {
		return true, requiresAuth, authRuleID, authRuleName, authConfig, ""
	}
	manager.logger.Warn(
		"反向代理请求被防护规则拦截",
		"scope", scope,
		"client", remoteAddress,
		"reason", reason,
	)
	return false, false, 0, "", forward.ProtectionAuthConfig{}, reason
}

func (manager *Manager) newReverseProxy(site Site, rule ProxyRule) (*httputil.ReverseProxy, error) {
	target, err := url.Parse(rule.Upstream)
	if err != nil {
		return nil, fmt.Errorf("解析上游地址失败: %w", err)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(proxyRequest *httputil.ProxyRequest) {
			inbound := proxyRequest.In
			responseStateFromRequest(inbound).markUpstreamStart()
			proxyRequest.SetURL(target)
			if rule.RewriteHost {
				proxyRequest.Out.Host = target.Host
			} else {
				proxyRequest.Out.Host = inbound.Host
			}
			if rule.xForwardedEnabled() {
				proxyRequest.Out.Header["X-Forwarded-For"] = append([]string(nil), inbound.Header.Values("X-Forwarded-For")...)
				proxyRequest.SetXForwarded()
			}
			if forwarded, exists := inbound.Header["Forwarded"]; exists {
				proxyRequest.Out.Header["Forwarded"] = append([]string(nil), forwarded...)
			}
			fallbackContext := headerVariableContext{request: inbound, phase: headerPhaseRequest}
			for _, header := range rule.CustomRequestHeaders {
				value, expandErr := expandHeaderValue(header.Value, fallbackContext)
				if expandErr != nil {
					manager.logger.Warn(
						"反向代理自定义请求头展开失败",
						"site_id", site.ID,
						"rule_id", rule.ID,
						"header", header.Name,
						"error", expandErr,
					)
					continue
				}
				proxyRequest.Out.Header.Set(header.Name, value)
			}
		},
	}
	proxy.BufferPool = upstreamProxyBuffers
	baseTransport := manager.transport
	if rule.UpstreamHTTP2 {
		baseTransport = manager.transportHTTP2
	}
	proxy.Transport = baseTransport
	if rule.InsecureSkipVerify {
		base := baseTransport
		if base == nil {
			if defaultTransport, ok := http.DefaultTransport.(*http.Transport); ok {
				base = defaultTransport
			} else {
				base = &http.Transport{}
			}
		}
		transport := base.Clone()
		tlsConfig := &tls.Config{InsecureSkipVerify: true}
		if transport.TLSClientConfig != nil {
			tlsConfig = transport.TLSClientConfig.Clone()
			tlsConfig.InsecureSkipVerify = true
		}
		transport.TLSClientConfig = tlsConfig
		proxy.Transport = transport
	}
	proxy.FlushInterval = proxyFlushInterval
	proxy.ModifyResponse = func(response *http.Response) error {
		if state := responseStateFromRequest(response.Request); state != nil {
			state.recordUpstream(target.Host, response)
			if state.claimResponseHeaderApplication() {
				applyCustomResponseHeaders(
					response.Header,
					headerVariableContext{
						request:    state.request,
						statusCode: response.StatusCode,
						upstream:   state.snapshot(),
						startedAt:  state.startedAt,
					},
					rule.CustomResponseHeaders,
					manager.logger,
				)
			}
		}
		return nil
	}
	proxy.ErrorHandler = func(writer http.ResponseWriter, request *http.Request, err error) {
		if record, ok := request.Context().Value(reverseProxyRecordContextKey{}).(*reverseProxyRequestRecord); ok {
			record.setUpstreamError(err)
		}
		if state := responseStateFromRequest(request); state != nil {
			state.releaseResponseHeaderApplication()
			state.recordUpstreamError(target.Host)
		}
		manager.logger.Error(
			"反向代理上游请求失败",
			"site_id", site.ID,
			"site", site.Name,
			"rule_id", rule.ID,
			"subdomain", ruleDisplaySubdomain(rule.Subdomain),
			"domains", rule.Domains,
			"upstream", rule.Upstream,
			"error", err,
		)
		http.Error(writer, http.StatusText(http.StatusBadGateway), http.StatusBadGateway)
	}
	return proxy, nil
}

func (manager *Manager) rulesForSiteLocked(siteID int) []ProxyRule {
	rules := make([]ProxyRule, 0)
	for _, rule := range manager.rules {
		if rule.SiteID == siteID {
			rules = append(rules, cloneRule(rule))
		}
	}
	sort.Slice(rules, func(left, right int) bool {
		return rules[left].ID < rules[right].ID
	})
	return rules
}

func (manager *Manager) sortedRulesForSiteLocked(siteID int) []ProxyRule {
	return manager.rulesForSiteLocked(siteID)
}

func (manager *Manager) siteByIDLocked(id int) (int, Site, bool) {
	for index := range manager.sites {
		if manager.sites[index].ID == id {
			return index, cloneSite(manager.sites[index]), true
		}
	}
	return -1, Site{}, false
}

func cloneSite(site Site) Site {
	site.Listeners = append([]Listener(nil), site.Listeners...)
	site.Domains = append([]DomainBinding(nil), site.Domains...)
	site.ProtectionRuleIDs = append([]int(nil), site.ProtectionRuleIDs...)
	return site
}

func cloneRule(rule ProxyRule) ProxyRule {
	rule.Domains = append([]string(nil), rule.Domains...)
	rule.XForwarded = cloneOptionalBool(rule.XForwarded)
	rule.CustomRequestHeaders = cloneCustomHeaders(rule.CustomRequestHeaders)
	rule.CustomResponseHeaders = cloneCustomHeaders(rule.CustomResponseHeaders)
	rule.ProtectionRuleIDs = append([]int(nil), rule.ProtectionRuleIDs...)
	return rule
}

func cloneCustomHeaders(headers []CustomHeader) []CustomHeader {
	if len(headers) == 0 {
		return nil
	}
	return append([]CustomHeader(nil), headers...)
}

func cloneOptionalBool(value *bool) *bool {
	if value == nil {
		return nil
	}
	cloned := *value
	return &cloned
}

func (rule ProxyRule) xForwardedEnabled() bool {
	return rule.XForwarded == nil || *rule.XForwarded
}

func applySitePatch(site *Site, patch SitePatch) {
	if patch.Name != nil {
		site.Name = *patch.Name
	}
	if patch.Disabled != nil {
		site.Disabled = *patch.Disabled
	}
	if patch.Listeners != nil {
		site.Listeners = append([]Listener(nil), (*patch.Listeners)...)
	}
	if patch.Domains != nil {
		site.Domains = append([]DomainBinding(nil), (*patch.Domains)...)
	}
	if patch.ProtectionRuleIDs != nil {
		site.ProtectionRuleIDs = append([]int(nil), (*patch.ProtectionRuleIDs)...)
	}
	if patch.RedirectHTTPToHTTPS != nil {
		site.RedirectHTTPToHTTPS = *patch.RedirectHTTPToHTTPS
	}
	if patch.NotFoundPageEnabled != nil {
		site.NotFoundPageEnabled = *patch.NotFoundPageEnabled
	}
}

func applyRulePatch(rule *ProxyRule, patch RulePatch) {
	if patch.Subdomain != nil {
		rule.Subdomain = *patch.Subdomain
	}
	if patch.Domains != nil {
		rule.Domains = append([]string(nil), (*patch.Domains)...)
	}
	if patch.Upstream != nil {
		rule.Upstream = *patch.Upstream
	}
	if patch.Disabled != nil {
		rule.Disabled = *patch.Disabled
	}
	if patch.RewriteHost != nil {
		rule.RewriteHost = *patch.RewriteHost
	}
	if patch.XForwarded != nil {
		rule.XForwarded = cloneOptionalBool(patch.XForwarded)
	}
	if patch.InsecureSkipVerify != nil {
		rule.InsecureSkipVerify = *patch.InsecureSkipVerify
	}
	if patch.UpstreamHTTP2 != nil {
		rule.UpstreamHTTP2 = *patch.UpstreamHTTP2
	}
	if patch.DNSSync != nil {
		rule.DNSSync = *patch.DNSSync
	}
	if patch.CustomRequestHeaders != nil {
		rule.CustomRequestHeaders = cloneCustomHeaders(*patch.CustomRequestHeaders)
	}
	if patch.CustomResponseHeaders != nil {
		rule.CustomResponseHeaders = cloneCustomHeaders(*patch.CustomResponseHeaders)
	}
	if patch.ProtectionRuleIDs != nil {
		rule.ProtectionRuleIDs = append([]int(nil), (*patch.ProtectionRuleIDs)...)
	}
}

func siteDomainRuleCounts(site Site, rules []ProxyRule) map[string]int {
	counts := make(map[string]int, len(site.Domains))
	for _, binding := range site.Domains {
		counts[binding.Domain] = 0
	}
	for _, rule := range rules {
		for _, domain := range rule.Domains {
			if _, exists := counts[domain]; exists {
				counts[domain]++
			}
		}
	}
	return counts
}

func ruleEffectiveHosts(rule ProxyRule) []string {
	hosts := make([]string, 0, len(rule.Domains))
	for _, domain := range rule.Domains {
		hosts = append(hosts, effectiveRuleHost(rule.Subdomain, domain))
	}
	return hosts
}

func effectiveRuleHost(subdomain string, domain string) string {
	switch subdomain {
	case SubdomainRoot:
		return domain
	case SubdomainWildcard:
		return "*." + domain
	default:
		return subdomain + "." + domain
	}
}

func ruleDisplaySubdomain(subdomain string) string {
	if subdomain == "" {
		return SubdomainRoot
	}
	return subdomain
}

func normalizeProtectionRuleIDs(ids []int) ([]int, error) {
	if len(ids) == 0 {
		return []int{}, nil
	}
	seen := make(map[int]struct{}, len(ids))
	normalized := make([]int, 0, len(ids))
	for _, id := range ids {
		if id < 0 {
			return nil, validationError(fmt.Sprintf("防护规则 ID %d 无效", id))
		}
		if _, duplicate := seen[id]; duplicate {
			return nil, validationError(fmt.Sprintf("防护规则 %d 重复引用", id))
		}
		seen[id] = struct{}{}
		normalized = append(normalized, id)
	}
	return normalized, nil
}

func mergeProtectionRuleIDs(primary []int, inherited []int) []int {
	if len(primary) == 0 && len(inherited) == 0 {
		return nil
	}
	merged := make([]int, 0, len(primary)+len(inherited))
	seen := make(map[int]struct{}, len(primary)+len(inherited))
	for _, ids := range [][]int{primary, inherited} {
		for _, id := range ids {
			if _, duplicate := seen[id]; duplicate {
				continue
			}
			seen[id] = struct{}{}
			merged = append(merged, id)
		}
	}
	return merged
}

func intSliceContains(ids []int, wanted int) bool {
	for _, id := range ids {
		if id == wanted {
			return true
		}
	}
	return false
}

func normalizeBaseDomain(input string) (string, error) {
	domain := strings.TrimSuffix(strings.TrimSpace(input), ".")
	if domain == "" {
		return "", validationError("域名不能为空")
	}
	if strings.ContainsAny(domain, " /:\\?#@[]*") {
		return "", validationError("站点域名格式不正确，泛域名请在子域名规则中使用 *")
	}
	if net.ParseIP(domain) != nil {
		return "", validationError("反向代理站点暂不支持 IP 地址")
	}
	ascii, err := idna.Lookup.ToASCII(domain)
	if err != nil {
		return "", validationError("域名格式不正确")
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if ascii == "" || !strings.Contains(ascii, ".") || len(ascii) > 253 {
		return "", validationError("域名格式不正确")
	}
	for _, label := range strings.Split(ascii, ".") {
		if !validProxyLabel(label) {
			return "", validationError("域名格式不正确")
		}
	}
	return ascii, nil
}

func normalizeProxySubdomain(input string) (string, error) {
	value := strings.TrimSuffix(strings.TrimSpace(input), ".")
	if value == "" || value == SubdomainRoot {
		return SubdomainRoot, nil
	}
	if value == SubdomainWildcard {
		return SubdomainWildcard, nil
	}
	if strings.Contains(value, "*") {
		return "", validationError("泛域名子域名只支持填写 *")
	}
	if strings.ContainsAny(value, " /:\\?#@[]") {
		return "", validationError("子域名格式不正确")
	}
	ascii, err := idna.Lookup.ToASCII(value)
	if err != nil {
		return "", validationError("子域名格式不正确")
	}
	ascii = strings.ToLower(strings.Trim(ascii, "."))
	if ascii == "" || len(ascii) > 253 {
		return "", validationError("子域名格式不正确")
	}
	for _, label := range strings.Split(ascii, ".") {
		if !validProxyLabel(label) {
			return "", validationError("子域名格式不正确")
		}
	}
	return ascii, nil
}

func validProxyLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if !isProxyAlphaNumeric(label[0]) || !isProxyAlphaNumeric(label[len(label)-1]) {
		return false
	}
	for index := 1; index < len(label)-1; index++ {
		character := label[index]
		if !isProxyAlphaNumeric(character) && character != '-' {
			return false
		}
	}
	return true
}

func isProxyAlphaNumeric(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
}

func validateUpstream(raw string) (string, error) {
	upstream := strings.TrimSpace(raw)
	if upstream == "" {
		return "", validationError("上游地址不能为空")
	}
	parsed, err := url.Parse(upstream)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", validationError("上游地址必须为 http:// 或 https:// 地址")
	}
	if parsed.User != nil {
		return "", validationError("上游地址不能包含用户名或密码")
	}
	if parsed.Fragment != "" {
		return "", validationError("上游地址不能包含 fragment")
	}
	return upstream, nil
}

func requestHost(raw string) string {
	raw = strings.TrimSpace(raw)
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	return normalizeProxyHost(raw)
}

func normalizeProxyHost(host string) string {
	host = strings.TrimSpace(strings.Trim(host, "[]"))
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func remoteClientIP(remoteAddress string) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddress))
	if err != nil {
		host = strings.Trim(strings.TrimSpace(remoteAddress), "[]")
	}
	return net.ParseIP(host)
}

func domainMatchesProxyPattern(pattern string, host string) bool {
	pattern = normalizeProxyHost(pattern)
	host = normalizeProxyHost(host)
	if pattern == host {
		return true
	}
	if !strings.HasPrefix(pattern, "*.") {
		return false
	}
	suffix := strings.TrimPrefix(pattern, "*.")
	if !strings.HasSuffix(host, "."+suffix) {
		return false
	}
	label := strings.TrimSuffix(host, "."+suffix)
	return label != "" && !strings.Contains(label, ".")
}

func listenerPorts(listeners []Listener) []int {
	ports := make([]int, 0, len(listeners))
	for _, listener := range listeners {
		ports = append(ports, listener.Port)
	}
	return ports
}

func (manager *Manager) trackActiveRuleRequest(ruleKey string) func() {
	if manager == nil || ruleKey == "" {
		return func() {}
	}
	manager.activeMu.Lock()
	if manager.activeRequests == nil {
		manager.activeRequests = make(map[string]int64)
	}
	manager.activeRequests[ruleKey]++
	manager.activeMu.Unlock()
	return func() {
		manager.activeMu.Lock()
		if manager.activeRequests[ruleKey] <= 1 {
			delete(manager.activeRequests, ruleKey)
		} else {
			manager.activeRequests[ruleKey]--
		}
		manager.activeMu.Unlock()
	}
}

// ActiveRuleRequestCounts 返回当前进行中的反向代理请求数。
func (manager *Manager) ActiveRuleRequestCounts() map[string]int64 {
	if manager == nil {
		return nil
	}
	manager.activeMu.Lock()
	defer manager.activeMu.Unlock()
	counts := make(map[string]int64, len(manager.activeRequests))
	for key, count := range manager.activeRequests {
		if count > 0 {
			counts[key] = count
		}
	}
	return counts
}

package forward

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netedgemanager/internal/geoip"
)

const (
	dialTimeout           = 10 * time.Second
	acceptRetryDelay      = 100 * time.Millisecond
	recordRetentionPeriod = time.Hour
	listenNetwork         = "tcp4"
	udpListenNetwork      = "udp4"
	udpDialNetwork        = "udp"
	publicListenHost      = "0.0.0.0"

	defaultUDPSessionIdleTimeout = 60 * time.Second
	defaultMaxUDPSessionsPerRule = 512
)

// Manager 管理所有可动态增删、修改和启停的流量转发。
type Manager struct {
	logger *slog.Logger
	dialer *net.Dialer

	mu                sync.RWMutex
	started           bool
	closed            bool
	ctx               context.Context
	cancel            context.CancelFunc
	rules             map[int]*managedRule
	nextRuleID        int
	logs              *LogCenter
	limiter           *attemptLimiter
	blacklist         *dynamicBlacklistStore
	reverseLimitersMu sync.Mutex
	reverseLimiters   map[string]*attemptLimiter
	udpIdleTimeout    time.Duration
	maxUDPSessions    int

	protection      atomic.Pointer[compiledProtection]
	protectionRules []ProtectionRule
	geo             atomic.Pointer[geoipLocatorHolder]
	geoRetiredMu    sync.Mutex
	geoRetired      []geoip.Locator

	closeOnce sync.Once
	closeErr  error
}

type managedRule struct {
	rule    Rule
	runners []*ruleRunner
}

type geoipLocatorHolder struct {
	locator geoip.Locator
}

// NewManager 创建一个端口转发管理器。
func NewManager(logger *slog.Logger) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	logs, _ := newLogCenter(logger, newRecordStore(maxForwardRecords))
	return &Manager{
		logger:          logger,
		dialer:          &net.Dialer{Timeout: dialTimeout},
		rules:           make(map[int]*managedRule),
		logs:            logs,
		limiter:         newAttemptLimiter(),
		blacklist:       newDynamicBlacklistStore(),
		reverseLimiters: make(map[string]*attemptLimiter),
		udpIdleTimeout:  defaultUDPSessionIdleTimeout,
		maxUDPSessions:  defaultMaxUDPSessionsPerRule,
	}
}

// SetRecordDatabase 使用独立数据库持久化转发记录，必须在 Start 之前调用。
func (manager *Manager) SetRecordDatabase(database *RecordDatabase) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("端口转发管理器已关闭")
	}
	if manager.started {
		return errors.New("端口转发管理器启动后不能再切换记录数据库")
	}
	if database == nil {
		return errors.New("记录数据库不能为空")
	}
	if manager.logs.store.database != nil && manager.logs.store.database != database {
		return errors.New("转发管理器已绑定其他数据库")
	}
	store := newDatabaseRecordStore(database)
	if err := store.recoverActive(); err != nil {
		return err
	}
	deleted, err := store.maintainRetention(time.Now(), recordRetentionLimit)
	if err != nil {
		return err
	}
	if deleted > 0 {
		manager.logger.Info("已清理超过保留策略的转发记录", "count", deleted, "database", database.path)
	}
	logs, err := newLogCenter(manager.logger, store)
	if err != nil {
		return err
	}
	manager.logs = logs
	return nil
}

// SetGeoIP 设置或替换 GeoIP 查询器。
func (manager *Manager) SetGeoIP(locator geoip.Locator) {
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		if closer, ok := locator.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
		return
	}
	var next *geoipLocatorHolder
	if locator == nil {
		next = nil
	} else {
		next = &geoipLocatorHolder{locator: locator}
	}
	previous := manager.geo.Swap(next)
	if previous != nil && previous.locator != nil {
		if _, closable := previous.locator.(interface{ Close() error }); closable {
			manager.geoRetiredMu.Lock()
			manager.geoRetired = append(manager.geoRetired, previous.locator)
			manager.geoRetiredMu.Unlock()
		}
	}
	manager.mu.Unlock()
}

func (manager *Manager) geoLocator() geoip.Locator {
	holder := manager.geo.Load()
	if holder == nil {
		return nil
	}
	return holder.locator
}

// ClientIPAllowedByRegions 判断客户端地址是否属于允许地区。
// 本机地址始终放行；其他内网地址由 allowLAN 控制；公网地址通过 GeoIP 匹配。
func (manager *Manager) ClientIPAllowedByRegions(clientIP string, allowedRegions []string, allowLAN bool) bool {
	host := strings.TrimSpace(clientIP)
	if parsed := net.ParseIP(host); parsed == nil {
		if splitHost, _, err := net.SplitHostPort(host); err == nil {
			host = splitHost
		}
	}
	if zoneIndex := strings.LastIndex(host, "%"); zoneIndex >= 0 {
		host = host[:zoneIndex]
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		ip = ipv4
	}
	if isLocalMachineIP(ip) {
		return true
	}
	if isPrivateIP(ip) {
		return allowLAN
	}
	locator := manager.geoLocator()
	if locator == nil {
		return false
	}
	location, ok := locator.Lookup(ip)
	if !ok {
		return false
	}
	for _, region := range allowedRegions {
		if geoip.MatchRegion(region, location) {
			return true
		}
	}
	return false
}

func isLocalMachineIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, address := range addresses {
		var candidate net.IP
		switch value := address.(type) {
		case *net.IPNet:
			candidate = value.IP
		case *net.IPAddr:
			candidate = value.IP
		}
		if candidate != nil && candidate.Equal(ip) {
			return true
		}
	}
	return false
}

// Start 启动管理器并绑定配置中的初始规则，允许初始规则为空。
func (manager *Manager) Start(config Config) error {
	if err := config.normalizeAndValidate(); err != nil {
		return err
	}
	protection, err := compileProtectionRules(config.ProtectionRules)
	if err != nil {
		return err
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("端口转发管理器已关闭")
	}
	if manager.started {
		return errors.New("端口转发管理器已启动")
	}
	manager.protectionRules = append(make([]ProtectionRule, 0, len(config.ProtectionRules)), config.ProtectionRules...)
	manager.protection.Store(protection)

	ctx, cancel := context.WithCancel(context.Background())
	rules := make(map[int]*managedRule, len(config.Rules))
	maxRuleID := manager.nextRuleID
	for index := range config.Rules {
		config.Rules[index].UID = EnsureRuleUID(config.Rules[index].UID)
	}
	for _, rule := range config.Rules {
		var runners []*ruleRunner
		if !rule.Disabled {
			var err error
			runners, err = manager.startRuleRunners(ctx, rule)
			if err != nil {
				for _, opened := range rules {
					_ = stopRuleRunners(opened.runners)
				}
				cancel()
				return err
			}
		}
		rules[rule.ID] = &managedRule{rule: rule, runners: runners}
		if rule.ID > maxRuleID {
			maxRuleID = rule.ID
		}
	}

	manager.ctx = ctx
	manager.cancel = cancel
	manager.rules = rules
	manager.nextRuleID = maxRuleID
	manager.started = true
	manager.logs.Start()
	return nil
}

// AddRule 校验并立即启动一条新规则。
func (manager *Manager) AddRule(rule Rule) (Rule, error) {
	if err := normalizeAndValidateRule(&rule); err != nil {
		return Rule{}, err
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return Rule{}, errors.New("端口转发管理器已关闭")
	}
	if !manager.started {
		return Rule{}, errors.New("端口转发管理器尚未启动")
	}
	ruleID := rule.ID
	if ruleID == 0 {
		ruleID = manager.nextRuleID + 1
	}
	if _, exists := manager.rules[ruleID]; exists {
		return Rule{}, fmt.Errorf("流量转发 ID %d 已存在", ruleID)
	}
	if err := manager.validateProtectionReferences(rule.ProtectionRuleIDs, false); err != nil {
		return Rule{}, err
	}
	rule.ID = ruleID
	rule.UID = EnsureRuleUID(rule.UID)
	if err := manager.validateRulePortConflictsLocked(rule, 0); err != nil {
		return Rule{}, err
	}

	var runners []*ruleRunner
	if !rule.Disabled {
		var err error
		runners, err = manager.startRuleRunners(manager.ctx, rule)
		if err != nil {
			return Rule{}, err
		}
	}
	manager.rules[ruleID] = &managedRule{rule: rule, runners: runners}
	if ruleID > manager.nextRuleID {
		manager.nextRuleID = ruleID
	}
	return rule, nil
}

// Rule 返回指定规则 ID 的规则；兼容传入旧版本地端口进行查找。
func (manager *Manager) Rule(identifier int) (Rule, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	_, managed, exists := manager.resolveRuleLocked(identifier)
	if !exists {
		return Rule{}, false
	}
	return managed.rule, true
}

// UpdateRule 修改指定规则的映射，并在需要时原子重启全部监听。
func (manager *Manager) UpdateRule(identifier int, rule Rule) (previous Rule, updated Rule, exists bool, err error) {
	if err := normalizeAndValidateRule(&rule); err != nil {
		return Rule{}, Rule{}, false, err
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if !manager.started || manager.closed {
		return Rule{}, Rule{}, false, errors.New("端口转发管理器不可用")
	}

	ruleID, managed, exists := manager.resolveRuleLocked(identifier)
	if !exists {
		return Rule{}, Rule{}, false, nil
	}
	rule.ID = ruleID
	if strings.TrimSpace(rule.UID) == "" {
		rule.UID = managed.rule.UID
	}
	if err := manager.validateProtectionReferences(rule.ProtectionRuleIDs, false); err != nil {
		return Rule{}, Rule{}, true, err
	}
	if err := manager.validateRulePortConflictsLocked(rule, ruleID); err != nil {
		return Rule{}, Rule{}, true, err
	}

	previous = managed.rule
	if err := stopRuleRunners(managed.runners); err != nil {
		return Rule{}, Rule{}, true, fmt.Errorf("停止原流量转发失败: %w", err)
	}
	managed.runners = nil

	var runners []*ruleRunner
	if !rule.Disabled {
		runners, err = manager.startRuleRunners(manager.ctx, rule)
		if err != nil {
			if !previous.Disabled {
				restored, restoreErr := manager.startRuleRunners(manager.ctx, previous)
				if restoreErr != nil {
					managed.rule.Disabled = true
					manager.logger.Error("恢复原流量转发失败", "rule_id", ruleID, "error", restoreErr)
					return Rule{}, Rule{}, true, errors.Join(err, fmt.Errorf("恢复原流量转发失败: %w", restoreErr))
				}
				managed.runners = restored
			}
			return Rule{}, Rule{}, true, err
		}
	}

	managed.rule = rule
	managed.runners = runners
	return previous, rule, true, nil
}

// RemoveRule 停止并删除指定规则。
func (manager *Manager) RemoveRule(identifier int) (Rule, bool, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if !manager.started || manager.closed {
		return Rule{}, false, errors.New("端口转发管理器不可用")
	}

	ruleID, managed, exists := manager.resolveRuleLocked(identifier)
	if !exists {
		return Rule{}, false, nil
	}
	delete(manager.rules, ruleID)
	return managed.rule, true, stopRuleRunners(managed.runners)
}

// Snapshot 返回按首个本地端口和规则 ID 排序的当前规则。
func (manager *Manager) Snapshot() []Rule {
	manager.mu.RLock()
	rules := make([]Rule, 0, len(manager.rules))
	for _, managed := range manager.rules {
		rules = append(rules, managed.rule)
	}
	manager.mu.RUnlock()

	sort.Slice(rules, func(left, right int) bool {
		leftPort := rulePrimaryLocalPort(rules[left])
		rightPort := rulePrimaryLocalPort(rules[right])
		if leftPort != rightPort {
			return leftPort < rightPort
		}
		return rules[left].ID < rules[right].ID
	})
	return rules
}

func (manager *Manager) resolveRuleLocked(identifier int) (int, *managedRule, bool) {
	if managed, exists := manager.rules[identifier]; exists {
		return identifier, managed, true
	}
	var matchedID int
	var matched *managedRule
	for id, managed := range manager.rules {
		for _, mapping := range managed.rule.Mappings {
			end := mapping.LocalPortEnd
			if end == 0 {
				end = mapping.LocalPort
			}
			if identifier >= mapping.LocalPort && identifier <= end {
				if matchedID == 0 || id < matchedID {
					matchedID = id
					matched = managed
				}
				break
			}
		}
	}
	if matchedID > 0 {
		return matchedID, matched, true
	}
	return 0, nil, false
}

func (manager *Manager) validateRulePortConflictsLocked(rule Rule, ignoreRuleID int) error {
	type owner struct {
		ruleID   int
		ruleName string
	}
	usedPorts := make(map[protocolPort]owner)
	for id, managed := range manager.rules {
		if id == ignoreRuleID {
			continue
		}
		for _, endpoint := range expandRuleEndpoints(managed.rule) {
			key := protocolPort{protocol: endpoint.Protocol, port: endpoint.LocalPort}
			usedPorts[key] = owner{ruleID: id, ruleName: managed.rule.Name}
		}
	}
	for _, endpoint := range expandRuleEndpoints(rule) {
		key := protocolPort{protocol: endpoint.Protocol, port: endpoint.LocalPort}
		if existing, exists := usedPorts[key]; exists {
			return fmt.Errorf("本地端口 %d（%s）已被流量转发 %q（ID %d）使用", endpoint.LocalPort, strings.ToUpper(endpoint.Protocol), existing.ruleName, existing.ruleID)
		}
	}
	return nil
}

func rulePrimaryLocalPort(rule Rule) int {
	if len(rule.Mappings) > 0 {
		return rule.Mappings[0].LocalPort
	}
	return rule.LocalPort
}

func (manager *Manager) startRuleRunners(parent context.Context, rule Rule) ([]*ruleRunner, error) {
	endpoints := expandRuleEndpoints(rule)
	if len(endpoints) == 0 {
		return nil, errors.New("流量转发至少需要一个有效映射")
	}
	runners := make([]*ruleRunner, 0, len(endpoints))
	for _, endpoint := range endpoints {
		runnerRule := Rule{
			ID:   rule.ID,
			UID:  rule.UID,
			Name: rule.Name,
			Mappings: []RuleMapping{{
				Protocol:   endpoint.Protocol,
				LocalPort:  endpoint.LocalPort,
				TargetHost: endpoint.TargetHost,
				TargetPort: endpoint.TargetPort,
			}},
			ProtectionRuleIDs: append([]int{}, rule.ProtectionRuleIDs...),
		}
		runner := newRuleRunner(manager, runnerRule)
		if err := runner.start(parent); err != nil {
			_ = stopRuleRunners(runners)
			return nil, err
		}
		runners = append(runners, runner)
	}
	return runners, nil
}

func stopRuleRunners(runners []*ruleRunner) error {
	var closeErrors []error
	for _, runner := range runners {
		if runner == nil {
			continue
		}
		if err := runner.stop(); err != nil {
			closeErrors = append(closeErrors, err)
		}
	}
	return errors.Join(closeErrors...)
}

// GetProtectionRules 返回当前防护规则。
func (manager *Manager) GetProtectionRules() []ProtectionRule {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	rules := make([]ProtectionRule, len(manager.protectionRules))
	copy(rules, manager.protectionRules)
	return rules
}

// SetProtectionRules 校验并立即应用新的防护规则。
func (manager *Manager) SetProtectionRules(rules []ProtectionRule) ([]ProtectionRule, error) {
	normalized, err := normalizeAndValidateProtectionRules(rules)
	if err != nil {
		return nil, err
	}
	protection, err := compileProtectionRules(normalized)
	if err != nil {
		return nil, err
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return nil, errors.New("端口转发管理器已关闭")
	}
	availableIDs := make(map[int]struct{}, len(normalized))
	for _, rule := range normalized {
		availableIDs[rule.ID] = struct{}{}
	}
	for _, managed := range manager.rules {
		for _, id := range managed.rule.ProtectionRuleIDs {
			if id == BuiltinBlacklistRuleID {
				continue
			}
			if _, exists := availableIDs[id]; !exists {
				return nil, fmt.Errorf("防护规则 %d 正被流量转发 %q（ID %d）引用", id, managed.rule.Name, managed.rule.ID)
			}
		}
	}
	nextByID := make(map[int]ProtectionRule, len(normalized))
	for _, rule := range normalized {
		nextByID[rule.ID] = rule
	}
	for _, previous := range manager.protectionRules {
		next, exists := nextByID[previous.ID]
		if !exists || !reflect.DeepEqual(previous, next) {
			manager.blacklist.clearRule(previous.ID)
		}
	}
	manager.protectionRules = normalized
	manager.protection.Store(protection)
	manager.limiter.reset()
	manager.resetReverseProxyLimiters()
	result := make([]ProtectionRule, len(normalized))
	copy(result, normalized)
	return result, nil
}

// Records 返回按最新优先排序的转发记录。
func (manager *Manager) Records() []ForwardRecord {
	page, err := manager.QueryRecords(ForwardRecordQuery{Page: 1, PageSize: maxRecordPageSize})
	if err != nil {
		manager.logger.Error("读取转发记录失败", "error", err)
		return nil
	}
	return page.Records
}

// QueryRecords 按分页和筛选条件返回转发记录。
func (manager *Manager) QueryRecords(query ForwardRecordQuery) (ForwardRecordPage, error) {
	page, err := manager.logs.Query(query)
	if err != nil {
		return ForwardRecordPage{}, err
	}
	manager.enrichRecordLocations(page.Records)
	return page, nil
}

// AddRecord 写入一条由反向代理等其他模块产生的已完成记录。
func (manager *Manager) AddRecord(record ForwardRecord) uint64 {
	manager.mu.RLock()
	logs := manager.logs
	manager.mu.RUnlock()
	if logs == nil {
		return 0
	}
	return logs.AddCompleted(record)
}

// SetRecordCommitHook 设置记录成功落盘后的非阻塞统计回调。
func (manager *Manager) SetRecordCommitHook(hook func([]ForwardRecord)) {
	manager.mu.RLock()
	logs := manager.logs
	manager.mu.RUnlock()
	if logs != nil {
		logs.SetCommitHook(hook)
	}
}

// RecordsAfterID 按记录 ID 升序读取增量记录，供统计回补使用。
func (manager *Manager) RecordsAfterID(afterID uint64, limit int) ([]ForwardRecord, error) {
	manager.mu.RLock()
	logs := manager.logs
	manager.mu.RUnlock()
	if logs == nil {
		return nil, nil
	}
	return logs.RecordsAfterID(afterID, limit)
}

// ActiveRuleConnectionCounts 返回当前进行中的流量转发连接数。
func (manager *Manager) ActiveRuleConnectionCounts() map[string]int64 {
	manager.mu.RLock()
	logs := manager.logs
	manager.mu.RUnlock()
	if logs == nil {
		return nil
	}
	return logs.ActiveRuleConnectionCounts()
}

// ClientLocationLabel 返回客户端地址对应的地区标签，供统计后台归类使用。
func (manager *Manager) ClientLocationLabel(address string) string {
	label, _ := describeClientLocation(address, manager.geoLocator())
	return label
}

func (manager *Manager) enrichRecordLocations(records []ForwardRecord) {
	locator := manager.geoLocator()
	for index := range records {
		records[index].ClientLocation, records[index].ClientLocationType = describeClientLocation(records[index].Client, locator)
	}
}

// ClearRecords 清空全部转发记录。
func (manager *Manager) ClearRecords() error {
	return manager.logs.Clear()
}

// Blacklist 返回当前仍在生效的自动黑名单。
func (manager *Manager) Blacklist() []BlacklistEntry {
	return manager.blacklist.snapshot(time.Now())
}

// AddManualBlacklistEntry 添加或更新一条手动黑名单。
func (manager *Manager) AddManualBlacklistEntry(clientIP string, durationSeconds int) (BlacklistEntry, bool) {
	now := time.Now()
	record, added := manager.blacklist.upsert(ManualBlacklistSourceID, "手动添加", clientIP, durationSeconds, now)
	if !added {
		return BlacklistEntry{}, false
	}
	return record.snapshot(now), true
}

// AddAutomaticBlacklistEntry 将来源 IP 加入指定防护规则的动态黑名单。
func (manager *Manager) AddAutomaticBlacklistEntry(
	ruleID int,
	ruleName string,
	clientIP string,
	durationSeconds int,
	now time.Time,
) bool {
	if ruleID <= 0 || clientIP == "" {
		return false
	}
	_, added := manager.blacklist.add(ruleID, ruleName, clientIP, durationSeconds, now)
	return added
}

// RuleBlacklistActive 判断来源 IP 是否仍在指定防护规则的动态黑名单中。
func (manager *Manager) RuleBlacklistActive(ruleID int, clientIP string, now time.Time) bool {
	if ruleID <= 0 || clientIP == "" {
		return false
	}
	_, active := manager.blacklist.active(ruleID, clientIP, now)
	return active
}

// RemoveBlacklistEntry 手动解除一条黑名单。
func (manager *Manager) RemoveBlacklistEntry(ruleID int, clientIP string) bool {
	return manager.blacklist.remove(ruleID, clientIP)
}

func (manager *Manager) validateProtectionReferences(ids []int, allowAuth bool) error {
	if len(ids) == 0 {
		return nil
	}
	existing := make(map[int]ProtectionRule, len(manager.protectionRules))
	for _, rule := range manager.protectionRules {
		existing[rule.ID] = rule
	}
	for _, id := range ids {
		if id == BuiltinBlacklistRuleID {
			continue
		}
		rule, exists := existing[id]
		if !exists {
			return fmt.Errorf("防护规则 %d 不存在", id)
		}
		if !allowAuth && ProtectionRuleHasAuth(rule) {
			return fmt.Errorf("防护规则 %d 包含认证行为，只能由反向代理引用", id)
		}
	}
	return nil
}

func (manager *Manager) authorize(protectionRuleIDs []int, address net.Addr) (bool, string) {
	allowed, _, reason := manager.protection.Load().evaluate(
		protectionRuleIDs,
		addressIP(address),
		manager.geoLocator(),
		manager.blacklist,
		manager.limiter,
		time.Now(),
		false,
	)
	return allowed, reason
}

// ValidateProtectionRuleIDs 校验防护规则引用是否存在。
func (manager *Manager) ValidateProtectionRuleIDs(ids []int) error {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return manager.validateProtectionReferences(ids, false)
}

// ValidateReverseProxyProtectionRuleIDs 校验可作为反向代理防护规则使用的引用。
func (manager *Manager) ValidateReverseProxyProtectionRuleIDs(ids []int) error {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return manager.validateProtectionReferences(ids, true)
}

// AuthorizeReverseProxy 按 HTTP 请求来源和反向代理规则独立限频检查防护规则，并返回触发认证的防护规则。
func (manager *Manager) AuthorizeReverseProxy(
	ids []int,
	clientIP net.IP,
	scope string,
) (bool, bool, int, string, ProtectionAuthConfig, string) {
	if len(ids) == 0 {
		return true, false, 0, "", ProtectionAuthConfig{}, ""
	}
	compiled := manager.protection.Load()
	if compiled == nil {
		return true, false, 0, "", ProtectionAuthConfig{}, ""
	}
	limiter := manager.reverseProxyLimiter(scope)
	return compiled.evaluateDetailed(
		ids,
		clientIP,
		manager.geoLocator(),
		manager.blacklist,
		limiter,
		time.Now(),
		true,
	)
}

func (manager *Manager) reverseProxyLimiter(scope string) *attemptLimiter {
	if scope == "" {
		scope = "default"
	}
	manager.reverseLimitersMu.Lock()
	defer manager.reverseLimitersMu.Unlock()
	if manager.reverseLimiters == nil {
		manager.reverseLimiters = make(map[string]*attemptLimiter)
	}
	limiter := manager.reverseLimiters[scope]
	if limiter == nil {
		limiter = newAttemptLimiter()
		manager.reverseLimiters[scope] = limiter
	}
	return limiter
}

func (manager *Manager) resetReverseProxyLimiters() {
	manager.reverseLimitersMu.Lock()
	manager.reverseLimiters = make(map[string]*attemptLimiter)
	manager.reverseLimitersMu.Unlock()
}

// Close 停止全部规则并关闭所有活动连接。
func (manager *Manager) Close() error {
	manager.closeOnce.Do(func() {
		manager.closeErr = manager.close()
	})
	return manager.closeErr
}

func (manager *Manager) close() error {
	manager.mu.Lock()
	manager.closed = true
	started := manager.started
	cancel := manager.cancel
	runners := make([]*ruleRunner, 0, len(manager.rules))
	for _, managed := range manager.rules {
		for _, runner := range managed.runners {
			if runner != nil {
				runners = append(runners, runner)
			}
		}
	}
	manager.rules = make(map[int]*managedRule)
	manager.mu.Unlock()

	geoErr := manager.closeGeoIPs()
	var closeErrors []error
	if started {
		cancel()
		for _, runner := range runners {
			if err := runner.stop(); err != nil {
				closeErrors = append(closeErrors, err)
			}
		}
	}
	if err := manager.logs.Close(); err != nil {
		closeErrors = append(closeErrors, err)
	}
	closeErrors = append(closeErrors, geoErr)
	return errors.Join(closeErrors...)
}

func (manager *Manager) closeGeoIPs() error {
	holder := manager.geo.Swap(nil)
	manager.geoRetiredMu.Lock()
	retired := manager.geoRetired
	manager.geoRetired = nil
	manager.geoRetiredMu.Unlock()

	var closeErrors []error
	closeLocator := func(locator geoip.Locator) {
		if closer, ok := locator.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil {
				closeErrors = append(closeErrors, err)
			}
		}
	}
	if holder != nil {
		closeLocator(holder.locator)
	}
	for _, locator := range retired {
		closeLocator(locator)
	}
	return errors.Join(closeErrors...)
}

type ruleRunner struct {
	manager       *Manager
	logger        *slog.Logger
	dialer        *net.Dialer
	rule          Rule
	protocol      string
	listenPort    int
	targetAddress string

	ctx        context.Context
	cancel     context.CancelFunc
	listener   net.Listener
	packetConn net.PacketConn

	serveWG sync.WaitGroup
	connWG  sync.WaitGroup

	connMu          sync.Mutex
	connections     map[io.Closer]struct{}
	connectionsDone bool

	udpMu       sync.Mutex
	udpSessions map[string]*udpSession
	udpBlocked  map[string]time.Time
}

func newRuleRunner(manager *Manager, rule Rule) *ruleRunner {
	listenPort := rule.LocalPort
	targetAddress := ""
	protocol := protocolTCP
	if len(rule.Mappings) > 0 {
		mapping := rule.Mappings[0]
		if normalized, err := normalizeProtocol(mapping.Protocol); err == nil && normalized != protocolAll {
			protocol = normalized
		}
		listenPort = mapping.LocalPort
		targetAddress = mapping.targetAddress()
	}
	return &ruleRunner{
		manager:       manager,
		logger:        manager.logger,
		dialer:        manager.dialer,
		rule:          rule,
		protocol:      protocol,
		listenPort:    listenPort,
		targetAddress: targetAddress,
		connections:   make(map[io.Closer]struct{}),
		udpSessions:   make(map[string]*udpSession),
		udpBlocked:    make(map[string]time.Time),
	}
}

func (runner *ruleRunner) start(parent context.Context) error {
	if runner.protocol == protocolUDP {
		return runner.startUDP(parent)
	}
	return runner.startTCP(parent)
}

func (runner *ruleRunner) startTCP(parent context.Context) error {
	address := listenAddress(runner.listenPort)
	listener, err := net.Listen(listenNetwork, address)
	if err != nil {
		return fmt.Errorf("流量转发 %q 监听 %s 失败: %w", runner.rule.Name, address, err)
	}

	runner.ctx, runner.cancel = context.WithCancel(parent)
	runner.listener = listener
	runner.serveWG.Add(1)
	go runner.serveTCP()
	runner.logger.Info("流量转发已启动", "rule", runner.rule.Name, "protocol", strings.ToUpper(runner.protocol), "listen", address, "target", runner.targetAddress)
	return nil
}

func (runner *ruleRunner) stop() error {
	if runner.cancel != nil {
		runner.cancel()
	}
	var closeErrors []error
	if runner.listener != nil {
		if err := runner.listener.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErrors = append(closeErrors, err)
		}
	}
	if runner.packetConn != nil {
		if err := runner.packetConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			closeErrors = append(closeErrors, err)
		}
	}

	runner.serveWG.Wait()
	runner.connMu.Lock()
	runner.connectionsDone = true
	for connection := range runner.connections {
		connection.Close()
	}
	runner.connMu.Unlock()
	runner.connWG.Wait()
	runner.udpMu.Lock()
	clear(runner.udpSessions)
	clear(runner.udpBlocked)
	runner.udpMu.Unlock()
	return errors.Join(closeErrors...)
}

func (runner *ruleRunner) serveTCP() {
	defer runner.serveWG.Done()

	for {
		client, err := runner.listener.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || runner.ctx.Err() != nil {
				return
			}
			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
				runner.logger.Warn("接受连接失败，稍后重试", "rule", runner.rule.Name, "error", err)
				time.Sleep(acceptRetryDelay)
				continue
			}
			runner.logger.Error("监听已停止", "rule", runner.rule.Name, "listen", listenAddress(runner.listenPort), "error", err)
			return
		}

		startedAt := time.Now()
		clientAddress := client.RemoteAddr().String()
		allowed, reason := runner.manager.authorize(runner.rule.ProtectionRuleIDs, client.RemoteAddr())
		if !allowed {
			client.Close()
			runner.manager.logs.AddCompleted(ForwardRecord{
				StartedAt: startedAt,
				Protocol:  protocolTCP,
				RuleKey:   ForwardRuleKey(runner.rule.UID),
				RuleID:    runner.rule.ID,
				RuleName:  runner.rule.Name,
				LocalPort: runner.listenPort,
				Client:    clientAddress,
				Target:    runner.targetAddress,
				Result:    RecordResultBlocked,
				Detail:    reason,
			})
			runner.logger.Warn("连接被防护规则拦截", "rule", runner.rule.Name, "client", clientAddress, "reason", reason)
			continue
		}

		if !runner.trackConnection(client) {
			client.Close()
			return
		}
		runner.connWG.Add(1)
		go runner.handleConnection(client, startedAt, clientAddress)
	}
}

func (runner *ruleRunner) handleConnection(client net.Conn, startedAt time.Time, clientAddress string) {
	defer runner.connWG.Done()
	defer runner.untrackConnection(client)
	defer client.Close()

	record := ForwardRecord{
		StartedAt: startedAt,
		Protocol:  protocolTCP,
		RuleKey:   ForwardRuleKey(runner.rule.UID),
		RuleID:    runner.rule.ID,
		RuleName:  runner.rule.Name,
		LocalPort: runner.listenPort,
		Client:    clientAddress,
		Target:    runner.targetAddress,
		Result:    RecordResultActive,
	}
	var uploadCounter, downloadCounter atomic.Int64
	recordID := runner.manager.logs.AddActive(record, &uploadCounter, &downloadCounter)
	finishRecord := func(result string, detail string) {
		runner.manager.logs.Finish(recordID, result, detail)
	}

	target, err := runner.dialer.DialContext(runner.ctx, "tcp", runner.targetAddress)
	if err != nil {
		if runner.ctx.Err() != nil {
			finishRecord(RecordResultClosed, "流量转发已停止")
			return
		}
		runner.logger.Warn("连接目标地址失败", "rule", runner.rule.Name, "client", clientAddress, "target", runner.targetAddress, "error", err)
		finishRecord(RecordResultFailed, err.Error())
		return
	}
	if !runner.trackConnection(target) {
		target.Close()
		finishRecord(RecordResultClosed, "流量转发已停止")
		return
	}
	defer runner.untrackConnection(target)
	defer target.Close()

	runner.logger.Debug("转发连接已建立", "rule", runner.rule.Name, "client", clientAddress, "target", runner.targetAddress)
	relayErr := relay(client, target, &uploadCounter, &downloadCounter)
	runner.logger.Debug("转发连接已关闭", "rule", runner.rule.Name, "client", clientAddress, "target", runner.targetAddress)
	if runner.ctx.Err() != nil {
		finishRecord(RecordResultClosed, "流量转发已停止")
		return
	}
	if relayErr != nil {
		finishRecord(RecordResultFailed, relayErr.Error())
		return
	}
	finishRecord(RecordResultSuccess, "")
}

func (runner *ruleRunner) trackConnection(connection io.Closer) bool {
	runner.connMu.Lock()
	defer runner.connMu.Unlock()
	if runner.connectionsDone {
		return false
	}
	runner.connections[connection] = struct{}{}
	return true
}

func (runner *ruleRunner) untrackConnection(connection io.Closer) {
	runner.connMu.Lock()
	delete(runner.connections, connection)
	runner.connMu.Unlock()
}

func relay(client, target net.Conn, uploadCounter *atomic.Int64, downloadCounter *atomic.Int64) error {
	results := make(chan error, 2)
	go func() {
		results <- copyHalf(target, client, uploadCounter)
	}()
	go func() {
		results <- copyHalf(client, target, downloadCounter)
	}()

	var relayErr error
	for range 2 {
		err := <-results
		if err != nil {
			client.Close()
			target.Close()
			if !errors.Is(err, net.ErrClosed) && relayErr == nil {
				relayErr = err
			}
		}
	}
	return relayErr
}

type countingWriter struct {
	writer  io.Writer
	counter *atomic.Int64
}

func (writer countingWriter) Write(data []byte) (int, error) {
	written, err := writer.writer.Write(data)
	if written > 0 {
		writer.counter.Add(int64(written))
	}
	return written, err
}

func copyHalf(destination, source net.Conn, counter *atomic.Int64) error {
	_, err := io.Copy(countingWriter{writer: destination, counter: counter}, source)
	if err == nil {
		if writer, ok := destination.(interface{ CloseWrite() error }); ok {
			err = writer.CloseWrite()
		}
	}
	return err
}

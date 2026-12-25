package forward

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"netedgemanager/internal/geoip"
)

const (
	ProtectionConditionIP        = "ip"
	ProtectionConditionRegion    = "region"
	ProtectionConditionPrivate   = "private"
	ProtectionConditionAll       = "all"
	ProtectionConditionBlacklist = "blacklist"

	ProtectionBehaviorPass      = "pass"
	ProtectionBehaviorDeny      = "deny"
	ProtectionBehaviorRateLimit = "rate_limit"
	ProtectionBehaviorAuth      = "auth"

	ProtectionBranchMatch = "match"
	ProtectionBranchMiss  = "miss"

	maxRateWindowSeconds = 30 * 24 * 60 * 60
	maxRateAttempts      = 100000

	DefaultAuthFailureWindowSeconds = 5 * 60
	DefaultAuthMaxFailures          = 5
	maxAuthFailureWindowSeconds     = maxRateWindowSeconds
	maxAuthFailures                 = maxRateAttempts
)

// ProtectionCondition 描述防护规则的单个匹配条件。
type ProtectionCondition struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

// ProtectionRateLimit 描述时间窗口内的访问次数限制。
type ProtectionRateLimit struct {
	WindowSeconds int                  `json:"window_seconds"`
	MaxAttempts   int                  `json:"max_attempts"`
	AutoBlacklist *AutoBlacklistConfig `json:"auto_blacklist,omitempty"`
}

// ProtectionAuthConfig 描述认证失败次数限制及自动加入黑名单的设置。
type ProtectionAuthConfig struct {
	FailureWindowSeconds int                  `json:"failure_window_seconds"`
	MaxFailures          int                  `json:"max_failures"`
	AutoBlacklist        *AutoBlacklistConfig `json:"auto_blacklist,omitempty"`
}

// Enabled 判断是否启用认证失败限流。
func (config ProtectionAuthConfig) Enabled() bool {
	return config.FailureWindowSeconds > 0 && config.MaxFailures > 0
}

// AutoBlacklistConfig 描述达到限制后自动加入黑名单的设置。
type AutoBlacklistConfig struct {
	Enabled         bool `json:"enabled"`
	DurationSeconds int  `json:"duration_seconds"`
}

// ProtectionBranch 描述条件命中或未命中后执行的行为。
type ProtectionBranch struct {
	Behavior  string                `json:"behavior"`
	RateLimit *ProtectionRateLimit  `json:"rate_limit,omitempty"`
	Auth      *ProtectionAuthConfig `json:"auth,omitempty"`
}

// ProtectionRule 描述一条可被流量转发引用的条件防护规则。
type ProtectionRule struct {
	ID         int                   `json:"id"`
	Name       string                `json:"name"`
	Conditions []ProtectionCondition `json:"conditions"`
	OnMatch    ProtectionBranch      `json:"on_match"`
	OnMiss     ProtectionBranch      `json:"on_miss"`
}

type compiledProtectionCondition struct {
	kind    string
	network *net.IPNet
	region  string
}

type compiledProtectionBranch struct {
	behavior  string
	rateLimit ProtectionRateLimit
	auth      ProtectionAuthConfig
}

type compiledProtectionRule struct {
	name       string
	conditions []compiledProtectionCondition
	onMatch    compiledProtectionBranch
	onMiss     compiledProtectionBranch
}

type compiledProtection struct {
	byID map[int]compiledProtectionRule
}

type attemptKey struct {
	ruleID int
	branch string
	client string
}

type attemptBucket struct {
	hits   []time.Time
	window time.Duration
}

type attemptLimiter struct {
	mu          sync.Mutex
	buckets     map[attemptKey]attemptBucket
	lastCleanup time.Time
}

func newAttemptLimiter() *attemptLimiter {
	return &attemptLimiter{buckets: make(map[attemptKey]attemptBucket)}
}

func (limiter *attemptLimiter) allow(key attemptKey, now time.Time, window time.Duration, maxAttempts int) bool {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	if limiter.buckets == nil {
		limiter.buckets = make(map[attemptKey]attemptBucket)
	}

	cutoff := now.Add(-window)
	bucket := limiter.buckets[key]
	bucket.window = window
	pruned := pruneAttempts(bucket.hits, cutoff)
	pruned = append(pruned, now)
	limit := maxAttempts + 1
	if len(pruned) > limit {
		pruned = append(pruned[:0], pruned[len(pruned)-limit:]...)
	}
	bucket.hits = pruned
	limiter.buckets[key] = bucket

	if limiter.lastCleanup.IsZero() || now.Sub(limiter.lastCleanup) >= time.Minute {
		limiter.cleanupLocked(now)
		limiter.lastCleanup = now
	}
	return len(pruned) <= maxAttempts
}

func (limiter *attemptLimiter) reset() {
	limiter.mu.Lock()
	defer limiter.mu.Unlock()
	limiter.buckets = make(map[attemptKey]attemptBucket)
	limiter.lastCleanup = time.Time{}
}

func (limiter *attemptLimiter) resetKey(key attemptKey) {
	limiter.mu.Lock()
	delete(limiter.buckets, key)
	limiter.mu.Unlock()
}

func (limiter *attemptLimiter) cleanupLocked(now time.Time) {
	for key, bucket := range limiter.buckets {
		bucket.hits = pruneAttempts(bucket.hits, now.Add(-bucket.window))
		if len(bucket.hits) == 0 {
			delete(limiter.buckets, key)
			continue
		}
		limiter.buckets[key] = bucket
	}
}

func pruneAttempts(hits []time.Time, cutoff time.Time) []time.Time {
	pruned := 0
	for pruned < len(hits) && !hits[pruned].After(cutoff) {
		pruned++
	}
	if pruned == 0 {
		return hits
	}
	return append(hits[:0], hits[pruned:]...)
}

func normalizeAndValidateProtectionRules(rules []ProtectionRule) ([]ProtectionRule, error) {
	normalized := make([]ProtectionRule, len(rules))
	copy(normalized, rules)
	for index := range normalized {
		normalized[index].Conditions = append([]ProtectionCondition(nil), normalized[index].Conditions...)
		normalized[index].OnMatch.RateLimit = cloneProtectionRateLimit(normalized[index].OnMatch.RateLimit)
		normalized[index].OnMiss.RateLimit = cloneProtectionRateLimit(normalized[index].OnMiss.RateLimit)
		normalized[index].OnMatch.Auth = cloneProtectionAuthConfig(normalized[index].OnMatch.Auth)
		normalized[index].OnMiss.Auth = cloneProtectionAuthConfig(normalized[index].OnMiss.Auth)
	}

	maxID := 0
	seenIDs := make(map[int]struct{}, len(normalized))
	for _, rule := range normalized {
		if rule.ID < 0 {
			return nil, errors.New("id 不能为负数")
		}
		if rule.ID == 0 {
			continue
		}
		if _, exists := seenIDs[rule.ID]; exists {
			return nil, fmt.Errorf("id %d 重复", rule.ID)
		}
		seenIDs[rule.ID] = struct{}{}
		if rule.ID > maxID {
			maxID = rule.ID
		}
	}
	for index := range normalized {
		if normalized[index].ID == 0 {
			maxID++
			normalized[index].ID = maxID
		}
	}

	for index := range normalized {
		if err := normalizeAndValidateProtectionRule(&normalized[index]); err != nil {
			return nil, fmt.Errorf("第 %d 条无效: %w", index+1, err)
		}
	}
	return normalized, nil
}

func normalizeAndValidateProtectionRule(rule *ProtectionRule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	if rule.Name == "" {
		rule.Name = fmt.Sprintf("protection-%d", rule.ID)
	}
	if len(rule.Conditions) == 0 {
		return errors.New("至少需要一个匹配条件")
	}

	seenConditions := make(map[string]struct{}, len(rule.Conditions))
	for index := range rule.Conditions {
		condition := &rule.Conditions[index]
		condition.Type = strings.ToLower(strings.TrimSpace(condition.Type))
		condition.Value = strings.TrimSpace(condition.Value)
		switch condition.Type {
		case ProtectionConditionIP:
			cidr, err := normalizeIPOrCIDR(condition.Value)
			if err != nil {
				return fmt.Errorf("第 %d 个条件 ip 无效: %w", index+1, err)
			}
			condition.Value = cidr
		case ProtectionConditionRegion:
			region, err := geoip.NormalizeRegion(condition.Value)
			if err != nil {
				return fmt.Errorf("第 %d 个条件 region 无效: %w", index+1, err)
			}
			condition.Value = region
		case ProtectionConditionPrivate, ProtectionConditionAll:
			if condition.Value != "" {
				return fmt.Errorf("第 %d 个条件 %s 不能设置 value", index+1, condition.Type)
			}
		default:
			return fmt.Errorf("第 %d 个条件 type 必须是 ip、region、private 或 all", index+1)
		}
		key := condition.Type + "|" + strings.ToLower(condition.Value)
		if _, exists := seenConditions[key]; exists {
			return fmt.Errorf("第 %d 个条件重复", index+1)
		}
		seenConditions[key] = struct{}{}
	}

	if err := normalizeAndValidateProtectionBranch(&rule.OnMatch, "on_match"); err != nil {
		return err
	}
	if err := normalizeAndValidateProtectionBranch(&rule.OnMiss, "on_miss"); err != nil {
		return err
	}
	return nil
}

func normalizeAndValidateProtectionBranch(branch *ProtectionBranch, field string) error {
	branch.Behavior = strings.ToLower(strings.TrimSpace(branch.Behavior))
	switch branch.Behavior {
	case ProtectionBehaviorPass, ProtectionBehaviorDeny:
		if branch.RateLimit != nil {
			return fmt.Errorf("%s: 只有 rate_limit 行为可以设置 rate_limit", field)
		}
		if branch.Auth != nil {
			return fmt.Errorf("%s: 只有 auth 行为可以设置 auth", field)
		}
	case ProtectionBehaviorRateLimit:
		if branch.Auth != nil {
			return fmt.Errorf("%s: 只有 auth 行为可以设置 auth", field)
		}
		if branch.RateLimit == nil {
			return fmt.Errorf("%s: rate_limit 行为缺少频率参数", field)
		}
		if branch.RateLimit.WindowSeconds < 1 || branch.RateLimit.WindowSeconds > maxRateWindowSeconds {
			return fmt.Errorf("%s: window_seconds 必须在 1 到 %d 之间", field, maxRateWindowSeconds)
		}
		if branch.RateLimit.MaxAttempts < 1 || branch.RateLimit.MaxAttempts > maxRateAttempts {
			return fmt.Errorf("%s: max_attempts 必须在 1 到 %d 之间", field, maxRateAttempts)
		}
		if err := normalizeAutoBlacklistConfig(&branch.RateLimit.AutoBlacklist, field); err != nil {
			return err
		}
	case ProtectionBehaviorAuth:
		if branch.RateLimit != nil {
			return fmt.Errorf("%s: 只有 rate_limit 行为可以设置 rate_limit", field)
		}
		if branch.Auth != nil {
			if branch.Auth.FailureWindowSeconds < 1 || branch.Auth.FailureWindowSeconds > maxAuthFailureWindowSeconds {
				return fmt.Errorf("%s: failure_window_seconds 必须在 1 到 %d 之间", field, maxAuthFailureWindowSeconds)
			}
			if branch.Auth.MaxFailures < 1 || branch.Auth.MaxFailures > maxAuthFailures {
				return fmt.Errorf("%s: max_failures 必须在 1 到 %d 之间", field, maxAuthFailures)
			}
			if err := normalizeAutoBlacklistConfig(&branch.Auth.AutoBlacklist, field); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%s: behavior 必须是 pass、deny、rate_limit 或 auth", field)
	}
	return nil
}

func normalizeAutoBlacklistConfig(config **AutoBlacklistConfig, field string) error {
	if config == nil || *config == nil {
		return nil
	}
	if !(*config).Enabled {
		*config = nil
		return nil
	}
	if (*config).DurationSeconds < 0 ||
		(*config).DurationSeconds > MaxBlacklistDurationSeconds {
		return fmt.Errorf("%s: auto_blacklist duration_seconds 必须在 0 到 %d 之间，0 表示永久", field, MaxBlacklistDurationSeconds)
	}
	return nil
}

// DefaultProtectionAuthConfig 返回开启认证失败限流时的默认配置。
func DefaultProtectionAuthConfig() ProtectionAuthConfig {
	return ProtectionAuthConfig{
		FailureWindowSeconds: DefaultAuthFailureWindowSeconds,
		MaxFailures:          DefaultAuthMaxFailures,
	}
}

func cloneProtectionRateLimit(rateLimit *ProtectionRateLimit) *ProtectionRateLimit {
	if rateLimit == nil {
		return nil
	}
	cloned := *rateLimit
	if cloned.AutoBlacklist != nil {
		autoBlacklist := *cloned.AutoBlacklist
		cloned.AutoBlacklist = &autoBlacklist
	}
	return &cloned
}

func cloneProtectionAuthConfig(config *ProtectionAuthConfig) *ProtectionAuthConfig {
	if config == nil {
		return nil
	}
	cloned := *config
	if cloned.AutoBlacklist != nil {
		autoBlacklist := *cloned.AutoBlacklist
		cloned.AutoBlacklist = &autoBlacklist
	}
	return &cloned
}

func normalizeIPOrCIDR(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", errors.New("不能为空")
	}
	if strings.Contains(value, "/") {
		_, network, err := net.ParseCIDR(value)
		if err != nil {
			return "", errors.New("应为 IP 或 CIDR，例如 192.168.1.10 或 192.168.1.0/24")
		}
		return network.String(), nil
	}
	ip := net.ParseIP(value)
	if ip == nil {
		return "", errors.New("应为 IP 或 CIDR，例如 192.168.1.10 或 192.168.1.0/24")
	}
	bits := 128
	if ip.To4() != nil {
		bits = 32
	}
	_, network, err := net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), bits))
	if err != nil {
		return "", fmt.Errorf("解析 IP: %w", err)
	}
	return network.String(), nil
}

func compileProtectionRules(rules []ProtectionRule) (*compiledProtection, error) {
	compiled := &compiledProtection{byID: make(map[int]compiledProtectionRule, len(rules))}
	for _, rule := range rules {
		item := compiledProtectionRule{name: rule.Name}
		for _, condition := range rule.Conditions {
			compiledCondition := compiledProtectionCondition{kind: condition.Type}
			switch condition.Type {
			case ProtectionConditionIP:
				_, network, err := net.ParseCIDR(condition.Value)
				if err != nil {
					return nil, fmt.Errorf("防护规则 %q 的 ip 条件无效: %w", rule.Name, err)
				}
				compiledCondition.network = network
			case ProtectionConditionRegion:
				compiledCondition.region = condition.Value
			case ProtectionConditionPrivate, ProtectionConditionAll:
			default:
				return nil, fmt.Errorf("防护规则 %q 的条件类型无效: %s", rule.Name, condition.Type)
			}
			item.conditions = append(item.conditions, compiledCondition)
		}
		var err error
		if item.onMatch, err = compileProtectionBranch(rule.OnMatch, "on_match"); err != nil {
			return nil, fmt.Errorf("防护规则 %q 的 %w", rule.Name, err)
		}
		if item.onMiss, err = compileProtectionBranch(rule.OnMiss, "on_miss"); err != nil {
			return nil, fmt.Errorf("防护规则 %q 的 %w", rule.Name, err)
		}
		compiled.byID[rule.ID] = item
	}
	return compiled, nil
}

func compileProtectionBranch(branch ProtectionBranch, field string) (compiledProtectionBranch, error) {
	compiled := compiledProtectionBranch{behavior: branch.Behavior}
	switch branch.Behavior {
	case ProtectionBehaviorPass, ProtectionBehaviorDeny:
	case ProtectionBehaviorAuth:
		if branch.Auth != nil {
			compiled.auth = *cloneProtectionAuthConfig(branch.Auth)
		}
	case ProtectionBehaviorRateLimit:
		if branch.RateLimit == nil {
			return compiledProtectionBranch{}, fmt.Errorf("%s 缺少频率参数", field)
		}
		compiled.rateLimit = *cloneProtectionRateLimit(branch.RateLimit)
	default:
		return compiledProtectionBranch{}, fmt.Errorf("%s 行为无效: %s", field, branch.Behavior)
	}
	return compiled, nil
}

func protectionRulesUseRegion(rules []ProtectionRule) bool {
	for _, rule := range rules {
		for _, condition := range rule.Conditions {
			if condition.Type == ProtectionConditionRegion {
				return true
			}
		}
	}
	return false
}

// ProtectionRuleHasAuth 判断规则是否会要求反向代理访问认证。
func ProtectionRuleHasAuth(rule ProtectionRule) bool {
	return rule.OnMatch.Behavior == ProtectionBehaviorAuth ||
		rule.OnMiss.Behavior == ProtectionBehaviorAuth
}

func (compiled *compiledProtection) evaluate(
	ruleIDs []int,
	ip net.IP,
	locator geoip.Locator,
	blacklist *dynamicBlacklistStore,
	limiter *attemptLimiter,
	now time.Time,
	allowAuthOptions ...bool,
) (bool, bool, string) {
	allowed, requiresAuth, _, _, _, reason := compiled.evaluateDetailed(
		ruleIDs,
		ip,
		locator,
		blacklist,
		limiter,
		now,
		allowAuthOptions...,
	)
	return allowed, requiresAuth, reason
}

func (compiled *compiledProtection) evaluateDetailed(
	ruleIDs []int,
	ip net.IP,
	locator geoip.Locator,
	blacklist *dynamicBlacklistStore,
	limiter *attemptLimiter,
	now time.Time,
	allowAuthOptions ...bool,
) (bool, bool, int, string, ProtectionAuthConfig, string) {
	allowAuth := len(allowAuthOptions) > 0 && allowAuthOptions[0]
	if len(ruleIDs) == 0 {
		return true, false, 0, "", ProtectionAuthConfig{}, ""
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		ip = ipv4
	}

	var regionLocation geoip.Location
	var regionOK bool
	regionLoaded := false
	lookupLocation := func() (geoip.Location, bool) {
		if regionLoaded {
			return regionLocation, regionOK
		}
		regionLoaded = true
		if locator != nil && ip != nil {
			regionLocation, regionOK = locator.Lookup(ip)
		}
		return regionLocation, regionOK
	}
	clientKey := "unknown"
	if ip != nil {
		clientKey = ip.String()
	}

	var rulesByID map[int]compiledProtectionRule
	requiresAuth := false
	authRuleID := 0
	authRuleName := ""
	authConfig := ProtectionAuthConfig{}
	if compiled != nil {
		rulesByID = compiled.byID
	}
	for _, id := range ruleIDs {
		if id == BuiltinBlacklistRuleID {
			if blacklist != nil {
				if record, exists := blacklist.activeForClient(clientKey, now); exists {
					return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf(
						"命中防护规则“黑名单”：由防护规则“%s”加入，封禁%s",
						record.RuleName,
						formatBlacklistDuration(record.DurationSeconds),
					)
				}
			}
			continue
		}
		rule, exists := rulesByID[id]
		if !exists {
			continue
		}
		matched, regionUnavailable := rule.matches(ip, lookupLocation, locator != nil)
		if regionUnavailable {
			return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf("触发防护规则“%s”：GeoIP 城市数据库不可用，地区条件无法校验，已拒绝访问", rule.name)
		}
		branch := rule.onMiss
		branchKey := ProtectionBranchMiss
		branchLabel := "未命中"
		if matched {
			branch = rule.onMatch
			branchKey = ProtectionBranchMatch
			branchLabel = "命中"
		}
		if blacklist != nil &&
			(branch.behavior != ProtectionBehaviorAuth || branch.auth.Enabled()) {
			if record, exists := blacklist.active(id, clientKey, now); exists {
				return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf(
					"命中防护规则“%s”的自动黑名单（封禁%s）",
					rule.name,
					formatBlacklistDuration(record.DurationSeconds),
				)
			}
		}

		switch branch.behavior {
		case ProtectionBehaviorPass:
			continue
		case ProtectionBehaviorDeny:
			return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf("触发防护规则“%s”：%s后拒绝访问", rule.name, branchLabel)
		case ProtectionBehaviorAuth:
			if !allowAuth {
				return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf("触发防护规则“%s”：认证行为仅支持反向代理", rule.name)
			}
			requiresAuth = true
			if authRuleID == 0 {
				authRuleID = id
				authRuleName = rule.name
				authConfig = branch.auth
			}
		case ProtectionBehaviorRateLimit:
			if limiter == nil {
				continue
			}
			window := time.Duration(branch.rateLimit.WindowSeconds) * time.Second
			key := attemptKey{ruleID: id, branch: branchKey, client: clientKey}
			if !limiter.allow(key, now, window, branch.rateLimit.MaxAttempts) {
				autoBlacklist := branch.rateLimit.AutoBlacklist
				if autoBlacklist != nil && autoBlacklist.Enabled && blacklist != nil {
					_, added := blacklist.add(id, rule.name, clientKey, autoBlacklist.DurationSeconds, now)
					limiter.resetKey(key)
					if added {
						return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf(
							"触发防护规则“%s”频率限制：来源 IP 已自动加入黑名单（封禁%s）",
							rule.name,
							formatBlacklistDuration(autoBlacklist.DurationSeconds),
						)
					}
					return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf("触发防护规则“%s”频率限制（黑名单已满，暂时仅拒绝）", rule.name)
				}
				return false, false, 0, "", ProtectionAuthConfig{}, fmt.Sprintf("触发防护规则“%s”频率限制（每 %s 最多 %d 次）", rule.name, formatWindowSeconds(branch.rateLimit.WindowSeconds), branch.rateLimit.MaxAttempts)
			}
		}
	}
	return true, requiresAuth, authRuleID, authRuleName, authConfig, ""
}

func (rule compiledProtectionRule) matches(ip net.IP, lookupLocation func() (geoip.Location, bool), hasGeoIP bool) (bool, bool) {
	regionUnavailable := false
	for _, condition := range rule.conditions {
		switch condition.kind {
		case ProtectionConditionIP:
			if ip != nil && condition.network != nil && condition.network.Contains(ip) {
				return true, false
			}
		case ProtectionConditionRegion:
			if !hasGeoIP {
				regionUnavailable = true
				continue
			}
			if location, ok := lookupLocation(); ok && geoip.MatchRegion(condition.region, location) {
				return true, false
			}
		case ProtectionConditionPrivate:
			if isPrivateIP(ip) {
				return true, false
			}
		case ProtectionConditionAll:
			return true, false
		}
	}
	return false, regionUnavailable
}

func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return true
	}
	if ipv4 := ip.To4(); ipv4 != nil && ipv4[0] == 100 && ipv4[1] >= 64 && ipv4[1] <= 127 {
		return true
	}
	return false
}

func formatWindowSeconds(seconds int) string {
	if seconds%3600 == 0 {
		return fmt.Sprintf("%d 小时", seconds/3600)
	}
	if seconds%60 == 0 {
		return fmt.Sprintf("%d 分钟", seconds/60)
	}
	return fmt.Sprintf("%d 秒", seconds)
}

func addressIP(address net.Addr) net.IP {
	if tcpAddress, ok := address.(*net.TCPAddr); ok {
		return tcpAddress.IP
	}
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return nil
	}
	return net.ParseIP(host)
}

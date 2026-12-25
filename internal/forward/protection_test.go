package forward

import (
	"net"
	"strings"
	"testing"
	"time"

	"netedgemanager/internal/geoip"
)

type fakeGeoLocator map[string]geoip.Location

func (locator fakeGeoLocator) Lookup(ip net.IP) (geoip.Location, bool) {
	location, exists := locator[ip.String()]
	return location, exists
}

type closeableGeoLocator struct {
	location geoip.Location
	closed   bool
}

func (locator *closeableGeoLocator) Lookup(net.IP) (geoip.Location, bool) {
	return locator.location, true
}

func (locator *closeableGeoLocator) Close() error {
	locator.closed = true
	return nil
}

func TestProtectionRulesNormalize(t *testing.T) {
	rules := []ProtectionRule{{
		Conditions: []ProtectionCondition{
			{Type: "IP", Value: "192.168.1.10"},
			{Type: "region", Value: "cn:gd:shenzhen"},
			{Type: "private"},
			{Type: "all"},
		},
		OnMatch: ProtectionBranch{
			Behavior: "RATE_LIMIT",
			RateLimit: &ProtectionRateLimit{
				WindowSeconds: 60,
				MaxAttempts:   10,
				AutoBlacklist: &AutoBlacklistConfig{Enabled: true, DurationSeconds: 3600},
			},
		},
		OnMiss: ProtectionBranch{Behavior: "PASS"},
	}}
	normalized, err := normalizeAndValidateProtectionRules(rules)
	if err != nil {
		t.Fatalf("normalizeAndValidateProtectionRules() error = %v", err)
	}
	rule := normalized[0]
	if rule.ID != 1 || rule.Name != "protection-1" {
		t.Fatalf("标准化后的规则标识 = %#v", rule)
	}
	if rule.Conditions[0].Value != "192.168.1.10/32" {
		t.Fatalf("IP 条件 = %#v", rule.Conditions[0])
	}
	if rule.Conditions[1].Value != "CN:GD:shenzhen" {
		t.Fatalf("地区条件 = %#v", rule.Conditions[1])
	}
	if rule.OnMatch.Behavior != ProtectionBehaviorRateLimit || rule.OnMiss.Behavior != ProtectionBehaviorPass {
		t.Fatalf("行为 = %#v / %#v", rule.OnMatch, rule.OnMiss)
	}
	if rule.OnMatch.RateLimit.AutoBlacklist == nil ||
		!rule.OnMatch.RateLimit.AutoBlacklist.Enabled ||
		rule.OnMatch.RateLimit.AutoBlacklist.DurationSeconds != 3600 {
		t.Fatalf("自动黑名单配置 = %#v", rule.OnMatch.RateLimit.AutoBlacklist)
	}
}

func TestProtectionRulesNormalizeAuth(t *testing.T) {
	rules := []ProtectionRule{
		{
			Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
			OnMatch: ProtectionBranch{
				Behavior: ProtectionBehaviorAuth,
				Auth: &ProtectionAuthConfig{
					FailureWindowSeconds: 120,
					MaxFailures:          3,
					AutoBlacklist:        &AutoBlacklistConfig{Enabled: true, DurationSeconds: 3600},
				},
			},
			OnMiss: ProtectionBranch{Behavior: ProtectionBehaviorPass},
		},
		{
			Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorAuth},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
		},
	}
	normalized, err := normalizeAndValidateProtectionRules(rules)
	if err != nil {
		t.Fatalf("normalizeAndValidateProtectionRules() error = %v", err)
	}
	if config := normalized[0].OnMatch.Auth; config == nil ||
		config.FailureWindowSeconds != 120 ||
		config.MaxFailures != 3 ||
		config.AutoBlacklist == nil ||
		config.AutoBlacklist.DurationSeconds != 3600 {
		t.Fatalf("显式认证配置 = %#v", config)
	}
	if config := normalized[1].OnMatch.Auth; config != nil {
		t.Fatalf("未开启认证限流时不应生成认证配置 = %#v", config)
	}
}

func TestProtectionRulesRejectInvalid(t *testing.T) {
	validBranch := ProtectionBranch{Behavior: ProtectionBehaviorPass}
	tests := []struct {
		name string
		rule ProtectionRule
		want string
	}{
		{
			name: "missing conditions",
			rule: ProtectionRule{OnMatch: validBranch, OnMiss: validBranch},
			want: "至少需要一个匹配条件",
		},
		{
			name: "invalid condition type",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: "other"}}, OnMatch: validBranch, OnMiss: validBranch},
			want: "type 必须是",
		},
		{
			name: "invalid ip",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionIP, Value: "bad"}}, OnMatch: validBranch, OnMiss: validBranch},
			want: "ip 无效",
		},
		{
			name: "invalid region",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionRegion, Value: "CHN"}}, OnMatch: validBranch, OnMiss: validBranch},
			want: "region 无效",
		},
		{
			name: "private with value",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionPrivate, Value: "x"}}, OnMatch: validBranch, OnMiss: validBranch},
			want: "不能设置 value",
		},
		{
			name: "duplicate conditions",
			rule: ProtectionRule{Conditions: []ProtectionCondition{
				{Type: ProtectionConditionIP, Value: "10.0.0.1"},
				{Type: ProtectionConditionIP, Value: "10.0.0.1/32"},
			}, OnMatch: validBranch, OnMiss: validBranch},
			want: "条件重复",
		},
		{
			name: "invalid behavior",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}}, OnMatch: ProtectionBranch{Behavior: "allow"}, OnMiss: validBranch},
			want: "behavior 必须是",
		},
		{
			name: "rate limit missing params",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}}, OnMatch: ProtectionBranch{Behavior: ProtectionBehaviorRateLimit}, OnMiss: validBranch},
			want: "缺少频率参数",
		},
		{
			name: "rate limit on pass branch",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}}, OnMatch: ProtectionBranch{Behavior: ProtectionBehaviorPass, RateLimit: &ProtectionRateLimit{WindowSeconds: 60, MaxAttempts: 1}}, OnMiss: validBranch},
			want: "只有 rate_limit 行为",
		},
		{
			name: "invalid rate window",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}}, OnMatch: ProtectionBranch{Behavior: ProtectionBehaviorRateLimit, RateLimit: &ProtectionRateLimit{WindowSeconds: 0, MaxAttempts: 1}}, OnMiss: validBranch},
			want: "window_seconds",
		},
		{
			name: "invalid rate attempts",
			rule: ProtectionRule{Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}}, OnMatch: ProtectionBranch{Behavior: ProtectionBehaviorRateLimit, RateLimit: &ProtectionRateLimit{WindowSeconds: 60, MaxAttempts: 0}}, OnMiss: validBranch},
			want: "max_attempts",
		},
		{
			name: "invalid auto blacklist duration",
			rule: ProtectionRule{
				Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
				OnMatch: ProtectionBranch{
					Behavior: ProtectionBehaviorRateLimit,
					RateLimit: &ProtectionRateLimit{
						WindowSeconds: 60,
						MaxAttempts:   1,
						AutoBlacklist: &AutoBlacklistConfig{Enabled: true, DurationSeconds: -1},
					},
				},
				OnMiss: validBranch,
			},
			want: "auto_blacklist duration_seconds",
		},
		{
			name: "auth config on pass branch",
			rule: ProtectionRule{
				Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
				OnMatch: ProtectionBranch{
					Behavior: ProtectionBehaviorPass,
					Auth:     &ProtectionAuthConfig{FailureWindowSeconds: 60, MaxFailures: 1},
				},
				OnMiss: validBranch,
			},
			want: "只有 auth 行为",
		},
		{
			name: "invalid auth window",
			rule: ProtectionRule{
				Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
				OnMatch: ProtectionBranch{
					Behavior: ProtectionBehaviorAuth,
					Auth:     &ProtectionAuthConfig{FailureWindowSeconds: 0, MaxFailures: 1},
				},
				OnMiss: validBranch,
			},
			want: "failure_window_seconds",
		},
		{
			name: "invalid auth max failures",
			rule: ProtectionRule{
				Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
				OnMatch: ProtectionBranch{
					Behavior: ProtectionBehaviorAuth,
					Auth:     &ProtectionAuthConfig{FailureWindowSeconds: 60, MaxFailures: 0},
				},
				OnMiss: validBranch,
			},
			want: "max_failures",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := normalizeAndValidateProtectionRules([]ProtectionRule{test.rule})
			if err == nil {
				t.Fatal("normalizeAndValidateProtectionRules() error = nil")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error = %q, want it to contain %q", err, test.want)
			}
		})
	}
}

func TestProtectionEvaluateConditionsAndBranches(t *testing.T) {
	rules, err := normalizeAndValidateProtectionRules([]ProtectionRule{
		{
			Name: "仅允许中国和内部地址",
			Conditions: []ProtectionCondition{
				{Type: ProtectionConditionRegion, Value: "CN"},
				{Type: ProtectionConditionPrivate},
			},
			OnMatch: ProtectionBranch{Behavior: ProtectionBehaviorPass},
			OnMiss:  ProtectionBranch{Behavior: ProtectionBehaviorDeny},
		},
		{
			Name:       "拒绝测试网段",
			Conditions: []ProtectionCondition{{Type: ProtectionConditionIP, Value: "192.168.100.0/24"}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
		},
		{
			Name:       "频率限制",
			Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
			OnMatch: ProtectionBranch{
				Behavior:  ProtectionBehaviorRateLimit,
				RateLimit: &ProtectionRateLimit{WindowSeconds: 60, MaxAttempts: 2},
			},
			OnMiss: ProtectionBranch{Behavior: ProtectionBehaviorPass},
		},
	})
	if err != nil {
		t.Fatalf("normalizeAndValidateProtectionRules() error = %v", err)
	}
	compiled, err := compileProtectionRules(rules)
	if err != nil {
		t.Fatalf("compileProtectionRules() error = %v", err)
	}
	locator := fakeGeoLocator{
		"203.0.113.10":  {Country: "CN", Subdivision: "GD", City: "Shenzhen", CityNames: []string{"Shenzhen"}},
		"198.51.100.20": {Country: "US", Subdivision: "CA", City: "Los Angeles"},
	}
	limiter := newAttemptLimiter()
	startedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if allowed, _, reason := compiled.evaluate([]int{1}, net.ParseIP("198.51.100.20"), locator, nil, limiter, startedAt); allowed || !strings.Contains(reason, "未命中") {
		t.Fatalf("非中国地址应被拒绝: allowed = %v, reason = %q", allowed, reason)
	}
	if allowed, _, _ := compiled.evaluate([]int{1}, net.ParseIP("10.0.0.5"), locator, nil, limiter, startedAt); !allowed {
		t.Fatal("内网地址应通过允许规则")
	}
	if allowed, _, reason := compiled.evaluate([]int{2}, net.ParseIP("192.168.100.8"), locator, nil, limiter, startedAt); allowed || !strings.Contains(reason, "命中") {
		t.Fatalf("命中拒绝网段应被拒绝: allowed = %v, reason = %q", allowed, reason)
	}
	if allowed, _, _ := compiled.evaluate([]int{2}, net.ParseIP("192.168.1.8"), locator, nil, limiter, startedAt); !allowed {
		t.Fatal("未命中拒绝网段应通过")
	}

	ids := []int{1, 2, 3}
	if allowed, _, reason := compiled.evaluate(ids, net.ParseIP("203.0.113.10"), locator, nil, limiter, startedAt); !allowed {
		t.Fatalf("第一次访问应通过: %q", reason)
	}
	if allowed, _, _ := compiled.evaluate(ids, net.ParseIP("203.0.113.10"), locator, nil, limiter, startedAt.Add(10*time.Second)); !allowed {
		t.Fatal("第二次访问应通过")
	}
	if allowed, _, reason := compiled.evaluate(ids, net.ParseIP("203.0.113.10"), locator, nil, limiter, startedAt.Add(20*time.Second)); allowed || !strings.Contains(reason, "频率限制") {
		t.Fatalf("第三次访问应触发频率限制: allowed = %v, reason = %q", allowed, reason)
	}
	if allowed, _, _ := compiled.evaluate(ids, net.ParseIP("203.0.113.10"), locator, nil, limiter, startedAt.Add(30*time.Second)); allowed {
		t.Fatal("被拒绝的尝试也应计入频率限制")
	}
	if allowed, _, _ := compiled.evaluate(ids, net.ParseIP("203.0.113.10"), locator, nil, limiter, startedAt.Add(70*time.Second)); allowed {
		t.Fatal("窗口内被拒绝的尝试应继续占用次数")
	}
	if allowed, _, reason := compiled.evaluate(ids, net.ParseIP("203.0.113.10"), locator, nil, limiter, startedAt.Add(131*time.Second)); !allowed {
		t.Fatalf("窗口过期后应恢复访问: %q", reason)
	}

	if allowed, _, _ := compiled.evaluate([]int{99}, net.ParseIP("127.0.0.1"), locator, nil, limiter, startedAt); !allowed {
		t.Fatal("不存在的防护规则应跳过")
	}
}

func TestProtectionEvaluateAutoBlacklistAndBuiltinRule(t *testing.T) {
	rules, err := normalizeAndValidateProtectionRules([]ProtectionRule{{
		ID:         1,
		Name:       "限频拉黑",
		Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
		OnMatch: ProtectionBranch{
			Behavior: ProtectionBehaviorRateLimit,
			RateLimit: &ProtectionRateLimit{
				WindowSeconds: 60,
				MaxAttempts:   2,
				AutoBlacklist: &AutoBlacklistConfig{Enabled: true, DurationSeconds: 3600},
			},
		},
		OnMiss: ProtectionBranch{Behavior: ProtectionBehaviorPass},
	}})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compileProtectionRules(rules)
	if err != nil {
		t.Fatal(err)
	}

	blacklist := newDynamicBlacklistStore()
	limiter := newAttemptLimiter()
	clientIP := net.ParseIP("192.0.2.10")
	startedAt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	for index := 0; index < 2; index++ {
		if allowed, _, reason := compiled.evaluate(
			[]int{1},
			clientIP,
			nil,
			blacklist,
			limiter,
			startedAt.Add(time.Duration(index)*time.Second),
		); !allowed {
			t.Fatalf("第 %d 次访问应放行: %q", index+1, reason)
		}
	}
	if allowed, _, reason := compiled.evaluate([]int{1}, clientIP, nil, blacklist, limiter, startedAt.Add(2*time.Second)); allowed || !strings.Contains(reason, "自动加入黑名单") {
		t.Fatalf("第 3 次访问应触发自动黑名单: allowed=%v reason=%q", allowed, reason)
	}

	entries := blacklist.snapshot(startedAt.Add(3 * time.Second))
	if len(entries) != 1 ||
		entries[0].IP != clientIP.String() ||
		entries[0].RuleID != 1 ||
		entries[0].DurationSeconds != 3600 ||
		entries[0].Permanent ||
		entries[0].RemainingSeconds <= 3500 ||
		entries[0].RemainingSeconds > 3600 {
		t.Fatalf("自动黑名单条目 = %#v", entries)
	}

	if allowed, _, reason := compiled.evaluate([]int{1}, clientIP, nil, blacklist, limiter, startedAt.Add(10*time.Second)); allowed || !strings.Contains(reason, "自动黑名单") {
		t.Fatalf("同一防护规则应命中自动黑名单: allowed=%v reason=%q", allowed, reason)
	}
	if allowed, _, reason := compiled.evaluate([]int{BuiltinBlacklistRuleID}, clientIP, nil, blacklist, limiter, startedAt.Add(10*time.Second)); allowed || !strings.Contains(reason, "防护规则“黑名单”") {
		t.Fatalf("内置黑名单规则应拒绝: allowed=%v reason=%q", allowed, reason)
	}
	if allowed, _, reason := compiled.evaluate([]int{BuiltinBlacklistRuleID}, net.ParseIP("192.0.2.11"), nil, blacklist, limiter, startedAt.Add(10*time.Second)); !allowed {
		t.Fatalf("未列入黑名单的 IP 应通过内置规则: %q", reason)
	}
	if allowed, _, reason := compiled.evaluate([]int{1}, clientIP, nil, blacklist, limiter, startedAt.Add(3603*time.Second)); !allowed {
		t.Fatalf("黑名单过期后应恢复访问: %q", reason)
	}

	permanentIP := "192.0.2.12"
	if _, added := blacklist.add(2, "永久黑名单", permanentIP, 0, startedAt); !added {
		t.Fatal("永久黑名单添加失败")
	}
	entries = blacklist.snapshot(startedAt.Add(365 * 24 * time.Hour))
	if len(entries) != 1 || entries[0].IP != permanentIP || !entries[0].Permanent || entries[0].ExpiresAt != nil {
		t.Fatalf("永久黑名单条目 = %#v", entries)
	}
	if _, active := blacklist.activeForClient(permanentIP, startedAt.Add(365*24*time.Hour)); !active {
		t.Fatal("永久黑名单在长期后仍应生效")
	}
	if !blacklist.remove(2, permanentIP) {
		t.Fatal("解除永久黑名单失败")
	}
	if _, active := blacklist.active(2, permanentIP, startedAt); active {
		t.Fatal("解除后黑名单仍存在")
	}
}

func TestProtectionEvaluateRegionWithoutGeoLocator(t *testing.T) {
	rules, err := normalizeAndValidateProtectionRules([]ProtectionRule{{
		Name:       "地区拒绝",
		Conditions: []ProtectionCondition{{Type: ProtectionConditionRegion, Value: "CN"}},
		OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
		OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
	}})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compileProtectionRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	if allowed, _, reason := compiled.evaluate([]int{1}, net.ParseIP("203.0.113.10"), nil, nil, newAttemptLimiter(), time.Now()); allowed || !strings.Contains(reason, "GeoIP") {
		t.Fatalf("无 GeoIP 时地区条件应拒绝访问: allowed=%v reason=%q", allowed, reason)
	}
}

func TestProtectionEvaluateAuthBehaviorDependsOnReverseProxyContext(t *testing.T) {
	rules, err := normalizeAndValidateProtectionRules([]ProtectionRule{{
		ID:         1,
		Name:       "访问认证",
		Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
		OnMatch: ProtectionBranch{
			Behavior: ProtectionBehaviorAuth,
			Auth: &ProtectionAuthConfig{
				FailureWindowSeconds: 120,
				MaxFailures:          3,
				AutoBlacklist:        &AutoBlacklistConfig{Enabled: true, DurationSeconds: 3600},
			},
		},
		OnMiss: ProtectionBranch{Behavior: ProtectionBehaviorPass},
	}})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compileProtectionRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if allowed, requireAuth, authRuleID, authRuleName, authConfig, reason := compiled.evaluateDetailed(
		[]int{1}, net.ParseIP("127.0.0.1"), nil, nil, newAttemptLimiter(), now, true,
	); !allowed || !requireAuth || authRuleID != 1 || authRuleName != "访问认证" ||
		authConfig.FailureWindowSeconds != 120 ||
		authConfig.MaxFailures != 3 ||
		authConfig.AutoBlacklist == nil ||
		authConfig.AutoBlacklist.DurationSeconds != 3600 || reason != "" {
		t.Fatalf("反向代理认证结果 allowed=%v requireAuth=%v rule=%d/%q config=%#v reason=%q", allowed, requireAuth, authRuleID, authRuleName, authConfig, reason)
	}
	if allowed, requireAuth, reason := compiled.evaluate(
		[]int{1}, net.ParseIP("127.0.0.1"), nil, nil, newAttemptLimiter(), now,
	); allowed || requireAuth || !strings.Contains(reason, "仅支持反向代理") {
		t.Fatalf("非反向代理认证结果 allowed=%v requireAuth=%v reason=%q", allowed, requireAuth, reason)
	}
}

func TestProtectionAuthWithoutRateLimitIgnoresBlacklist(t *testing.T) {
	rules, err := normalizeAndValidateProtectionRules([]ProtectionRule{{
		ID:         1,
		Name:       "普通认证",
		Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
		OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorAuth},
		OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
	}})
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := compileProtectionRules(rules)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	blacklist := newDynamicBlacklistStore()
	if _, added := blacklist.add(1, "普通认证", "127.0.0.1", 3600, now); !added {
		t.Fatal("创建测试黑名单失败")
	}
	allowed, requireAuth, authRuleID, _, authConfig, reason := compiled.evaluateDetailed(
		[]int{1},
		net.ParseIP("127.0.0.1"),
		nil,
		blacklist,
		newAttemptLimiter(),
		now,
		true,
	)
	if !allowed || !requireAuth || authRuleID != 1 || authConfig.Enabled() || reason != "" {
		t.Fatalf("未开启限流的认证结果 allowed=%v requireAuth=%v rule=%d config=%#v reason=%q", allowed, requireAuth, authRuleID, authConfig, reason)
	}
}

func TestAttemptLimiterBoundsMemoryAndResets(t *testing.T) {
	limiter := newAttemptLimiter()
	key := attemptKey{ruleID: 1, branch: ProtectionBranchMatch, client: "192.0.2.1"}
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for index := 0; index < 5; index++ {
		if limiter.allow(key, now.Add(time.Duration(index)*time.Second), time.Minute, 2) != (index < 2) {
			t.Fatalf("第 %d 次限制结果异常", index+1)
		}
	}
	if got := len(limiter.buckets[key].hits); got != 3 {
		t.Fatalf("保留的尝试记录数 = %d, want 3", got)
	}
	limiter.reset()
	if len(limiter.buckets) != 0 {
		t.Fatalf("reset 后仍保留 %d 个计数桶", len(limiter.buckets))
	}
}

func TestManagerReplacesGeoIPAndClosesDatabasesOnClose(t *testing.T) {
	first := &closeableGeoLocator{location: geoip.Location{Country: "CN"}}
	second := &closeableGeoLocator{location: geoip.Location{Country: "US"}}
	manager := NewManager(nil)
	manager.SetGeoIP(first)
	config := Config{
		AdminPort: 9090,
		ProtectionRules: []ProtectionRule{{
			ID:         1,
			Conditions: []ProtectionCondition{{Type: ProtectionConditionRegion, Value: "CN"}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorPass},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorDeny},
		}},
	}
	if err := manager.Start(config); err != nil {
		t.Fatal(err)
	}
	manager.SetGeoIP(second)
	if first.closed {
		t.Fatal("替换 GeoIP 时不应立即关闭旧数据库")
	}
	if allowed, _ := manager.authorize([]int{1}, &net.TCPAddr{IP: net.ParseIP("127.0.0.1")}); allowed {
		t.Fatal("替换后的美国 GeoIP 不应命中 CN 规则")
	}
	if err := manager.Close(); err != nil {
		t.Fatal(err)
	}
	if !first.closed || !second.closed {
		t.Fatalf("Manager.Close 后 GeoIP 关闭状态 = first:%v second:%v", first.closed, second.closed)
	}
	late := &closeableGeoLocator{}
	manager.SetGeoIP(late)
	if !late.closed {
		t.Fatal("Manager.Close 后设置 GeoIP 应立即关闭该数据库")
	}
}

func TestAuthorizeReverseProxyRateLimitsAreIsolatedByScope(t *testing.T) {
	manager := NewManager(nil)
	if err := manager.Start(Config{
		AdminPort: 9090,
		ProtectionRules: []ProtectionRule{{
			ID:         1,
			Name:       "限频",
			Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
			OnMatch: ProtectionBranch{
				Behavior: ProtectionBehaviorRateLimit,
				RateLimit: &ProtectionRateLimit{
					WindowSeconds: 60,
					MaxAttempts:   1,
				},
			},
			OnMiss: ProtectionBranch{Behavior: ProtectionBehaviorPass},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	clientIP := net.ParseIP("203.0.113.10")
	if allowed, _, _, _, _, reason := manager.AuthorizeReverseProxy([]int{1}, clientIP, "rule:1"); !allowed {
		t.Fatalf("第一次请求应通过: %q", reason)
	}
	if allowed, _, _, _, _, _ := manager.AuthorizeReverseProxy([]int{1}, clientIP, "rule:1"); allowed {
		t.Fatal("同一子域名规则第二次请求应被限频")
	}
	if allowed, _, _, _, _, reason := manager.AuthorizeReverseProxy([]int{1}, clientIP, "rule:2"); !allowed {
		t.Fatalf("不同子域名规则应独立限频: %q", reason)
	}
	if err := manager.ValidateProtectionRuleIDs([]int{99}); err == nil {
		t.Fatal("不存在的防护规则应校验失败")
	}
}

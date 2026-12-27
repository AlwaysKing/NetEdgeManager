package forward

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"admin_port": 9090,
		"rules": [{
			"local_port": 8080,
			"target": "127.0.0.1:9000"
		}]
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if config.AdminPort != 9090 {
		t.Errorf("config.AdminPort = %d, want 9090", config.AdminPort)
	}
	if len(config.Rules) != 1 {
		t.Fatalf("len(config.Rules) = %d, want 1", len(config.Rules))
	}
	if config.Rules[0].Name != "rule-8080" {
		t.Errorf("config.Rules[0].Name = %q, want %q", config.Rules[0].Name, "rule-8080")
	}
	if config.Rules[0].Disabled {
		t.Error("缺少 disabled 字段时规则应默认启用")
	}
}

func TestLoadConfigIgnoresLegacyAdminProtectionReferences(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"admin_port": 9090,
		"admin_protection_rule_ids": [0],
		"rules": [{
			"local_port": 8080,
			"target": "127.0.0.1:9000",
			"protection_rule_ids": [0]
		}],
		"protection_rules": []
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(config.AdminProtectionRuleIDs) != 0 {
		t.Fatalf("旧管理防护规则应被忽略: %#v", config.AdminProtectionRuleIDs)
	}
	if len(config.Rules) != 1 || len(config.Rules[0].ProtectionRuleIDs) != 1 ||
		config.Rules[0].ProtectionRuleIDs[0] != BuiltinBlacklistRuleID {
		t.Fatalf("rules = %#v", config.Rules)
	}
}

func TestAdminLoginProtectionConfigNormalization(t *testing.T) {
	config := Config{AdminPort: 9090}
	if err := config.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate() error = %v", err)
	}
	if config.AdminLoginProtection.Enabled ||
		config.AdminLoginProtection.WindowSeconds != DefaultAdminLoginWindowSeconds ||
		config.AdminLoginProtection.MaxFailures != DefaultAdminLoginMaxFailures ||
		config.AdminLoginProtection.AutoBan.Enabled ||
		config.AdminLoginProtection.AutoBan.DurationSeconds != DefaultAdminLoginAutoBanSeconds {
		t.Fatalf("默认管理面板登录保护 = %#v", config.AdminLoginProtection)
	}

	config.AdminLoginProtection = AdminLoginProtectionConfig{
		Enabled:       false,
		WindowSeconds: 60,
		MaxFailures:   3,
		AutoBan: AdminLoginAutoBanConfig{
			Enabled:         true,
			DurationSeconds: 0,
		},
	}
	if err := config.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate() error = %v", err)
	}
	if config.AdminLoginProtection.AutoBan.Enabled {
		t.Fatal("未开启登录失败限制时自动封禁应禁用")
	}

	config.AdminLoginProtection = AdminLoginProtectionConfig{
		Enabled:       true,
		WindowSeconds: 120,
		MaxFailures:   3,
		AutoBan: AdminLoginAutoBanConfig{
			Enabled:         true,
			DurationSeconds: 0,
		},
	}
	if err := config.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate() error = %v", err)
	}
	if !config.AdminLoginProtection.AutoBan.Enabled ||
		config.AdminLoginProtection.AutoBan.DurationSeconds != 0 {
		t.Fatalf("永久自动封禁配置 = %#v", config.AdminLoginProtection.AutoBan)
	}

	config.AdminLoginProtection.WindowSeconds = MaxAdminLoginWindowSeconds + 1
	if err := config.normalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "window_seconds") {
		t.Fatalf("无效登录保护窗口 error = %v", err)
	}
	config.AdminLoginProtection.WindowSeconds = 120
	config.AdminLoginProtection.MaxFailures = MaxAdminLoginFailures + 1
	if err := config.normalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "max_failures") {
		t.Fatalf("无效登录失败次数 error = %v", err)
	}
	config.AdminLoginProtection.MaxFailures = 3
	config.AdminLoginProtection.AutoBan.DurationSeconds = MaxAdminLoginAutoBanDurationSeconds + 1
	if err := config.normalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "auto_ban duration_seconds") {
		t.Fatalf("无效登录封禁时长 error = %v", err)
	}
}

func TestAdminLoginRegionProtectionConfigNormalization(t *testing.T) {
	config := Config{AdminPort: 9090}
	if err := config.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate() error = %v", err)
	}
	if config.AdminLoginRegionProtection.Enabled ||
		len(config.AdminLoginRegionProtection.AllowedRegions) != 0 ||
		!config.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("默认管理面板登录区域保护 = %#v", config.AdminLoginRegionProtection)
	}

	config.AdminLoginRegionProtection = AdminLoginRegionProtectionConfig{
		Enabled: true,
		AllowedRegions: []string{
			" cn:gd:shenzhen ",
			"CN:GD",
			"us",
			"OTHER",
			"CN:GD",
		},
		AllowLAN: false,
	}
	if err := config.normalizeAndValidate(); err != nil {
		t.Fatalf("normalizeAndValidate() error = %v", err)
	}
	want := []string{"CN:GD:shenzhen", "CN:GD", "US", "OTHER"}
	if !slices.Equal(config.AdminLoginRegionProtection.AllowedRegions, want) ||
		config.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("规范化登录区域保护 = %#v, want regions %#v", config.AdminLoginRegionProtection, want)
	}

	config.AdminLoginRegionProtection = AdminLoginRegionProtectionConfig{Enabled: true}
	if err := config.normalizeAndValidate(); err != nil {
		t.Fatalf("开启后空地区列表应表示仅局域网: %v", err)
	}
	if len(config.AdminLoginRegionProtection.AllowedRegions) != 0 ||
		!config.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("空地区列表配置 = %#v", config.AdminLoginRegionProtection)
	}
	config.AdminLoginRegionProtection = AdminLoginRegionProtectionConfig{
		Enabled:        true,
		AllowedRegions: []string{"invalid-region"},
	}
	if err := config.normalizeAndValidate(); err == nil || !strings.Contains(err.Error(), "allowed_regions") {
		t.Fatalf("无效地区 error = %v", err)
	}
}

func TestLoadConfigMultiMappingAndRange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"admin_port": 9090,
		"rules": [{
			"name": "multi",
			"mappings": [
				{"local_port": 19022, "target_host": "10.0.0.22", "target_port": 22},
				{
					"local_port": 19030,
					"local_port_end": 19130,
					"target_host": "10.0.0.22",
					"target_port": 20000,
					"target_port_end": 20100
				}
			]
		}],
		"protection_rules": []
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(config.Rules) != 1 || config.Rules[0].ID != 1 || len(config.Rules[0].Mappings) != 2 {
		t.Fatalf("多映射规则 = %#v", config.Rules)
	}
	rule := config.Rules[0]
	if rule.LocalPort != 0 || rule.Target != "" {
		t.Fatalf("旧字段未清空 = %#v", rule)
	}
	endpoints := expandRuleEndpoints(rule)
	if len(endpoints) != 102 {
		t.Fatalf("展开端口数 = %d, want 102", len(endpoints))
	}
	if endpoints[0].LocalPort != 19022 || endpoints[0].TargetPort != 22 ||
		endpoints[1].LocalPort != 19030 || endpoints[1].TargetPort != 20000 ||
		endpoints[101].LocalPort != 19130 || endpoints[101].TargetPort != 20100 {
		t.Fatalf("展开端点 = first:%#v second:%#v last:%#v", endpoints[0], endpoints[1], endpoints[101])
	}

	savedPath := filepath.Join(t.TempDir(), "saved.json")
	if err := SaveConfig(savedPath, config); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}
	raw, err := os.ReadFile(savedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"mappings"`) {
		t.Fatalf("保存后的配置缺少 mappings: %s", raw)
	}
	reloaded, err := LoadConfig(savedPath)
	if err != nil || len(reloaded.Rules) != 1 || len(reloaded.Rules[0].Mappings) != 2 {
		t.Fatalf("重新读取多映射配置 = %#v, err=%v", reloaded, err)
	}
}

func TestLoadConfigAllowsTCPAndUDPOnSamePort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"admin_port": 9090,
		"rules": [
			{
				"name": "same-port",
				"mappings": [
					{"protocol": "tcp", "local_port": 5353, "target_host": "127.0.0.1", "target_port": 5353},
					{"protocol": "udp", "local_port": 5353, "target_host": "127.0.0.1", "target_port": 5354}
				]
			},
			{
				"name": "all-protocols",
				"mappings": [
					{"protocol": "all", "local_port": 5355, "target_host": "127.0.0.1", "target_port": 5355}
				]
			}
		]
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if got := config.Rules[0].Mappings[0].Protocol; got != protocolTCP {
		t.Fatalf("TCP mapping protocol = %q, want tcp", got)
	}
	if got := config.Rules[0].Mappings[1].Protocol; got != protocolUDP {
		t.Fatalf("UDP mapping protocol = %q, want udp", got)
	}
	if got := config.Rules[1].Mappings[0].Protocol; got != protocolAll {
		t.Fatalf("all mapping protocol = %q, want all", got)
	}
	endpoints := expandRuleEndpoints(config.Rules[1])
	if len(endpoints) != 2 || endpoints[0].Protocol != protocolTCP || endpoints[1].Protocol != protocolUDP {
		t.Fatalf("all mapping endpoints = %#v, want TCP + UDP", endpoints)
	}
}

func TestLoadConfigAllowsUDPOnAdminPort(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"admin_port": 9090,
		"rules": [{
			"name": "udp-admin-port",
			"mappings": [
				{"protocol": "udp", "local_port": 9090, "target_host": "127.0.0.1", "target_port": 5353}
			]
		}]
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	rule := config.Rules[0]
	if RuleUsesPort(rule, 9090) {
		t.Fatal("RuleUsesPort() 应只检查 TCP 映射")
	}
	if !RuleUsesProtocolPort(rule, protocolUDP, 9090) {
		t.Fatal("RuleUsesProtocolPort() 未识别 UDP 映射")
	}
}

func TestLoadConfigAllowsEmptyRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"admin_port":9090,"rules":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(config.Rules) != 0 {
		t.Fatalf("len(config.Rules) = %d, want 0", len(config.Rules))
	}
	if len(config.ProtectionRules) != 0 {
		t.Fatalf("len(config.ProtectionRules) = %d, want 0", len(config.ProtectionRules))
	}
}

func TestLoadConfigNormalizesProtectionRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	content := `{
		"admin_port": 9090,
		"rules": [],
		"protection_rules": [
			{
				"conditions": [
					{"type": "ip", "value": "192.168.1.10"},
					{"type": "region", "value": "cn:gd:shenzhen"}
				],
				"on_match": {"behavior": "deny"},
				"on_miss": {"behavior": "pass"}
			},
			{
				"conditions": [{"type": "all"}],
				"on_match": {"behavior": "rate_limit", "rate_limit": {"window_seconds": 60, "max_attempts": 10}},
				"on_miss": {"behavior": "pass"}
			}
		]
	}`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(config.ProtectionRules) != 2 {
		t.Fatalf("len(config.ProtectionRules) = %d, want 2", len(config.ProtectionRules))
	}
	if config.ProtectionRules[0].ID != 1 || config.ProtectionRules[0].Name != "protection-1" {
		t.Fatalf("防护规则标识 = %#v", config.ProtectionRules[0])
	}
	if config.ProtectionRules[0].Conditions[0].Value != "192.168.1.10/32" || config.ProtectionRules[0].Conditions[1].Value != "CN:GD:shenzhen" {
		t.Fatalf("防护规则条件 = %#v", config.ProtectionRules[0].Conditions)
	}
	if config.ProtectionRules[1].ID != 2 || config.ProtectionRules[1].OnMatch.RateLimit == nil || config.ProtectionRules[1].OnMatch.RateLimit.MaxAttempts != 10 {
		t.Fatalf("频率限制规则 = %#v", config.ProtectionRules[1])
	}
	if !config.UsesRegionConditions() {
		t.Fatal("配置包含地区条件时 UsesRegionConditions() 应为 true")
	}
}

func TestLoadConfigRejectsInvalidContent(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "missing admin port",
			content: `{"rules":[]}`,
			want:    "admin_port 无效",
		},
		{
			name: "duplicate local port",
			content: `{
				"admin_port": 9090,
				"rules": [
					{"local_port":8080,"target":"127.0.0.1:9000"},
					{"local_port":8080,"target":"127.0.0.1:9001"}
				]
			}`,
			want: "相同的 local_port",
		},
		{
			name: "duplicate local port across all and tcp",
			content: `{
				"admin_port": 9090,
				"rules": [
					{"mappings":[{"protocol":"all","local_port":8080,"target_host":"127.0.0.1","target_port":9000}]},
					{"mappings":[{"protocol":"tcp","local_port":8080,"target_host":"127.0.0.1","target_port":9001}]}
				]
			}`,
			want: "相同的 local_port",
		},
		{
			name: "local port conflicts with admin port",
			content: `{
				"admin_port": 9090,
				"rules": [{"local_port":9090,"target":"127.0.0.1:9000"}]
			}`,
			want: "不能相同",
		},
		{
			name: "unknown field",
			content: `{
				"admin_port": 9090,
				"rules": [{
					"local_port": 8080,
					"target": "127.0.0.1:9000",
					"listen": "127.0.0.1:8080"
				}]
			}`,
			want: "unknown field",
		},
		{
			name: "invalid target port",
			content: `{
				"admin_port": 9090,
				"rules": [{"local_port":8080,"target":"127.0.0.1:70000"}]
			}`,
			want: "target 无效",
		},
		{
			name:    "multiple objects",
			content: `{"admin_port":9090,"rules":[]} {"admin_port":9091,"rules":[]}`,
			want:    "只能包含一个",
		},
		{
			name:    "invalid protection condition type",
			content: `{"admin_port":9090,"rules":[],"protection_rules":[{"conditions":[{"type":"other"}],"on_match":{"behavior":"pass"},"on_miss":{"behavior":"pass"}}]}`,
			want:    "防护规则无效",
		},
		{
			name:    "invalid protection ip",
			content: `{"admin_port":9090,"rules":[],"protection_rules":[{"conditions":[{"type":"ip","value":"bad"}],"on_match":{"behavior":"deny"},"on_miss":{"behavior":"pass"}}]}`,
			want:    "ip 无效",
		},
		{
			name:    "rule references missing protection rule",
			content: `{"admin_port":9090,"rules":[{"local_port":8080,"target":"127.0.0.1:9000","protection_rule_ids":[9]}],"protection_rules":[]}`,
			want:    "引用了不存在的防护规则 9",
		},
		{
			name:    "duplicate protection rule reference",
			content: `{"admin_port":9090,"rules":[{"local_port":8080,"target":"127.0.0.1:9000","protection_rule_ids":[1,1]}],"protection_rules":[{"id":1,"conditions":[{"type":"all"}],"on_match":{"behavior":"pass"},"on_miss":{"behavior":"pass"}}]}`,
			want:    "不能重复引用防护规则 1",
		},
		{
			name:    "invalid admin password hash",
			content: `{"admin_port":9090,"admin_password_hash":"plain-text","rules":[],"protection_rules":[]}`,
			want:    "admin_password_hash 无效",
		},
		{
			name:    "empty mappings",
			content: `{"admin_port":9090,"rules":[{"name":"empty","mappings":[]}],"protection_rules":[]}`,
			want:    "mappings 至少需要一个端口映射",
		},
		{
			name:    "mixed mappings and legacy fields",
			content: `{"admin_port":9090,"rules":[{"local_port":8080,"target":"127.0.0.1:9000","mappings":[{"local_port":8081,"target_host":"127.0.0.1","target_port":9001}]}],"protection_rules":[]}`,
			want:    "不能与旧版 local_port/target 同时设置",
		},
		{
			name:    "range count mismatch",
			content: `{"admin_port":9090,"rules":[{"mappings":[{"local_port":19030,"local_port_end":19032,"target_host":"10.0.0.22","target_port":20000,"target_port_end":20001}]}],"protection_rules":[]}`,
			want:    "数量必须一致",
		},
		{
			name:    "invalid mapping protocol",
			content: `{"admin_port":9090,"rules":[{"mappings":[{"protocol":"sctp","local_port":8080,"target_host":"127.0.0.1","target_port":9000}]}],"protection_rules":[]}`,
			want:    "protocol 无效",
		},
		{
			name:    "range too large",
			content: `{"admin_port":9090,"rules":[{"mappings":[{"local_port":1000,"local_port_end":3000,"target_host":"10.0.0.22","target_port":1000,"target_port_end":3000}]}],"protection_rules":[]}`,
			want:    "不能超过 1024 个端口",
		},
		{
			name:    "overlapping ranges",
			content: `{"admin_port":9090,"rules":[{"name":"a","mappings":[{"local_port":19030,"local_port_end":19035,"target_host":"10.0.0.22","target_port":19030,"target_port_end":19035}]},{"name":"b","mappings":[{"local_port":19035,"target_host":"10.0.0.23","target_port":22}]}],"protection_rules":[]}`,
			want:    "相同的 local_port",
		},
		{
			name:    "admin port inside range",
			content: `{"admin_port":9090,"rules":[{"mappings":[{"local_port":9090,"local_port_end":9092,"target_host":"10.0.0.22","target_port":9090,"target_port_end":9092}]}],"protection_rules":[]}`,
			want:    "不能相同",
		},
		{
			name:    "target host contains port",
			content: `{"admin_port":9090,"rules":[{"mappings":[{"local_port":8080,"target_host":"10.0.0.22:22","target_port":22}]}],"protection_rules":[]}`,
			want:    "不要包含端口",
		},
		{
			name:    "duplicate rule id",
			content: `{"admin_port":9090,"rules":[{"id":7,"mappings":[{"local_port":8080,"target_host":"127.0.0.1","target_port":9000}]},{"id":7,"mappings":[{"local_port":8081,"target_host":"127.0.0.1","target_port":9001}]}],"protection_rules":[]}`,
			want:    "id 7 重复",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}

			_, err := LoadConfig(path)
			if err == nil {
				t.Fatal("LoadConfig() error = nil")
			}
			if !strings.Contains(err.Error(), test.want) {
				t.Fatalf("LoadConfig() error = %q, want it to contain %q", err, test.want)
			}
		})
	}
}

func TestSaveConfigRoundTrip(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.json")
	passwordHash, err := HashAdminPassword("secret-123")
	if err != nil {
		t.Fatal(err)
	}
	config := Config{
		AdminPort:              9090,
		AdminProtectionRuleIDs: []int{1},
		AdminPasswordHash:      passwordHash,
		AdminLoginProtection: AdminLoginProtectionConfig{
			Enabled:       true,
			WindowSeconds: 120,
			MaxFailures:   3,
			AutoBan: AdminLoginAutoBanConfig{
				Enabled:         true,
				DurationSeconds: 3600,
			},
		},
		AdminLoginRegionProtection: AdminLoginRegionProtectionConfig{
			Enabled:        true,
			AllowedRegions: []string{"CN:GD", "US"},
			AllowLAN:       false,
		},
		Rules: []Rule{{
			LocalPort:         8080,
			Target:            "127.0.0.1:9000",
			Disabled:          true,
			ProtectionRuleIDs: []int{1},
		}},
		ProtectionRules: []ProtectionRule{{
			Conditions: []ProtectionCondition{{Type: ProtectionConditionIP, Value: "127.0.0.1"}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
		}},
	}
	if err := SaveConfig(path, config); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}

	loaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(loaded.Rules) != 1 || loaded.Rules[0].Name != "rule-8080" {
		t.Fatalf("loaded rules = %#v", loaded.Rules)
	}
	if !loaded.Rules[0].Disabled {
		t.Fatalf("loaded.Rules[0].Disabled = false, want true")
	}
	if len(loaded.ProtectionRules) != 1 || loaded.ProtectionRules[0].ID != 1 || loaded.ProtectionRules[0].Conditions[0].Value != "127.0.0.1/32" {
		t.Fatalf("loaded.ProtectionRules = %#v", loaded.ProtectionRules)
	}
	if len(loaded.Rules[0].ProtectionRuleIDs) != 1 || loaded.Rules[0].ProtectionRuleIDs[0] != 1 {
		t.Fatalf("loaded.Rules[0].ProtectionRuleIDs = %#v", loaded.Rules[0].ProtectionRuleIDs)
	}
	if len(loaded.AdminProtectionRuleIDs) != 0 || loaded.AdminPasswordHash != passwordHash {
		t.Fatalf("loaded admin settings = legacy-protection=%v password=%q", loaded.AdminProtectionRuleIDs, loaded.AdminPasswordHash)
	}
	if loaded.AdminLoginProtection != config.AdminLoginProtection {
		t.Fatalf("loaded admin login protection = %#v, want %#v", loaded.AdminLoginProtection, config.AdminLoginProtection)
	}
	if loaded.AdminLoginRegionProtection.Enabled != config.AdminLoginRegionProtection.Enabled ||
		!slices.Equal(loaded.AdminLoginRegionProtection.AllowedRegions, config.AdminLoginRegionProtection.AllowedRegions) ||
		loaded.AdminLoginRegionProtection.AllowLAN != config.AdminLoginRegionProtection.AllowLAN {
		t.Fatalf("loaded admin login region protection = %#v, want %#v", loaded.AdminLoginRegionProtection, config.AdminLoginRegionProtection)
	}

	tempFiles, err := filepath.Glob(filepath.Join(directory, ".config.json.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tempFiles) != 0 {
		t.Fatalf("临时配置文件未清理: %v", tempFiles)
	}
}

func TestLoadOrCreateConfigCreatesMissingFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "config.json")

	config, created, err := LoadOrCreateConfig(path)
	if err != nil {
		t.Fatalf("LoadOrCreateConfig() error = %v", err)
	}
	if !created {
		t.Fatal("LoadOrCreateConfig() created = false, want true")
	}
	if config.AdminPort != defaultAdminPort || len(config.Rules) != 0 || len(config.ProtectionRules) != 0 {
		t.Fatalf("默认配置 = %#v", config)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("读取自动创建的配置失败: %v", err)
	}
	if !strings.Contains(string(content), `"admin_port": 9090`) ||
		!strings.Contains(string(content), `"rules": []`) ||
		!strings.Contains(string(content), `"protection_rules": []`) {
		t.Fatalf("自动创建的配置内容 = %q", content)
	}

	loaded, createdAgain, err := LoadOrCreateConfig(path)
	if err != nil {
		t.Fatalf("再次读取配置失败: %v", err)
	}
	if createdAgain {
		t.Fatal("已存在的配置文件不应被判定为新创建")
	}
	if loaded.AdminPort != config.AdminPort || len(loaded.Rules) != 0 || len(loaded.ProtectionRules) != 0 {
		t.Fatalf("重新读取的配置 = %#v", loaded)
	}

	tempFiles, err := filepath.Glob(filepath.Join(directory, ".config.json.tmp-*"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tempFiles) != 0 {
		t.Fatalf("自动创建后残留临时文件: %v", tempFiles)
	}
}

func TestLoadOrCreateConfigDoesNotOverwriteInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	original := `{"admin_port":`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}

	_, created, err := LoadOrCreateConfig(path)
	if err == nil {
		t.Fatal("无效配置文件不应被自动覆盖")
	}
	if created {
		t.Fatal("无效配置文件不应被判定为新创建")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(content) != original {
		t.Fatalf("无效配置文件被修改: %q", content)
	}
}

func TestLoadOrCreateConfigReportsMissingDirectory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing", "config.json")
	_, created, err := LoadOrCreateConfig(path)
	if err == nil {
		t.Fatal("父目录不存在时应返回创建失败")
	}
	if created {
		t.Fatal("创建失败时 created 应为 false")
	}
	if !strings.Contains(err.Error(), "创建默认配置文件") {
		t.Fatalf("错误信息 = %q", err)
	}
}

func TestInitializeConfigCreatesAndPersistsDatabase(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "config.db")
	legacyPath := filepath.Join(directory, "config.json")
	database, err := OpenDatabase(databasePath)
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()
	initialization, err := database.InitializeConfig(legacyPath)
	if err != nil {
		t.Fatalf("InitializeConfig() error = %v", err)
	}
	if !initialization.Created || initialization.Migrated {
		t.Fatalf("首次初始化结果 = %#v", initialization)
	}
	if initialization.Config.AdminPort != defaultAdminPort {
		t.Fatalf("默认管理端口 = %d, want %d", initialization.Config.AdminPort, defaultAdminPort)
	}
	if !VerifyAdminPassword("abcd.1234", initialization.Config.AdminPasswordHash) {
		t.Fatalf("默认管理密码哈希无效: %q", initialization.Config.AdminPasswordHash)
	}

	initialization.Config.Rules = []Rule{{Name: "database-rule", LocalPort: 8080, Target: "127.0.0.1:9000"}}
	if err := database.SaveConfig(initialization.Config); err != nil {
		t.Fatalf("SaveConfig() error = %v", err)
	}
	loaded, err := database.LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig() error = %v", err)
	}
	if len(loaded.Rules) != 1 || loaded.Rules[0].Name != "database-rule" || loaded.Rules[0].ID != 1 {
		t.Fatalf("数据库中的配置 = %#v", loaded)
	}

	again, err := database.InitializeConfig(legacyPath)
	if err != nil {
		t.Fatalf("再次 InitializeConfig() error = %v", err)
	}
	if again.Created || again.Migrated || len(again.Config.Rules) != 1 {
		t.Fatalf("再次初始化结果 = %#v", again)
	}
}

func TestInitializeConfigMigratesLegacyJSON(t *testing.T) {
	directory := t.TempDir()
	legacyPath := filepath.Join(directory, "config.json")
	legacyConfig := Config{
		AdminPort: 9091,
		Rules:     []Rule{{Name: "legacy-rule", LocalPort: 8080, Target: "127.0.0.1:9000"}},
	}
	if err := SaveConfig(legacyPath, legacyConfig); err != nil {
		t.Fatalf("创建旧版配置失败: %v", err)
	}

	databasePath := filepath.Join(directory, "config.db")
	database, err := OpenDatabase(databasePath)
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()
	initialization, err := database.InitializeConfig(legacyPath)
	if err != nil {
		t.Fatalf("InitializeConfig() error = %v", err)
	}
	if !initialization.Migrated || initialization.Created {
		t.Fatalf("迁移结果 = %#v", initialization)
	}
	if initialization.BackupPath != legacyPath+".bak" {
		t.Fatalf("备份路径 = %q, want %q", initialization.BackupPath, legacyPath+".bak")
	}
	if _, err := os.Stat(legacyPath); !os.IsNotExist(err) {
		t.Fatalf("迁移后 config.json 仍存在: err=%v", err)
	}
	if _, err := os.Stat(initialization.BackupPath); err != nil {
		t.Fatalf("迁移备份不存在: %v", err)
	}
	loaded, err := database.LoadConfig()
	if err != nil {
		t.Fatalf("读取迁移后的数据库配置失败: %v", err)
	}
	if loaded.AdminPort != 9091 || len(loaded.Rules) != 1 || loaded.Rules[0].Name != "legacy-rule" {
		t.Fatalf("迁移后的配置 = %#v", loaded)
	}
	if !VerifyAdminPassword("abcd.1234", loaded.AdminPasswordHash) {
		t.Fatalf("迁移后未强制设置默认管理密码: %q", loaded.AdminPasswordHash)
	}
}

func TestInitializeConfigForcesDefaultPasswordIntoExistingDatabase(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "config.db")
	legacyPath := filepath.Join(directory, "config.json")
	database, err := OpenDatabase(databasePath)
	if err != nil {
		t.Fatal(err)
	}
	defer database.Close()
	if _, err := database.SQLDB().Exec(
		`INSERT INTO app_config (id, data, updated_at) VALUES (1, ?, ?)`,
		`{"admin_port":9090,"rules":[],"protection_rules":[]}`,
		time.Now().UnixMilli(),
	); err != nil {
		t.Fatal(err)
	}
	initialization, err := database.InitializeConfig(legacyPath)
	if err != nil {
		t.Fatalf("InitializeConfig() error = %v", err)
	}
	if !VerifyAdminPassword("abcd.1234", initialization.Config.AdminPasswordHash) {
		t.Fatalf("启动时未补默认密码: %q", initialization.Config.AdminPasswordHash)
	}
	loaded, err := database.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyAdminPassword("abcd.1234", loaded.AdminPasswordHash) {
		t.Fatalf("默认密码未持久化到配置数据库: %q", loaded.AdminPasswordHash)
	}
}

func TestInitializeConfigDoesNotOverwriteExistingDatabase(t *testing.T) {
	directory := t.TempDir()
	databasePath := filepath.Join(directory, "config.db")
	database, err := OpenDatabase(databasePath)
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()
	existing := Config{AdminPort: 9092, Rules: []Rule{{Name: "database-rule", LocalPort: 8080, Target: "127.0.0.1:9000"}}}
	if err := database.SaveConfig(existing); err != nil {
		t.Fatalf("创建数据库配置失败: %v", err)
	}
	legacyPath := filepath.Join(directory, "config.json")
	legacy := Config{AdminPort: 9093, Rules: []Rule{{Name: "legacy-rule", LocalPort: 8081, Target: "127.0.0.1:9001"}}}
	if err := SaveConfig(legacyPath, legacy); err != nil {
		t.Fatalf("创建旧版配置失败: %v", err)
	}

	initialization, err := database.InitializeConfig(legacyPath)
	if err != nil {
		t.Fatalf("InitializeConfig() error = %v", err)
	}
	if initialization.Created || initialization.Migrated || initialization.Config.AdminPort != 9092 {
		t.Fatalf("已有数据库不应被旧版 JSON 覆盖: %#v", initialization)
	}
	if _, err := os.Stat(legacyPath); err != nil {
		t.Fatalf("已有数据库时不应处理旧版 JSON: %v", err)
	}
}

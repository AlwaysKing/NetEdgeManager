package forward

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"netedgemanager/internal/geoip"
)

const (
	defaultAdminPort    = 9090
	maxMappingRangeSize = 1024

	protocolTCP = "tcp"
	protocolUDP = "udp"
	protocolAll = "all"

	DefaultAdminLoginWindowSeconds      = 5 * 60
	DefaultAdminLoginMaxFailures        = 5
	DefaultAdminLoginAutoBanSeconds     = 60 * 60
	MaxAdminLoginWindowSeconds          = 30 * 24 * 60 * 60
	MaxAdminLoginFailures               = 100000
	MaxAdminLoginAutoBanDurationSeconds = 30 * 24 * 60 * 60
)

// Config 描述管理页面和流量转发配置。
type Config struct {
	AdminPort int `json:"admin_port"`
	// AdminProtectionRuleIDs 仅用于兼容旧配置读取，标准化后会清空且不再生效。
	AdminProtectionRuleIDs     []int                            `json:"admin_protection_rule_ids,omitempty"`
	AdminPasswordHash          string                           `json:"admin_password_hash,omitempty"`
	PersistentSessions         bool                             `json:"persistent_sessions,omitempty"`
	AdminLoginProtection       AdminLoginProtectionConfig       `json:"admin_login_protection"`
	AdminLoginRegionProtection AdminLoginRegionProtectionConfig `json:"admin_login_region_protection"`
	Rules                      []Rule                           `json:"rules"`
	ProtectionRules            []ProtectionRule                 `json:"protection_rules"`
}

// AdminLoginProtectionConfig 描述管理面板独立登录失败保护设置。
type AdminLoginProtectionConfig struct {
	Enabled       bool                    `json:"enabled"`
	WindowSeconds int                     `json:"window_seconds"`
	MaxFailures   int                     `json:"max_failures"`
	AutoBan       AdminLoginAutoBanConfig `json:"auto_ban"`
}

// AdminLoginAutoBanConfig 描述管理面板登录失败后的自动封禁设置。
type AdminLoginAutoBanConfig struct {
	Enabled         bool `json:"enabled"`
	DurationSeconds int  `json:"duration_seconds"`
}

// AdminLoginRegionProtectionConfig 描述管理面板只允许指定地区登录的保护设置。
type AdminLoginRegionProtectionConfig struct {
	Enabled        bool     `json:"enabled"`
	AllowedRegions []string `json:"allowed_regions"`
	AllowLAN       bool     `json:"allow_lan"`
}

// DefaultAdminLoginProtectionConfig 返回管理面板登录保护的默认配置。
func DefaultAdminLoginProtectionConfig() AdminLoginProtectionConfig {
	return AdminLoginProtectionConfig{
		WindowSeconds: DefaultAdminLoginWindowSeconds,
		MaxFailures:   DefaultAdminLoginMaxFailures,
		AutoBan: AdminLoginAutoBanConfig{
			DurationSeconds: DefaultAdminLoginAutoBanSeconds,
		},
	}
}

// NormalizeAndValidateAdminLoginProtection 标准化并校验管理面板登录保护配置。
func NormalizeAndValidateAdminLoginProtection(config *AdminLoginProtectionConfig) error {
	if config == nil {
		return nil
	}
	defaults := DefaultAdminLoginProtectionConfig()
	if config.WindowSeconds == 0 {
		config.WindowSeconds = defaults.WindowSeconds
	}
	if config.MaxFailures == 0 {
		config.MaxFailures = defaults.MaxFailures
	}
	if config.AutoBan.DurationSeconds == 0 && !config.AutoBan.Enabled {
		config.AutoBan.DurationSeconds = defaults.AutoBan.DurationSeconds
	}
	if !config.Enabled {
		config.AutoBan.Enabled = false
	}
	if config.WindowSeconds < 1 || config.WindowSeconds > MaxAdminLoginWindowSeconds {
		return fmt.Errorf("window_seconds 必须在 1 到 %d 之间", MaxAdminLoginWindowSeconds)
	}
	if config.MaxFailures < 1 || config.MaxFailures > MaxAdminLoginFailures {
		return fmt.Errorf("max_failures 必须在 1 到 %d 之间", MaxAdminLoginFailures)
	}
	if config.AutoBan.DurationSeconds < 0 ||
		config.AutoBan.DurationSeconds > MaxAdminLoginAutoBanDurationSeconds {
		return fmt.Errorf("auto_ban duration_seconds 必须在 0 到 %d 之间，0 表示永久", MaxAdminLoginAutoBanDurationSeconds)
	}
	return nil
}

// DefaultAdminLoginRegionProtectionConfig 返回管理面板登录区域保护的默认配置。
func DefaultAdminLoginRegionProtectionConfig() AdminLoginRegionProtectionConfig {
	return AdminLoginRegionProtectionConfig{
		AllowedRegions: []string{},
		AllowLAN:       true,
	}
}

// NormalizeAndValidateAdminLoginRegionProtection 标准化并校验管理面板登录区域保护配置。
func NormalizeAndValidateAdminLoginRegionProtection(config *AdminLoginRegionProtectionConfig) error {
	if config == nil {
		return nil
	}
	if len(config.AllowedRegions) == 0 {
		config.AllowedRegions = []string{}
		config.AllowLAN = true
	} else {
		normalized := make([]string, 0, len(config.AllowedRegions))
		seen := make(map[string]struct{}, len(config.AllowedRegions))
		for _, value := range config.AllowedRegions {
			region, err := geoip.NormalizeRegion(value)
			if err != nil {
				return fmt.Errorf("allowed_regions 包含无效地区 %q: %w", value, err)
			}
			if _, duplicate := seen[region]; duplicate {
				continue
			}
			seen[region] = struct{}{}
			normalized = append(normalized, region)
		}
		config.AllowedRegions = normalized
	}
	return nil
}

// UsesRegionConditions 返回防护规则是否使用了地区条件。
func (config Config) UsesRegionConditions() bool {
	return protectionRulesUseRegion(config.ProtectionRules)
}

// RuleMapping 描述一个本地端口或范围到目标地址和端口范围的映射。
type RuleMapping struct {
	Protocol      string `json:"protocol,omitempty"`
	LocalPort     int    `json:"local_port"`
	LocalPortEnd  int    `json:"local_port_end,omitempty"`
	TargetHost    string `json:"target_host"`
	TargetPort    int    `json:"target_port"`
	TargetPortEnd int    `json:"target_port_end,omitempty"`
}

// Rule 描述一组共享状态和防护规则引用的端口映射。
type Rule struct {
	ID                int           `json:"id,omitempty"`
	UID               string        `json:"uid,omitempty"`
	Name              string        `json:"name"`
	Mappings          []RuleMapping `json:"mappings"`
	Disabled          bool          `json:"disabled"`
	ProtectionRuleIDs []int         `json:"protection_rule_ids,omitempty"`

	// LocalPort 和 Target 仅用于兼容旧版单映射配置，保存时会转换为 Mappings。
	LocalPort int    `json:"local_port,omitempty"`
	Target    string `json:"target,omitempty"`
}

type ruleEndpoint struct {
	Protocol   string
	LocalPort  int
	TargetHost string
	TargetPort int
}

type protocolPort struct {
	protocol string
	port     int
}

// LoadConfig 读取并校验旧版 JSON 配置文件。
func LoadConfig(path string) (Config, error) {
	return loadConfigJSON(path)
}

func loadConfigJSON(path string) (Config, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("打开配置文件: %w", err)
	}
	return decodeConfigContent(content)
}

func decodeConfigContent(content []byte) (Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()

	var config Config
	if err := decoder.Decode(&config); err != nil {
		return Config{}, fmt.Errorf("解析配置: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Config{}, errors.New("解析配置: 配置文件只能包含一个 JSON 对象")
		}
		return Config{}, fmt.Errorf("解析配置: %w", err)
	}
	if err := config.normalizeAndValidate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

// LoadOrCreateConfig 读取旧版 JSON 配置；文件不存在时创建默认配置。
func LoadOrCreateConfig(path string) (Config, bool, error) {
	config, err := LoadConfig(path)
	if err == nil {
		return config, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return Config{}, false, err
	}

	config = defaultConfig()
	if err := SaveConfig(path, config); err != nil {
		return Config{}, false, fmt.Errorf("创建默认配置文件: %w", err)
	}
	return config, true, nil
}

// SaveConfig 校验配置并通过临时文件原子写入旧版 JSON 文件。
func SaveConfig(path string, config Config) error {
	return saveConfigJSON(path, config)
}

func saveConfigJSON(path string, config Config) error {
	if err := config.normalizeAndValidate(); err != nil {
		return err
	}
	content, err := json.MarshalIndent(config, "", "  ")
	if err != nil {
		return fmt.Errorf("编码配置: %w", err)
	}
	content = append(content, '\n')

	directory := filepath.Dir(path)
	temp, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("创建临时配置文件: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		return fmt.Errorf("设置临时配置文件权限: %w", err)
	}
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return fmt.Errorf("写入临时配置文件: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("同步临时配置文件: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("关闭临时配置文件: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("替换配置文件: %w", err)
	}
	return nil
}

func (config *Config) normalizeAndValidate() error {
	if err := validatePort(config.AdminPort); err != nil {
		return fmt.Errorf("admin_port 无效: %w", err)
	}
	if config.Rules == nil {
		config.Rules = make([]Rule, 0)
	}
	if config.ProtectionRules == nil {
		config.ProtectionRules = make([]ProtectionRule, 0)
	}
	if err := NormalizeAndValidateAdminLoginProtection(&config.AdminLoginProtection); err != nil {
		return fmt.Errorf("admin_login_protection 无效: %w", err)
	}
	if err := NormalizeAndValidateAdminLoginRegionProtection(&config.AdminLoginRegionProtection); err != nil {
		return fmt.Errorf("admin_login_region_protection 无效: %w", err)
	}

	protectionRules, err := normalizeAndValidateProtectionRules(config.ProtectionRules)
	if err != nil {
		return fmt.Errorf("防护规则无效: %w", err)
	}
	config.ProtectionRules = protectionRules
	protectionIDs := make(map[int]ProtectionRule, len(protectionRules))
	for _, rule := range protectionRules {
		protectionIDs[rule.ID] = rule
	}
	config.AdminPasswordHash = ResolveAdminPasswordHash(config.AdminPasswordHash)
	if !IsValidAdminPasswordHash(config.AdminPasswordHash) {
		return errors.New("admin_password_hash 无效")
	}
	config.AdminProtectionRuleIDs = nil

	seenRuleIDs := make(map[int]struct{}, len(config.Rules))
	maxRuleID := 0
	for index := range config.Rules {
		rule := &config.Rules[index]
		if err := normalizeAndValidateRule(rule); err != nil {
			return fmt.Errorf("第 %d 条流量转发无效: %w", index+1, err)
		}
		if rule.ID < 0 {
			return fmt.Errorf("第 %d 条流量转发 id 不能为负数", index+1)
		}
		if rule.ID > 0 {
			if _, duplicate := seenRuleIDs[rule.ID]; duplicate {
				return fmt.Errorf("第 %d 条流量转发 id %d 重复", index+1, rule.ID)
			}
			seenRuleIDs[rule.ID] = struct{}{}
			if rule.ID > maxRuleID {
				maxRuleID = rule.ID
			}
		}
	}
	for index := range config.Rules {
		if config.Rules[index].ID == 0 {
			maxRuleID++
			config.Rules[index].ID = maxRuleID
		}
	}

	usedPorts := make(map[protocolPort]string)
	for index := range config.Rules {
		rule := &config.Rules[index]
		for _, protectionID := range rule.ProtectionRuleIDs {
			if protectionID != BuiltinBlacklistRuleID {
				protectionRule, exists := protectionIDs[protectionID]
				if !exists {
					return fmt.Errorf("第 %d 条流量转发引用了不存在的防护规则 %d", index+1, protectionID)
				}
				if ProtectionRuleHasAuth(protectionRule) {
					return fmt.Errorf("第 %d 条流量转发不能引用认证规则 %d", index+1, protectionID)
				}
			}
		}
		for _, endpoint := range expandRuleEndpoints(*rule) {
			key := protocolPort{protocol: endpoint.Protocol, port: endpoint.LocalPort}
			if previous, exists := usedPorts[key]; exists {
				return fmt.Errorf("流量转发 %q 与流量转发 %q 使用了相同的 local_port %d（协议 %s）", rule.Name, previous, endpoint.LocalPort, strings.ToUpper(endpoint.Protocol))
			}
			if endpoint.Protocol == protocolTCP && endpoint.LocalPort == config.AdminPort {
				return fmt.Errorf("流量转发 %q 的本地端口 %d 与 admin_port 不能相同", rule.Name, endpoint.LocalPort)
			}
			usedPorts[key] = rule.Name
		}
	}
	return nil
}

func normalizeAndValidateRule(rule *Rule) error {
	rule.Name = strings.TrimSpace(rule.Name)
	legacyLocalPort := rule.LocalPort
	legacyTarget := strings.TrimSpace(rule.Target)
	if len(rule.Mappings) == 0 {
		if legacyLocalPort == 0 && legacyTarget == "" {
			return errors.New("mappings 至少需要一个端口映射")
		}
		if err := validatePort(legacyLocalPort); err != nil {
			return fmt.Errorf("local_port 无效: %w", err)
		}
		host, port, err := parseTargetAddress(legacyTarget)
		if err != nil {
			return fmt.Errorf("target 无效: %w", err)
		}
		rule.Mappings = []RuleMapping{{
			Protocol:   protocolTCP,
			LocalPort:  legacyLocalPort,
			TargetHost: host,
			TargetPort: port,
		}}
	} else if legacyLocalPort != 0 || legacyTarget != "" {
		return errors.New("mappings 不能与旧版 local_port/target 同时设置")
	}
	rule.LocalPort = 0
	rule.Target = ""

	usedLocalPorts := make(map[protocolPort]struct{})
	for index := range rule.Mappings {
		mapping := &rule.Mappings[index]
		protocol, err := normalizeProtocol(mapping.Protocol)
		if err != nil {
			return fmt.Errorf("第 %d 个映射 protocol 无效: %w", index+1, err)
		}
		mapping.Protocol = protocol
		if err := validatePort(mapping.LocalPort); err != nil {
			return fmt.Errorf("第 %d 个映射 local_port 无效: %w", index+1, err)
		}
		localEnd := mapping.LocalPortEnd
		if localEnd == 0 {
			localEnd = mapping.LocalPort
		}
		if err := validatePort(localEnd); err != nil {
			return fmt.Errorf("第 %d 个映射 local_port_end 无效: %w", index+1, err)
		}
		if localEnd < mapping.LocalPort {
			return fmt.Errorf("第 %d 个映射 local_port_end 不能小于 local_port", index+1)
		}
		localCount := localEnd - mapping.LocalPort + 1
		if localCount > maxMappingRangeSize {
			return fmt.Errorf("第 %d 个映射端口范围不能超过 %d 个端口", index+1, maxMappingRangeSize)
		}
		host, err := normalizeTargetHost(mapping.TargetHost)
		if err != nil {
			return fmt.Errorf("第 %d 个映射 target_host 无效: %w", index+1, err)
		}
		mapping.TargetHost = host
		if err := validatePort(mapping.TargetPort); err != nil {
			return fmt.Errorf("第 %d 个映射 target_port 无效: %w", index+1, err)
		}
		targetEnd := mapping.TargetPortEnd
		if targetEnd == 0 {
			targetEnd = mapping.TargetPort
		}
		if err := validatePort(targetEnd); err != nil {
			return fmt.Errorf("第 %d 个映射 target_port_end 无效: %w", index+1, err)
		}
		if targetEnd < mapping.TargetPort {
			return fmt.Errorf("第 %d 个映射 target_port_end 不能小于 target_port", index+1)
		}
		targetCount := targetEnd - mapping.TargetPort + 1
		if localCount != targetCount {
			return fmt.Errorf("第 %d 个映射的本地端口范围与目标端口范围数量必须一致", index+1)
		}
		for _, protocol := range mappingProtocols(mapping.Protocol) {
			for port := mapping.LocalPort; port <= localEnd; port++ {
				key := protocolPort{protocol: protocol, port: port}
				if _, duplicate := usedLocalPorts[key]; duplicate {
					return fmt.Errorf("第 %d 个映射在 %s 协议下的本地端口 %d 重复", index+1, strings.ToUpper(protocol), port)
				}
				usedLocalPorts[key] = struct{}{}
			}
		}
	}

	if rule.Name == "" {
		first := rule.Mappings[0]
		end := first.LocalPortEnd
		if len(rule.Mappings) == 1 && end > first.LocalPort {
			rule.Name = fmt.Sprintf("rule-%d-%d", first.LocalPort, end)
		} else {
			rule.Name = fmt.Sprintf("rule-%d", first.LocalPort)
		}
	}
	if len(rule.ProtectionRuleIDs) > 0 {
		seen := make(map[int]struct{}, len(rule.ProtectionRuleIDs))
		for _, id := range rule.ProtectionRuleIDs {
			if id < BuiltinBlacklistRuleID {
				return fmt.Errorf("protection_rule_ids 包含无效 ID %d", id)
			}
			if _, duplicate := seen[id]; duplicate {
				return fmt.Errorf("protection_rule_ids 不能重复引用防护规则 %d", id)
			}
			seen[id] = struct{}{}
		}
	}
	return nil
}

// NormalizeRule 规范化并校验单条流量转发。
func NormalizeRule(rule Rule) (Rule, error) {
	if err := normalizeAndValidateRule(&rule); err != nil {
		return Rule{}, err
	}
	return rule, nil
}

// RuleUsesPort 判断流量转发映射是否包含指定 TCP 本地端口。
func RuleUsesPort(rule Rule, port int) bool {
	return RuleUsesProtocolPort(rule, protocolTCP, port)
}

// RuleUsesProtocolPort 判断流量转发映射是否包含指定协议和本地端口。
func RuleUsesProtocolPort(rule Rule, protocol string, port int) bool {
	targetProtocol, err := normalizeProtocol(protocol)
	if err != nil || targetProtocol == protocolAll {
		return false
	}
	if len(rule.Mappings) == 0 {
		return targetProtocol == protocolTCP && rule.LocalPort == port
	}
	for _, mapping := range rule.Mappings {
		if !mappingUsesProtocol(mapping.Protocol, targetProtocol) {
			continue
		}
		end := mapping.LocalPortEnd
		if end == 0 {
			end = mapping.LocalPort
		}
		if port >= mapping.LocalPort && port <= end {
			return true
		}
	}
	return false
}

func parseTargetAddress(address string) (string, int, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return "", 0, errors.New("应为 host:port 格式，IPv6 地址需使用方括号")
	}
	value, err := strconv.Atoi(port)
	if err != nil || value < 1 || value > 65535 {
		return "", 0, errors.New("端口必须是 1 到 65535 之间的数字")
	}
	normalizedHost, err := normalizeTargetHost(host)
	if err != nil {
		return "", 0, err
	}
	return normalizedHost, value, nil
}

// ParseTargetAddress 解析旧版 host:port 目标地址。
func ParseTargetAddress(address string) (string, int, error) {
	return parseTargetAddress(address)
}

func normalizeTargetHost(value string) (string, error) {
	host := strings.TrimSpace(value)
	if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	}
	if host == "" {
		return "", errors.New("目标主机不能为空")
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	if strings.ContainsAny(host, " \t\r\n/:[]") {
		return "", errors.New("目标地址不要包含端口、路径、空格或方括号")
	}
	return host, nil
}

func expandRuleEndpoints(rule Rule) []ruleEndpoint {
	endpoints := make([]ruleEndpoint, 0, len(rule.Mappings))
	for _, mapping := range rule.Mappings {
		protocol, err := normalizeProtocol(mapping.Protocol)
		if err != nil {
			continue
		}
		localEnd := mapping.LocalPortEnd
		if localEnd == 0 {
			localEnd = mapping.LocalPort
		}
		targetEnd := mapping.TargetPortEnd
		if targetEnd == 0 {
			targetEnd = mapping.TargetPort
		}
		if localEnd < mapping.LocalPort || targetEnd < mapping.TargetPort ||
			localEnd-mapping.LocalPort != targetEnd-mapping.TargetPort {
			continue
		}
		for offset := 0; offset <= localEnd-mapping.LocalPort; offset++ {
			for _, endpointProtocol := range mappingProtocols(protocol) {
				endpoints = append(endpoints, ruleEndpoint{
					Protocol:   endpointProtocol,
					LocalPort:  mapping.LocalPort + offset,
					TargetHost: mapping.TargetHost,
					TargetPort: mapping.TargetPort + offset,
				})
			}
		}
	}
	return endpoints
}

func (mapping RuleMapping) targetAddress() string {
	return net.JoinHostPort(mapping.TargetHost, strconv.Itoa(mapping.TargetPort))
}

func normalizeProtocol(value string) (string, error) {
	protocol := strings.ToLower(strings.TrimSpace(value))
	if protocol == "" {
		return protocolTCP, nil
	}
	switch protocol {
	case protocolTCP, protocolUDP, protocolAll:
		return protocol, nil
	default:
		return "", errors.New("必须是 tcp、udp 或 all")
	}
}

func mappingProtocols(protocol string) []string {
	if protocol == protocolAll {
		return []string{protocolTCP, protocolUDP}
	}
	if protocol == protocolUDP {
		return []string{protocolUDP}
	}
	return []string{protocolTCP}
}

func mappingUsesProtocol(mappingProtocol string, targetProtocol string) bool {
	protocol, err := normalizeProtocol(mappingProtocol)
	if err != nil {
		protocol = protocolTCP
	}
	if protocol == protocolAll {
		return targetProtocol == protocolTCP || targetProtocol == protocolUDP
	}
	return protocol == targetProtocol
}

func validatePort(port int) error {
	if port < 1 || port > 65535 {
		return errors.New("端口必须是 1 到 65535 之间的数字")
	}
	return nil
}

func listenAddress(port int) string {
	return net.JoinHostPort(publicListenHost, strconv.Itoa(port))
}

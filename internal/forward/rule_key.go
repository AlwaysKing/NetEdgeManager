package forward

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
)

const (
	forwardRuleKeyPrefix      = "forward:"
	reverseProxyRuleKeyPrefix = "reverse_proxy:"
)

// NewRuleUID 生成规则使用的不可变随机标识。
func NewRuleUID() string {
	buffer := make([]byte, 16)
	if _, err := rand.Read(buffer); err != nil {
		return ""
	}
	return hex.EncodeToString(buffer)
}

// EnsureRuleUID 确保规则拥有稳定标识。
func EnsureRuleUID(uid string) string {
	uid = strings.TrimSpace(uid)
	if uid != "" {
		return uid
	}
	return NewRuleUID()
}

// AssignRuleUIDs 为缺少标识的流量转发规则补齐并持久化标识。
func AssignRuleUIDs(rules []Rule) bool {
	changed := false
	for index := range rules {
		if strings.TrimSpace(rules[index].UID) != "" {
			continue
		}
		rules[index].UID = EnsureRuleUID("")
		changed = true
	}
	return changed
}

// ForwardRuleKey 返回流量转发规则的统计键。
func ForwardRuleKey(uid string) string {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return ""
	}
	return forwardRuleKeyPrefix + uid
}

// ReverseProxyRuleKey 返回反向代理规则的统计键。
func ReverseProxyRuleKey(uid string) string {
	uid = strings.TrimSpace(uid)
	if uid == "" {
		return ""
	}
	return reverseProxyRuleKeyPrefix + uid
}

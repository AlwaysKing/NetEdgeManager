package dnsprovider

import (
	"fmt"
	"strings"
)

const (
	Cloudflare   = "cloudflare"
	AliDNS       = "alidns"
	TencentCloud = "tencentcloud"
	DNSPod       = "dnspod"
	GoDaddy      = "godaddy"
	HuaweiCloud  = "huaweicloud"
	ACMEDNS      = "acmedns"
)

// Field 描述 DNS 服务商需要填写的凭据字段。
type Field struct {
	Key         string `json:"key"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder,omitempty"`
	Required    bool   `json:"required"`
	Secret      bool   `json:"secret,omitempty"`
}

// Option 描述一个 DNS 服务商及其凭据字段。
type Option struct {
	ID     string  `json:"id"`
	Name   string  `json:"name"`
	Fields []Field `json:"fields"`
}

var options = []Option{
	{
		ID:   Cloudflare,
		Name: "Cloudflare",
		Fields: []Field{
			{Key: "api_token", Label: "API Token", Placeholder: "需要 Zone.DNS 编辑权限", Required: true, Secret: true},
			{Key: "zone_token", Label: "Zone Token", Placeholder: "可选，用于读取 Zone 信息", Secret: true},
		},
	},
	{
		ID:   AliDNS,
		Name: "阿里云 DNS",
		Fields: []Field{
			{Key: "access_key_id", Label: "AccessKey ID", Required: true},
			{Key: "access_key_secret", Label: "AccessKey Secret", Required: true, Secret: true},
		},
	},
	{
		ID:   TencentCloud,
		Name: "腾讯云 DNSPod",
		Fields: []Field{
			{Key: "secret_id", Label: "SecretId", Required: true},
			{Key: "secret_key", Label: "SecretKey", Required: true, Secret: true},
		},
	},
	{
		ID:   DNSPod,
		Name: "DNSPod",
		Fields: []Field{
			{Key: "auth_token", Label: "API Token", Placeholder: "格式通常为 ID,Token", Required: true, Secret: true},
		},
	},
	{
		ID:   GoDaddy,
		Name: "GoDaddy",
		Fields: []Field{
			{Key: "api_key", Label: "API Key", Required: true},
			{Key: "api_secret", Label: "API Secret", Required: true, Secret: true},
		},
	},
	{
		ID:   HuaweiCloud,
		Name: "华为云 DNS",
		Fields: []Field{
			{Key: "access_key_id", Label: "Access Key ID", Required: true},
			{Key: "secret_access_key", Label: "Secret Access Key", Required: true, Secret: true},
			{Key: "region", Label: "Region", Placeholder: "例如 cn-south-1", Required: true},
		},
	},
	{
		ID:   ACMEDNS,
		Name: "ACME-DNS",
		Fields: []Field{
			{Key: "api_url", Label: "API URL", Placeholder: "https://auth.acme-dns.io 或 http://acmedns-server/", Required: true},
			{Key: "username", Label: "Username", Required: true},
			{Key: "password", Label: "Password", Required: true, Secret: true},
			{Key: "fulldomain", Label: "Full Domain", Placeholder: "例如 xxx.auth.acme-dns.io", Required: true},
			{Key: "subdomain", Label: "Subdomain", Required: true},
		},
	},
}

func cloneOptions(source []Option) []Option {
	result := make([]Option, len(source))
	for index := range source {
		result[index] = source[index]
		result[index].Fields = append([]Field(nil), source[index].Fields...)
	}
	return result
}

// Options 返回证书 DNS-01 支持的全部服务商。
func Options() []Option {
	return cloneOptions(options)
}

// DDNSOptions 返回 DDNS 支持的服务商，不包含仅用于 ACME 挑战的 ACME-DNS。
func DDNSOptions() []Option {
	result := make([]Option, 0, len(options))
	for _, option := range options {
		if option.ID == ACMEDNS {
			continue
		}
		result = append(result, option)
	}
	return cloneOptions(result)
}

// Find 查找服务商定义。
func Find(id string) (Option, bool) {
	for _, option := range options {
		if option.ID == id {
			return option, true
		}
	}
	return Option{}, false
}

// FindDDNS 查找 DDNS 支持的服务商定义。
func FindDDNS(id string) (Option, bool) {
	option, ok := Find(id)
	if !ok || option.ID == ACMEDNS {
		return Option{}, false
	}
	return option, true
}

// Validate 校验服务商类型及必填凭据。
func Validate(id string, config map[string]string) error {
	option, ok := Find(id)
	if !ok {
		return fmt.Errorf("请选择有效的 DNS 服务商")
	}
	return validateOption(option, config)
}

// ValidateDDNS 校验 DDNS 服务商类型及必填凭据。
func ValidateDDNS(id string, config map[string]string) error {
	option, ok := FindDDNS(id)
	if !ok {
		return fmt.Errorf("请选择有效的 DNS 服务商")
	}
	return validateOption(option, config)
}

func validateOption(option Option, config map[string]string) error {
	for _, field := range option.Fields {
		if !field.Required {
			continue
		}
		if strings.TrimSpace(config[field.Key]) == "" {
			return fmt.Errorf("DNS 服务商 %s 缺少 %s", option.Name, field.Label)
		}
	}
	return nil
}

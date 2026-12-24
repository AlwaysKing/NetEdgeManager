package certmanager

import (
	"net/url"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns/acmedns"
	"github.com/go-acme/lego/v4/providers/dns/alidns"
	"github.com/go-acme/lego/v4/providers/dns/cloudflare"
	"github.com/go-acme/lego/v4/providers/dns/dnspod"
	"github.com/go-acme/lego/v4/providers/dns/godaddy"
	"github.com/go-acme/lego/v4/providers/dns/huaweicloud"
	"github.com/go-acme/lego/v4/providers/dns/tencentcloud"

	"netedgemanager/internal/dnsprovider"
)

const (
	DNSProviderCloudflare   = dnsprovider.Cloudflare
	DNSProviderAliDNS       = dnsprovider.AliDNS
	DNSProviderTencentCloud = dnsprovider.TencentCloud
	DNSProviderDNSPod       = dnsprovider.DNSPod
	DNSProviderGoDaddy      = dnsprovider.GoDaddy
	DNSProviderHuaweiCloud  = dnsprovider.HuaweiCloud
	DNSProviderACMEDNS      = dnsprovider.ACMEDNS
)

const (
	dnsPropagationTimeout = 10 * time.Minute
	dnsPollingInterval    = 10 * time.Second
)

type acmeDNSAccount struct {
	Username   string `json:"username"`
	Password   string `json:"password"`
	FullDomain string `json:"fulldomain"`
	SubDomain  string `json:"subdomain"`
}

func DNSProviders() []DNSProviderOption {
	return dnsprovider.Options()
}

func validateDNSConfig(provider string, config map[string]string) error {
	if err := dnsprovider.Validate(provider, config); err != nil {
		return validationError(err.Error())
	}
	return nil
}

func buildDNSProvider(provider string, config map[string]string, acmednsStoragePath string) (challenge.Provider, error) {
	if err := validateDNSConfig(provider, config); err != nil {
		return nil, err
	}
	value := func(key string) string {
		return strings.TrimSpace(config[key])
	}

	switch provider {
	case DNSProviderCloudflare:
		dnsConfig := cloudflare.NewDefaultConfig()
		dnsConfig.AuthToken = value("api_token")
		dnsConfig.ZoneToken = value("zone_token")
		dnsConfig.PropagationTimeout = dnsPropagationTimeout
		dnsConfig.PollingInterval = dnsPollingInterval
		return cloudflare.NewDNSProviderConfig(dnsConfig)
	case DNSProviderAliDNS:
		dnsConfig := alidns.NewDefaultConfig()
		dnsConfig.APIKey = value("access_key_id")
		dnsConfig.SecretKey = value("access_key_secret")
		dnsConfig.PropagationTimeout = dnsPropagationTimeout
		dnsConfig.PollingInterval = dnsPollingInterval
		return alidns.NewDNSProviderConfig(dnsConfig)
	case DNSProviderTencentCloud:
		dnsConfig := tencentcloud.NewDefaultConfig()
		dnsConfig.SecretID = value("secret_id")
		dnsConfig.SecretKey = value("secret_key")
		dnsConfig.PropagationTimeout = dnsPropagationTimeout
		dnsConfig.PollingInterval = dnsPollingInterval
		return tencentcloud.NewDNSProviderConfig(dnsConfig)
	case DNSProviderDNSPod:
		dnsConfig := dnspod.NewDefaultConfig()
		dnsConfig.LoginToken = value("auth_token")
		dnsConfig.PropagationTimeout = dnsPropagationTimeout
		dnsConfig.PollingInterval = dnsPollingInterval
		return dnspod.NewDNSProviderConfig(dnsConfig)
	case DNSProviderGoDaddy:
		dnsConfig := godaddy.NewDefaultConfig()
		dnsConfig.APIKey = value("api_key")
		dnsConfig.APISecret = value("api_secret")
		dnsConfig.PropagationTimeout = dnsPropagationTimeout
		dnsConfig.PollingInterval = dnsPollingInterval
		return godaddy.NewDNSProviderConfig(dnsConfig)
	case DNSProviderHuaweiCloud:
		dnsConfig := huaweicloud.NewDefaultConfig()
		dnsConfig.AccessKeyID = value("access_key_id")
		dnsConfig.SecretAccessKey = value("secret_access_key")
		dnsConfig.Region = value("region")
		dnsConfig.PropagationTimeout = dnsPropagationTimeout
		dnsConfig.PollingInterval = dnsPollingInterval
		return huaweicloud.NewDNSProviderConfig(dnsConfig)
	case DNSProviderACMEDNS:
		if strings.TrimSpace(acmednsStoragePath) == "" {
			return nil, validationError("acme-dns 缺少账户存储文件")
		}
		dnsConfig := acmedns.NewDefaultConfig()
		dnsConfig.APIBase = value("api_url")
		dnsConfig.StoragePath = acmednsStoragePath
		return acmedns.NewDNSProviderConfig(dnsConfig)
	default:
		return nil, validationError("不支持的 DNS 服务商")
	}
}

func validateACMEDNSConfig(domains []string, config map[string]string) error {
	apiURL := strings.TrimSpace(config["api_url"])
	parsed, err := url.Parse(apiURL)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return validationError("acme-dns API URL 无效")
	}
	config["api_url"] = apiURL
	for _, key := range []string{"username", "password", "subdomain"} {
		config[key] = strings.TrimSpace(config[key])
	}
	fullDomain := normalizeDomainName(config["fulldomain"])
	if fullDomain == "" {
		return validationError("acme-dns fulldomain 不能为空")
	}
	if _, err := normalizeDomain(fullDomain); err != nil {
		return validationError("acme-dns fulldomain 无效")
	}
	config["fulldomain"] = fullDomain
	if len(domains) == 0 {
		return validationError("至少需要填写一个域名")
	}
	baseDomain := acmeDNSBaseDomain(domains[0])
	for _, domain := range domains[1:] {
		if acmeDNSBaseDomain(domain) != baseDomain {
			return validationError("acme-dns 一个账户只能用于同一验证域名，多个独立域名请拆分证书")
		}
	}
	return nil
}

func acmeDNSBaseDomain(domain string) string {
	domain = normalizeDomainName(domain)
	domain = strings.TrimPrefix(domain, "_acme-challenge.")
	return strings.TrimPrefix(domain, "*.")
}

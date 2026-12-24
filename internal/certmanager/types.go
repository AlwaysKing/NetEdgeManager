package certmanager

import (
	"errors"
	"time"

	"netedgemanager/internal/dnsprovider"
)

const (
	EnvironmentProduction = "production"
	EnvironmentStaging    = "staging"

	ChallengeAuto      = "auto"
	ChallengeHTTP01    = "http-01"
	ChallengeTLSALPN01 = "tls-alpn-01"
	ChallengeDNS01     = "dns-01"

	StatusPending  = "pending"
	StatusIssuing  = "issuing"
	StatusValid    = "valid"
	StatusExpiring = "expiring"
	StatusExpired  = "expired"
	StatusError    = "error"
)

var (
	ErrNotFound             = errors.New("证书不存在")
	ErrAlreadyRunning       = errors.New("证书正在申请中")
	ErrCertificateNotIssued = errors.New("证书尚未签发")
)

// ValidationError 描述用户提交的证书配置错误。
type ValidationError struct {
	Message string
}

func (err *ValidationError) Error() string {
	return err.Message
}

func validationError(message string) error {
	return &ValidationError{Message: message}
}

// Certificate 描述一张由 NetEdgeManager 管理的多域名证书。
type Certificate struct {
	ID             int               `json:"id"`
	Name           string            `json:"name"`
	Domains        []string          `json:"domains"`
	Email          string            `json:"email"`
	Environment    string            `json:"environment"`
	Challenge      string            `json:"challenge"`
	DNSProvider    string            `json:"dns_provider,omitempty"`
	DNSConfig      map[string]string `json:"dns_config,omitempty"`
	DDNSProviderID int               `json:"ddns_provider_id,omitempty"`
	CreatedAt      time.Time         `json:"created_at"`
	UpdatedAt      time.Time         `json:"updated_at"`
}

// CertificateInput 描述创建证书时提交的字段。
type CertificateInput struct {
	Name           string            `json:"name"`
	Domains        []string          `json:"domains"`
	Email          string            `json:"email"`
	Environment    string            `json:"environment"`
	Challenge      string            `json:"challenge"`
	DNSProvider    string            `json:"dns_provider"`
	DNSConfig      map[string]string `json:"dns_config"`
	DDNSProviderID int               `json:"ddns_provider_id"`
}

// CertificatePatch 描述修改证书时提交的字段。
type CertificatePatch struct {
	Name           *string           `json:"name"`
	Domains        *[]string         `json:"domains"`
	Email          *string           `json:"email"`
	Environment    *string           `json:"environment"`
	Challenge      *string           `json:"challenge"`
	DNSProvider    *string           `json:"dns_provider"`
	DNSConfig      map[string]string `json:"dns_config"`
	DDNSProviderID *int              `json:"ddns_provider_id"`
}

// Empty 返回本次修改是否没有任何字段。
func (patch CertificatePatch) Empty() bool {
	return patch.Name == nil && patch.Domains == nil && patch.Email == nil && patch.Environment == nil &&
		patch.Challenge == nil && patch.DNSProvider == nil && patch.DNSConfig == nil && patch.DDNSProviderID == nil
}

// CertificateView 描述管理页面展示的证书信息。
type CertificateView struct {
	ID               int        `json:"id"`
	Name             string     `json:"name"`
	Domains          []string   `json:"domains"`
	Email            string     `json:"email"`
	Environment      string     `json:"environment"`
	Challenge        string     `json:"challenge"`
	DNSProvider      string     `json:"dns_provider,omitempty"`
	DNSConfigured    bool       `json:"dns_configured"`
	DDNSProviderID   int        `json:"ddns_provider_id,omitempty"`
	DDNSProviderName string     `json:"ddns_provider_name,omitempty"`
	Status           string     `json:"status"`
	StatusMessage    string     `json:"status_message,omitempty"`
	NotBefore        *time.Time `json:"not_before,omitempty"`
	NotAfter         *time.Time `json:"not_after,omitempty"`
	DaysRemaining    *int       `json:"days_remaining,omitempty"`
	AutoRenew        bool       `json:"auto_renew"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// DNSProviderSource 提供 DDNS 模块中可供证书引用的供应商凭据。
type DNSProviderSource interface {
	CertificateDNSProvider(id int) (name string, providerType string, config map[string]string, ok bool)
}

// DNSProviderOption 描述 DNS-01 可选服务商及其凭据字段。
type DNSProviderOption = dnsprovider.Option

// DNSProviderField 描述 DNS 服务商需要填写的凭据字段。
type DNSProviderField = dnsprovider.Field

type runtimeStatus struct {
	Status    string
	Message   string
	UpdatedAt time.Time
}

type certificateInfo struct {
	NotBefore time.Time
	NotAfter  time.Time
	DNSNames  []string
}

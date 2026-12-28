package reverseproxy

import (
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"time"

	"netedgemanager/internal/forward"
)

const (
	ProtocolHTTP  = "http"
	ProtocolHTTPS = "https"

	StatusDisabled = "disabled"
	StatusStopped  = "stopped"
	StatusRunning  = "running"
	StatusError    = "error"

	SubdomainRoot     = "@"
	SubdomainWildcard = "*"
)

var (
	ErrNotFound     = errors.New("反向代理站点不存在")
	ErrRuleNotFound = errors.New("反向代理子域名规则不存在")
)

// ValidationError 描述反向代理配置错误。
type ValidationError struct {
	Message string
}

func (err *ValidationError) Error() string {
	return err.Message
}

func validationError(message string) error {
	return &ValidationError{Message: message}
}

// PortConflictError 描述站点监听端口冲突。
type PortConflictError struct {
	Message string
}

func (err *PortConflictError) Error() string {
	return err.Message
}

func portConflictError(message string) error {
	return &PortConflictError{Message: message}
}

// CertificateProvider 提供站点 HTTPS 监听需要的证书能力。
type CertificateProvider interface {
	CertificateCoversDomain(id int, domain string) bool
	GetTLSCertificate(id int) (*tls.Certificate, error)
}

// ProtectionProvider 提供防护规则校验和 HTTP 请求检查能力。
type ProtectionProvider interface {
	ValidateProtectionRuleIDs(ids []int) error
	ValidateReverseProxyProtectionRuleIDs(ids []int) error
	AuthorizeReverseProxy(ids []int, clientIP net.IP, scope string) (bool, bool, int, string, forward.ProtectionAuthConfig, string)
}

// AccessAuthProvider 提供反向代理访问 Token 校验和临时认证页面。
type AccessAuthProvider interface {
	ValidRequest(request *http.Request) bool
	StripRequestCredentials(request *http.Request)
	CreateChallenge(port int, protocol string, host string, originalURL string, authRuleID int, authRuleName string, authConfig forward.ProtectionAuthConfig) (string, error)
	ServeChallenge(writer http.ResponseWriter, request *http.Request, port int, protocol string) (int, string, string, bool)
}

// RecordProvider 记录反向代理 HTTP 请求的处理结果。
type RecordProvider interface {
	AddRecord(record forward.ForwardRecord) uint64
}

// Listener 描述站点独占的监听端口及协议。
type Listener struct {
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
}

// DomainBinding 描述站点支持的域名及其 HTTPS 证书。
type DomainBinding struct {
	Domain        string `json:"domain"`
	CertificateID int    `json:"certificate_id,omitempty"`
}

// CustomHeader 描述一条自定义请求头或响应头。
type CustomHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Site 描述一个 HTTP 反向代理站点。
type Site struct {
	ID                  int             `json:"id"`
	Name                string          `json:"name"`
	Disabled            bool            `json:"disabled"`
	Listeners           []Listener      `json:"listeners"`
	Domains             []DomainBinding `json:"domains"`
	ProtectionRuleIDs   []int           `json:"protection_rule_ids,omitempty"`
	RedirectHTTPToHTTPS bool            `json:"redirect_http_to_https"`
	NotFoundPageEnabled bool            `json:"not_found_page_enabled"`
	CreatedAt           time.Time       `json:"created_at"`
	UpdatedAt           time.Time       `json:"updated_at"`
}

// SiteInput 描述创建站点时提交的字段。
type SiteInput struct {
	Name                string          `json:"name"`
	Disabled            bool            `json:"disabled"`
	Listeners           []Listener      `json:"listeners"`
	Domains             []DomainBinding `json:"domains"`
	ProtectionRuleIDs   []int           `json:"protection_rule_ids,omitempty"`
	RedirectHTTPToHTTPS bool            `json:"redirect_http_to_https"`
	NotFoundPageEnabled bool            `json:"not_found_page_enabled"`
}

// SitePatch 描述修改站点时提交的字段。
type SitePatch struct {
	Name                *string          `json:"name"`
	Disabled            *bool            `json:"disabled"`
	Listeners           *[]Listener      `json:"listeners"`
	Domains             *[]DomainBinding `json:"domains"`
	ProtectionRuleIDs   *[]int           `json:"protection_rule_ids"`
	RedirectHTTPToHTTPS *bool            `json:"redirect_http_to_https"`
	NotFoundPageEnabled *bool            `json:"not_found_page_enabled"`
}

// Empty 返回本次修改是否没有任何字段。
func (patch SitePatch) Empty() bool {
	return patch.Name == nil &&
		patch.Disabled == nil &&
		patch.Listeners == nil &&
		patch.Domains == nil &&
		patch.ProtectionRuleIDs == nil &&
		patch.RedirectHTTPToHTTPS == nil &&
		patch.NotFoundPageEnabled == nil
}

// SiteView 描述管理页面展示的站点信息。
type SiteView struct {
	Site
	RuleCount        int            `json:"rule_count"`
	DomainRuleCounts map[string]int `json:"domain_rule_counts"`
	Status           string         `json:"status"`
	StatusMessage    string         `json:"status_message,omitempty"`
}

// ProxyRule 描述站点下的一条子域名转发规则。
type ProxyRule struct {
	ID                    int            `json:"id"`
	UID                   string         `json:"uid,omitempty"`
	SiteID                int            `json:"site_id"`
	Subdomain             string         `json:"subdomain"`
	Domains               []string       `json:"domains"`
	Upstream              string         `json:"upstream"`
	Disabled              bool           `json:"disabled"`
	RewriteHost           bool           `json:"rewrite_host,omitempty"`
	XForwarded            *bool          `json:"x_forwarded,omitempty"`
	InsecureSkipVerify    bool           `json:"insecure_skip_verify,omitempty"`
	UpstreamHTTP2         bool           `json:"upstream_http2,omitempty"`
	DNSSync               bool           `json:"dns_sync,omitempty"`
	CustomRequestHeaders  []CustomHeader `json:"custom_request_headers,omitempty"`
	CustomResponseHeaders []CustomHeader `json:"custom_response_headers,omitempty"`
	ProtectionRuleIDs     []int          `json:"protection_rule_ids,omitempty"`
	CreatedAt             time.Time      `json:"created_at"`
	UpdatedAt             time.Time      `json:"updated_at"`
}

// RuleInput 描述创建子域名规则时提交的字段。
type RuleInput struct {
	Subdomain             string         `json:"subdomain"`
	Domains               []string       `json:"domains"`
	Upstream              string         `json:"upstream"`
	Disabled              bool           `json:"disabled"`
	RewriteHost           bool           `json:"rewrite_host,omitempty"`
	XForwarded            *bool          `json:"x_forwarded,omitempty"`
	InsecureSkipVerify    bool           `json:"insecure_skip_verify,omitempty"`
	UpstreamHTTP2         bool           `json:"upstream_http2,omitempty"`
	DNSSync               bool           `json:"dns_sync,omitempty"`
	CustomRequestHeaders  []CustomHeader `json:"custom_request_headers,omitempty"`
	CustomResponseHeaders []CustomHeader `json:"custom_response_headers,omitempty"`
	ProtectionRuleIDs     []int          `json:"protection_rule_ids,omitempty"`
}

// RulePatch 描述修改子域名规则时提交的字段。
type RulePatch struct {
	Subdomain             *string         `json:"subdomain"`
	Domains               *[]string       `json:"domains"`
	Upstream              *string         `json:"upstream"`
	Disabled              *bool           `json:"disabled"`
	RewriteHost           *bool           `json:"rewrite_host"`
	XForwarded            *bool           `json:"x_forwarded"`
	InsecureSkipVerify    *bool           `json:"insecure_skip_verify"`
	UpstreamHTTP2         *bool           `json:"upstream_http2"`
	DNSSync               *bool           `json:"dns_sync"`
	CustomRequestHeaders  *[]CustomHeader `json:"custom_request_headers"`
	CustomResponseHeaders *[]CustomHeader `json:"custom_response_headers"`
	ProtectionRuleIDs     *[]int          `json:"protection_rule_ids"`
}

// Empty 返回本次修改是否没有任何字段。
func (patch RulePatch) Empty() bool {
	return patch.Subdomain == nil &&
		patch.Domains == nil &&
		patch.Upstream == nil &&
		patch.Disabled == nil &&
		patch.RewriteHost == nil &&
		patch.XForwarded == nil &&
		patch.InsecureSkipVerify == nil &&
		patch.UpstreamHTTP2 == nil &&
		patch.DNSSync == nil &&
		patch.CustomRequestHeaders == nil &&
		patch.CustomResponseHeaders == nil &&
		patch.ProtectionRuleIDs == nil
}

// RuleView 描述管理页面展示的子域名规则及运行状态。
type RuleView struct {
	ProxyRule
	Status         string `json:"status"`
	StatusMessage  string `json:"status_message,omitempty"`
	DNSSyncWarning string `json:"dns_sync_warning,omitempty"`
}

// EffectiveHosts 返回规则在所有作用域名下生成的完整主机名。
func (rule ProxyRule) EffectiveHosts() []string {
	return ruleEffectiveHosts(rule)
}

type siteRuntime struct {
	status  string
	message string
}

type siteRouteTable struct {
	exactRoutes    map[string]*siteRoute
	wildcardRoutes []*siteRoute
	siteFallbacks  []siteDomainRoute
}

type siteRoute struct {
	site              Site
	hostPattern       string
	certificateID     int
	rule              ProxyRule
	protectionRuleIDs []int
	protectionScope   string
	proxy             *httputil.ReverseProxy
}

type siteDomainRoute struct {
	domain        string
	certificateID int
	site          Site
}

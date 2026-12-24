package ddns

import (
	"errors"
	"strconv"
	"time"
)

const (
	RecordTypeA     = "A"
	RecordTypeAAAA  = "AAAA"
	RecordTypeCNAME = "CNAME"
	RecordTypeTXT   = "TXT"
	RecordTypeMX    = "MX"
	RecordTypeNS    = "NS"
	RecordTypeSRV   = "SRV"
	RecordTypeCAA   = "CAA"
)

var (
	ErrProviderNotFound = errors.New("DDNS 供应商不存在")
	ErrDomainNotFound   = errors.New("DDNS 域名不存在")
	ErrRecordNotFound   = errors.New("DDNS 记录不存在")
)

// ValidationError 描述 DDNS 配置错误。
type ValidationError struct {
	Message string
}

func (err *ValidationError) Error() string {
	return err.Message
}

func validationError(message string) error {
	return &ValidationError{Message: message}
}

// Provider 描述一个独立保存凭据的 DDNS 供应商。
type Provider struct {
	ID        int               `json:"id"`
	Name      string            `json:"name"`
	Type      string            `json:"type"`
	Config    map[string]string `json:"config,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ProviderInput 描述创建 DDNS 供应商时提交的字段。
type ProviderInput struct {
	Name   string            `json:"name"`
	Type   string            `json:"type"`
	Config map[string]string `json:"config"`
}

// ProviderPatch 描述修改 DDNS 供应商时提交的字段。
type ProviderPatch struct {
	Name   *string           `json:"name"`
	Type   *string           `json:"type"`
	Config map[string]string `json:"config"`
}

// Empty 返回本次修改是否没有任何字段。
func (patch ProviderPatch) Empty() bool {
	return patch.Name == nil && patch.Type == nil && patch.Config == nil
}

// ProviderView 描述管理页面展示的供应商及其域名，凭据不回显。
type ProviderView struct {
	ID         int       `json:"id"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	TypeName   string    `json:"type_name"`
	Configured bool      `json:"configured"`
	Domains    []Domain  `json:"domains"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// Domain 描述供应商账号下同步到的托管域名。
type Domain struct {
	ID         int       `json:"id"`
	ProviderID int       `json:"provider_id"`
	ZoneID     string    `json:"zone_id"`
	Name       string    `json:"name"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// DynamicState 描述动态解析记录的最近同步状态。
type DynamicState struct {
	LastIP        string     `json:"last_ip,omitempty"`
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
}

// Record 描述域名下的一条 DNS 解析记录。
type Record struct {
	ID           string        `json:"id"`
	DomainID     int           `json:"domain_id"`
	Name         string        `json:"name"`
	Type         string        `json:"type"`
	Value        string        `json:"value"`
	TTL          int           `json:"ttl"`
	Priority     int           `json:"priority,omitempty"`
	Weight       int           `json:"weight,omitempty"`
	Port         int           `json:"port,omitempty"`
	Flags        int           `json:"flags,omitempty"`
	Tag          string        `json:"tag,omitempty"`
	Dynamic      bool          `json:"dynamic"`
	DynamicState *DynamicState `json:"dynamic_state,omitempty"`
}

// RecordInput 描述创建或更新 DNS 解析记录时提交的字段。
type RecordInput struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
	Weight   int    `json:"weight"`
	Port     int    `json:"port"`
	Flags    int    `json:"flags"`
	Tag      string `json:"tag"`
	Dynamic  bool   `json:"dynamic"`
}

// PublicIP 描述本机当前探测到的公网地址。
type PublicIP struct {
	IPv4 string `json:"ipv4"`
	IPv6 string `json:"ipv6"`
}

type dynamicTask struct {
	ID            int        `json:"id"`
	ProviderID    int        `json:"provider_id"`
	DomainID      int        `json:"domain_id"`
	RecordID      string     `json:"record_id"`
	RecordName    string     `json:"record_name"`
	RecordType    string     `json:"record_type"`
	TTL           int        `json:"ttl"`
	LastIP        string     `json:"last_ip,omitempty"`
	LastSyncedAt  *time.Time `json:"last_synced_at,omitempty"`
	LastCheckedAt *time.Time `json:"last_checked_at,omitempty"`
	LastError     string     `json:"last_error,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func taskKey(domainID int, recordID string) string {
	return strconv.Itoa(domainID) + ":" + recordID
}

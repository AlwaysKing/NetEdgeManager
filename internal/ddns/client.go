package ddns

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"

	"netedgemanager/internal/dnsprovider"
)

const defaultRecordTTL = 600

type Zone struct {
	ID   string
	Name string
}

type providerRecord struct {
	ID       string
	Name     string
	Type     string
	Value    string
	TTL      int
	Priority int
	Weight   int
	Port     int
	Flags    int
	Tag      string
}

type providerClient interface {
	ListZones(ctx context.Context) ([]Zone, error)
	ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error)
	CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error)
	UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error)
	DeleteRecord(ctx context.Context, zone Zone, recordID string) error
}

func buildProviderClient(provider Provider) (providerClient, error) {
	if err := dnsprovider.ValidateDDNS(provider.Type, provider.Config); err != nil {
		return nil, validationError(err.Error())
	}
	value := func(key string) string {
		return strings.TrimSpace(provider.Config[key])
	}

	switch provider.Type {
	case dnsprovider.Cloudflare:
		return newCloudflareClient(value("api_token"), value("zone_token"))
	case dnsprovider.AliDNS:
		return newAliDNSClient(value("access_key_id"), value("access_key_secret"))
	case dnsprovider.TencentCloud:
		return newTencentCloudClient(value("secret_id"), value("secret_key"))
	case dnsprovider.DNSPod:
		return newDNSPodClient(value("auth_token"))
	case dnsprovider.GoDaddy:
		return newGoDaddyClient(value("api_key"), value("api_secret"))
	case dnsprovider.HuaweiCloud:
		return newHuaweiCloudClient(value("access_key_id"), value("secret_access_key"), value("region"))
	default:
		return nil, validationError("不支持的 DNS 服务商")
	}
}

var supportedRecordTypes = map[string]struct{}{
	RecordTypeA:     {},
	RecordTypeAAAA:  {},
	RecordTypeCNAME: {},
	RecordTypeTXT:   {},
	RecordTypeMX:    {},
	RecordTypeNS:    {},
	RecordTypeSRV:   {},
	RecordTypeCAA:   {},
}

func normalizeRecordType(value string) (string, error) {
	recordType := strings.ToUpper(strings.TrimSpace(value))
	if _, ok := supportedRecordTypes[recordType]; !ok {
		return "", validationError("不支持的记录类型")
	}
	return recordType, nil
}

func normalizeRecordName(zoneName, name string) (string, error) {
	zoneName = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(zoneName)), ".")
	name = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
	if name == "" || name == "@" || name == zoneName {
		return "@", nil
	}
	suffix := "." + zoneName
	if strings.HasSuffix(name, suffix) {
		name = strings.TrimSuffix(name, suffix)
	}
	if name == "" {
		return "@", nil
	}
	if strings.ContainsAny(name, " \t\r\n/\\") {
		return "", validationError("主机记录格式无效")
	}
	return name, nil
}

func recordFQDN(zoneName, name string) string {
	if name == "" || name == "@" {
		return zoneName
	}
	return name + "." + zoneName
}

func normalizeRecordTTL(ttl int) int {
	if ttl <= 0 {
		return defaultRecordTTL
	}
	return ttl
}

func normalizeRecordInput(zoneName string, input RecordInput) (RecordInput, error) {
	recordType, err := normalizeRecordType(input.Type)
	if err != nil {
		return RecordInput{}, err
	}
	name, err := normalizeRecordName(zoneName, input.Name)
	if err != nil {
		return RecordInput{}, err
	}

	input.Type = recordType
	input.Name = name
	input.Value = strings.TrimSpace(input.Value)
	input.TTL = normalizeRecordTTL(input.TTL)
	input.Tag = strings.TrimSpace(input.Tag)

	switch recordType {
	case RecordTypeA:
		if input.Dynamic && input.Value == "" {
			break
		}
		ip := net.ParseIP(input.Value)
		if ip == nil || ip.To4() == nil {
			return RecordInput{}, validationError("A 记录需要填写有效的 IPv4 地址")
		}
	case RecordTypeAAAA:
		if input.Dynamic && input.Value == "" {
			break
		}
		ip := net.ParseIP(input.Value)
		if ip == nil || ip.To4() != nil {
			return RecordInput{}, validationError("AAAA 记录需要填写有效的 IPv6 地址")
		}
	case RecordTypeCNAME, RecordTypeNS, RecordTypeTXT:
		if input.Value == "" {
			return RecordInput{}, validationError("记录值不能为空")
		}
	case RecordTypeMX:
		if input.Value == "" {
			return RecordInput{}, validationError("MX 记录需要填写目标主机")
		}
		if input.Priority < 0 || input.Priority > 65535 {
			return RecordInput{}, validationError("MX 优先级需要在 0-65535 之间")
		}
	case RecordTypeSRV:
		if input.Value == "" {
			return RecordInput{}, validationError("SRV 记录需要填写目标主机")
		}
		if input.Port < 1 || input.Port > 65535 {
			return RecordInput{}, validationError("SRV 端口需要在 1-65535 之间")
		}
		if input.Priority < 0 || input.Weight < 0 {
			return RecordInput{}, validationError("SRV 优先级和权重不能为负数")
		}
	case RecordTypeCAA:
		if input.Tag == "" || input.Value == "" {
			return RecordInput{}, validationError("CAA 记录需要填写标签和值")
		}
		if input.Flags < 0 || input.Flags > 255 {
			return RecordInput{}, validationError("CAA 标志需要在 0-255 之间")
		}
	}

	if input.Dynamic && recordType != RecordTypeA && recordType != RecordTypeAAAA {
		return RecordInput{}, validationError("只有 A/AAAA 记录支持动态解析")
	}
	return input, nil
}

func formatSRVValue(input RecordInput) string {
	return fmt.Sprintf("%d %d %d %s", input.Priority, input.Weight, input.Port, input.Value)
}

func parseSRVValue(value string) (priority int, weight int, port int, target string) {
	fields := strings.Fields(value)
	if len(fields) < 4 {
		return 0, 0, 0, value
	}
	priority, _ = strconv.Atoi(fields[0])
	weight, _ = strconv.Atoi(fields[1])
	port, _ = strconv.Atoi(fields[2])
	return priority, weight, port, strings.Join(fields[3:], " ")
}

func formatCAAValue(input RecordInput) string {
	return fmt.Sprintf("%d %s %q", input.Flags, input.Tag, input.Value)
}

func parseCAAValue(value string) (flags int, tag string, target string) {
	fields := strings.Fields(value)
	if len(fields) < 3 {
		return 0, "", value
	}
	flags, _ = strconv.Atoi(fields[0])
	tag = fields[1]
	target = strings.Trim(strings.Join(fields[2:], " "), `"`)
	return flags, tag, target
}

func splitRecordValues(value string) []string {
	lines := strings.Split(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	values := make([]string, 0, len(lines))
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line != "" {
			values = append(values, line)
		}
	}
	return values
}

func joinRecordValues(values []string) string {
	return strings.Join(values, "\n")
}

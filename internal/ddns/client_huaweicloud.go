package ddns

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	hwauthbasic "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	hwconfig "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/config"
	hwdns "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2"
	hwmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/model"
	hwregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/region"
)

const huaweiPageSize = int32(500)

type huaweiCloudClient struct {
	client *hwdns.DnsClient
}

func newHuaweiCloudClient(accessKeyID, secretAccessKey, regionName string) (*huaweiCloudClient, error) {
	auth, err := hwauthbasic.NewCredentialsBuilder().
		WithAk(accessKeyID).
		WithSk(secretAccessKey).
		SafeBuild()
	if err != nil {
		return nil, fmt.Errorf("初始化华为云 DNS 凭据失败: %w", err)
	}
	region, err := hwregion.SafeValueOf(regionName)
	if err != nil {
		return nil, fmt.Errorf("华为云 DNS 区域无效: %w", err)
	}
	client, err := hwdns.DnsClientBuilder().
		WithHttpConfig(hwconfig.DefaultHttpConfig().WithTimeout(30 * time.Second)).
		WithRegion(region).
		WithCredential(auth).
		SafeBuild()
	if err != nil {
		return nil, fmt.Errorf("初始化华为云 DNS 客户端失败: %w", err)
	}
	return &huaweiCloudClient{client: hwdns.NewDnsClient(client)}, nil
}

func (client *huaweiCloudClient) ListZones(ctx context.Context) ([]Zone, error) {
	result := make([]Zone, 0)
	for {
		request := &hwmodel.ListPublicZonesRequest{
			Limit:  int32Pointer(huaweiPageSize),
			Offset: int32Pointer(int32(len(result))),
		}
		response, err := client.client.ListPublicZones(request)
		if err != nil {
			return nil, fmt.Errorf("获取华为云 DNS 域名失败: %w", err)
		}
		if response.Zones == nil {
			break
		}
		zones := *response.Zones
		for _, zone := range zones {
			name := strings.TrimSuffix(stringPointerValue(zone.Name), ".")
			result = append(result, Zone{ID: stringPointerValue(zone.Id), Name: name})
		}
		if len(zones) < int(huaweiPageSize) {
			break
		}
	}
	return result, nil
}

func (client *huaweiCloudClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	result := make([]providerRecord, 0)
	for {
		request := &hwmodel.ListRecordSetsByZoneRequest{
			ZoneId: zone.ID,
			Limit:  int32Pointer(huaweiPageSize),
			Offset: int32Pointer(int32(len(result))),
		}
		response, err := client.client.ListRecordSetsByZone(request)
		if err != nil {
			return nil, fmt.Errorf("获取华为云 DNS 解析记录失败: %w", err)
		}
		if response.Recordsets == nil {
			break
		}
		recordsets := *response.Recordsets
		for _, recordset := range recordsets {
			result = append(result, huaweiRecord(zone, recordset))
		}
		if len(recordsets) < int(huaweiPageSize) {
			break
		}
	}
	return result, nil
}

func (client *huaweiCloudClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	request := &hwmodel.CreateRecordSetRequest{
		ZoneId: zone.ID,
		Body: &hwmodel.CreateRecordSetRequestBody{
			Name:    recordFQDN(zone.Name, input.Name) + ".",
			Type:    input.Type,
			Ttl:     int32Pointer(int32(input.TTL)),
			Records: huaweiRecordValues(input),
		},
	}
	response, err := client.client.CreateRecordSet(request)
	if err != nil {
		return providerRecord{}, fmt.Errorf("创建华为云 DNS 解析记录失败: %w", err)
	}
	return providerRecord{
		ID:       stringPointerValue(response.Id),
		Name:     input.Name,
		Type:     input.Type,
		Value:    input.Value,
		TTL:      input.TTL,
		Priority: input.Priority,
		Weight:   input.Weight,
		Port:     input.Port,
		Flags:    input.Flags,
		Tag:      input.Tag,
	}, nil
}

func (client *huaweiCloudClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	values := huaweiRecordValues(input)
	request := &hwmodel.UpdateRecordSetRequest{
		ZoneId:      zone.ID,
		RecordsetId: recordID,
		Body: &hwmodel.UpdateRecordSetReq{
			Name:    stringPointer(recordFQDN(zone.Name, input.Name) + "."),
			Type:    stringPointer(input.Type),
			Ttl:     int32Pointer(int32(input.TTL)),
			Records: &values,
		},
	}
	if _, err := client.client.UpdateRecordSet(request); err != nil {
		return providerRecord{}, fmt.Errorf("更新华为云 DNS 解析记录失败: %w", err)
	}
	return providerRecord{
		ID:       recordID,
		Name:     input.Name,
		Type:     input.Type,
		Value:    input.Value,
		TTL:      input.TTL,
		Priority: input.Priority,
		Weight:   input.Weight,
		Port:     input.Port,
		Flags:    input.Flags,
		Tag:      input.Tag,
	}, nil
}

func (client *huaweiCloudClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	request := &hwmodel.DeleteRecordSetRequest{
		ZoneId:      zone.ID,
		RecordsetId: recordID,
	}
	if _, err := client.client.DeleteRecordSet(request); err != nil {
		return fmt.Errorf("删除华为云 DNS 解析记录失败: %w", err)
	}
	return nil
}

func huaweiRecord(zone Zone, recordset hwmodel.ListRecordSets) providerRecord {
	name, err := normalizeRecordName(zone.Name, strings.TrimSuffix(stringPointerValue(recordset.Name), "."))
	if err != nil {
		name = stringPointerValue(recordset.Name)
	}
	values := stringSlicePointerValue(recordset.Records)
	result := providerRecord{
		ID:   stringPointerValue(recordset.Id),
		Name: name,
		Type: stringPointerValue(recordset.Type),
		TTL:  int(int32PointerValue(recordset.Ttl)),
	}
	switch result.Type {
	case RecordTypeTXT:
		unquoted := make([]string, 0, len(values))
		for _, value := range values {
			parsed, err := strconv.Unquote(value)
			if err != nil {
				parsed = value
			}
			unquoted = append(unquoted, parsed)
		}
		result.Value = joinRecordValues(unquoted)
	case RecordTypeMX:
		result.Value = joinRecordValues(values)
		if len(values) > 0 {
			fields := strings.Fields(values[0])
			if len(fields) >= 2 {
				result.Priority, _ = strconv.Atoi(fields[0])
				result.Value = strings.TrimSuffix(strings.Join(fields[1:], " "), ".")
			}
		}
	case RecordTypeSRV:
		result.Value = joinRecordValues(values)
		if len(values) > 0 {
			result.Priority, result.Weight, result.Port, result.Value = parseSRVValue(values[0])
			result.Value = strings.TrimSuffix(result.Value, ".")
		}
	case RecordTypeCAA:
		result.Value = joinRecordValues(values)
		if len(values) > 0 {
			result.Flags, result.Tag, result.Value = parseCAAValue(values[0])
		}
	default:
		result.Value = joinRecordValues(values)
	}
	return result
}

func huaweiRecordValues(input RecordInput) []string {
	switch input.Type {
	case RecordTypeTXT:
		lines := splitRecordValues(input.Value)
		quoted := make([]string, 0, len(lines))
		for _, line := range lines {
			quoted = append(quoted, strconv.Quote(line))
		}
		return quoted
	case RecordTypeMX:
		return []string{fmt.Sprintf("%d %s.", input.Priority, strings.TrimSuffix(input.Value, "."))}
	case RecordTypeSRV:
		return []string{fmt.Sprintf("%d %d %d %s.", input.Priority, input.Weight, input.Port, strings.TrimSuffix(input.Value, "."))}
	case RecordTypeCAA:
		return []string{formatCAAValue(input)}
	case RecordTypeCNAME, RecordTypeNS:
		return []string{strings.TrimSuffix(input.Value, ".") + "."}
	default:
		return []string{input.Value}
	}
}

func stringPointer(value string) *string {
	return &value
}

func int32Pointer(value int32) *int32 {
	return &value
}

func int32PointerValue(value *int32) int32 {
	if value == nil {
		return 0
	}
	return *value
}

func stringSlicePointerValue(value *[]string) []string {
	if value == nil {
		return nil
	}
	return *value
}

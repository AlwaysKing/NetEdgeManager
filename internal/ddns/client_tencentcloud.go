package ddns

import (
	"context"
	"fmt"
	"strconv"

	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"
	dnspod "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/dnspod/v20210323"
)

type tencentCloudClient struct {
	client *dnspod.Client
}

func newTencentCloudClient(secretID, secretKey string) (*tencentCloudClient, error) {
	credential := common.NewCredential(secretID, secretKey)
	clientProfile := profile.NewClientProfile()
	clientProfile.HttpProfile.Endpoint = "dnspod.tencentcloudapi.com"
	client, err := dnspod.NewClient(credential, "", clientProfile)
	if err != nil {
		return nil, fmt.Errorf("初始化腾讯云 DNSPod 客户端失败: %w", err)
	}
	return &tencentCloudClient{client: client}, nil
}

func (client *tencentCloudClient) ListZones(ctx context.Context) ([]Zone, error) {
	result := make([]Zone, 0)
	for {
		request := dnspod.NewDescribeDomainListRequest()
		request.Offset = common.Int64Ptr(int64(len(result)))
		request.Limit = common.Int64Ptr(3000)
		response, err := client.client.DescribeDomainList(request)
		if err != nil {
			return nil, fmt.Errorf("获取腾讯云 DNSPod 域名失败: %w", err)
		}
		if response.Response == nil {
			break
		}
		for _, domain := range response.Response.DomainList {
			if domain == nil {
				continue
			}
			zone := Zone{Name: stringPointerValue(domain.Name)}
			if domain.DomainId != nil {
				zone.ID = strconv.FormatUint(*domain.DomainId, 10)
			}
			result = append(result, zone)
		}
		if len(response.Response.DomainList) == 0 {
			break
		}
		if response.Response.DomainCountInfo != nil &&
			response.Response.DomainCountInfo.AllTotal != nil &&
			uint64(len(result)) >= *response.Response.DomainCountInfo.AllTotal {
			break
		}
	}
	return result, nil
}

func (client *tencentCloudClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	result := make([]providerRecord, 0)
	domainID, _ := strconv.ParseUint(zone.ID, 10, 64)
	for {
		request := dnspod.NewDescribeRecordListRequest()
		request.Domain = common.StringPtr(zone.Name)
		if domainID > 0 {
			request.DomainId = common.Uint64Ptr(domainID)
		}
		request.Offset = common.Uint64Ptr(uint64(len(result)))
		request.Limit = common.Uint64Ptr(3000)
		response, err := client.client.DescribeRecordList(request)
		if err != nil {
			return nil, fmt.Errorf("获取腾讯云 DNSPod 解析记录失败: %w", err)
		}
		if response.Response == nil {
			break
		}
		for _, record := range response.Response.RecordList {
			if record == nil {
				continue
			}
			result = append(result, tencentCloudRecord(record))
		}
		if len(response.Response.RecordList) == 0 {
			break
		}
		if response.Response.RecordCountInfo != nil &&
			response.Response.RecordCountInfo.TotalCount != nil &&
			uint64(len(result)) >= *response.Response.RecordCountInfo.TotalCount {
			break
		}
	}
	return result, nil
}

func (client *tencentCloudClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	request := dnspod.NewCreateRecordRequest()
	domainID, _ := strconv.ParseUint(zone.ID, 10, 64)
	request.Domain = common.StringPtr(zone.Name)
	if domainID > 0 {
		request.DomainId = common.Uint64Ptr(domainID)
	}
	request.SubDomain = common.StringPtr(input.Name)
	request.RecordType = common.StringPtr(input.Type)
	request.RecordLine = common.StringPtr("默认")
	request.Value = common.StringPtr(tencentCloudValue(input))
	request.TTL = common.Uint64Ptr(uint64(input.TTL))
	if input.Type == RecordTypeMX {
		request.MX = common.Uint64Ptr(uint64(input.Priority))
	}
	response, err := client.client.CreateRecord(request)
	if err != nil {
		return providerRecord{}, fmt.Errorf("创建腾讯云 DNSPod 解析记录失败: %w", err)
	}
	recordID := ""
	if response.Response != nil && response.Response.RecordId != nil {
		recordID = strconv.FormatUint(*response.Response.RecordId, 10)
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

func (client *tencentCloudClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	request := dnspod.NewModifyRecordRequest()
	id, _ := strconv.ParseUint(recordID, 10, 64)
	request.RecordId = common.Uint64Ptr(id)
	domainID, _ := strconv.ParseUint(zone.ID, 10, 64)
	request.Domain = common.StringPtr(zone.Name)
	if domainID > 0 {
		request.DomainId = common.Uint64Ptr(domainID)
	}
	request.SubDomain = common.StringPtr(input.Name)
	request.RecordType = common.StringPtr(input.Type)
	request.RecordLine = common.StringPtr("默认")
	request.Value = common.StringPtr(tencentCloudValue(input))
	request.TTL = common.Uint64Ptr(uint64(input.TTL))
	if input.Type == RecordTypeMX {
		request.MX = common.Uint64Ptr(uint64(input.Priority))
	}
	if _, err := client.client.ModifyRecord(request); err != nil {
		return providerRecord{}, fmt.Errorf("更新腾讯云 DNSPod 解析记录失败: %w", err)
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

func (client *tencentCloudClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	request := dnspod.NewDeleteRecordRequest()
	id, _ := strconv.ParseUint(recordID, 10, 64)
	request.RecordId = common.Uint64Ptr(id)
	domainID, _ := strconv.ParseUint(zone.ID, 10, 64)
	request.Domain = common.StringPtr(zone.Name)
	if domainID > 0 {
		request.DomainId = common.Uint64Ptr(domainID)
	}
	if _, err := client.client.DeleteRecord(request); err != nil {
		return fmt.Errorf("删除腾讯云 DNSPod 解析记录失败: %w", err)
	}
	return nil
}

func tencentCloudValue(input RecordInput) string {
	switch input.Type {
	case RecordTypeSRV:
		return formatSRVValue(input)
	case RecordTypeCAA:
		return formatCAAValue(input)
	default:
		return input.Value
	}
}

func tencentCloudRecord(record *dnspod.RecordListItem) providerRecord {
	result := providerRecord{
		Name:  stringPointerValue(record.Name),
		Type:  stringPointerValue(record.Type),
		Value: stringPointerValue(record.Value),
	}
	if record.RecordId != nil {
		result.ID = strconv.FormatUint(*record.RecordId, 10)
	}
	if record.TTL != nil {
		result.TTL = int(*record.TTL)
	}
	if record.MX != nil {
		result.Priority = int(*record.MX)
	}
	switch result.Type {
	case RecordTypeSRV:
		result.Priority, result.Weight, result.Port, result.Value = parseSRVValue(result.Value)
	case RecordTypeCAA:
		result.Flags, result.Tag, result.Value = parseCAAValue(result.Value)
	}
	return result
}

func stringPointerValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

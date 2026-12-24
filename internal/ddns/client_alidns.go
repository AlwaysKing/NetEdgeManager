package ddns

import (
	"context"
	"fmt"
	"time"

	"github.com/aliyun/alibaba-cloud-sdk-go/sdk"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/auth/credentials"
	"github.com/aliyun/alibaba-cloud-sdk-go/sdk/requests"
	"github.com/aliyun/alibaba-cloud-sdk-go/services/alidns"
)

type aliDNSClient struct {
	client *alidns.Client
}

func newAliDNSClient(accessKeyID, accessKeySecret string) (*aliDNSClient, error) {
	config := sdk.NewConfig().WithTimeout(30 * time.Second)
	credential := credentials.NewAccessKeyCredential(accessKeyID, accessKeySecret)
	client, err := alidns.NewClientWithOptions("cn-hangzhou", config, credential)
	if err != nil {
		return nil, fmt.Errorf("初始化阿里云 DNS 客户端失败: %w", err)
	}
	return &aliDNSClient{client: client}, nil
}

func (client *aliDNSClient) ListZones(ctx context.Context) ([]Zone, error) {
	result := make([]Zone, 0)
	for page := 1; ; page++ {
		request := alidns.CreateDescribeDomainsRequest()
		request.PageNumber = requests.NewInteger(page)
		request.PageSize = requests.NewInteger(100)
		response, err := client.client.DescribeDomains(request)
		if err != nil {
			return nil, fmt.Errorf("获取阿里云 DNS 域名失败: %w", err)
		}
		for _, domain := range response.Domains.Domain {
			result = append(result, Zone{ID: domain.DomainId, Name: domain.DomainName})
		}
		if int64(len(result)) >= response.TotalCount || len(response.Domains.Domain) == 0 {
			break
		}
	}
	return result, nil
}

func (client *aliDNSClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	result := make([]providerRecord, 0)
	for page := 1; ; page++ {
		request := alidns.CreateDescribeDomainRecordsRequest()
		request.DomainName = zone.Name
		request.PageNumber = requests.NewInteger(page)
		request.PageSize = requests.NewInteger(500)
		response, err := client.client.DescribeDomainRecords(request)
		if err != nil {
			return nil, fmt.Errorf("获取阿里云 DNS 解析记录失败: %w", err)
		}
		for _, record := range response.DomainRecords.Record {
			result = append(result, aliDNSRecord(record))
		}
		if int64(len(result)) >= response.TotalCount || len(response.DomainRecords.Record) == 0 {
			break
		}
	}
	return result, nil
}

func (client *aliDNSClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	request := alidns.CreateAddDomainRecordRequest()
	request.DomainName = zone.Name
	request.RR = input.Name
	request.Type = input.Type
	request.Value = aliDNSValue(input)
	request.TTL = requests.NewInteger(input.TTL)
	if input.Type == RecordTypeMX {
		request.Priority = requests.NewInteger(input.Priority)
	}
	response, err := client.client.AddDomainRecord(request)
	if err != nil {
		return providerRecord{}, fmt.Errorf("创建阿里云 DNS 解析记录失败: %w", err)
	}
	return providerRecord{
		ID:       response.RecordId,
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

func (client *aliDNSClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	request := alidns.CreateUpdateDomainRecordRequest()
	request.RecordId = recordID
	request.RR = input.Name
	request.Type = input.Type
	request.Value = aliDNSValue(input)
	request.TTL = requests.NewInteger(input.TTL)
	if input.Type == RecordTypeMX {
		request.Priority = requests.NewInteger(input.Priority)
	}
	if _, err := client.client.UpdateDomainRecord(request); err != nil {
		return providerRecord{}, fmt.Errorf("更新阿里云 DNS 解析记录失败: %w", err)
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

func (client *aliDNSClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	request := alidns.CreateDeleteDomainRecordRequest()
	request.RecordId = recordID
	if _, err := client.client.DeleteDomainRecord(request); err != nil {
		return fmt.Errorf("删除阿里云 DNS 解析记录失败: %w", err)
	}
	return nil
}

func aliDNSValue(input RecordInput) string {
	switch input.Type {
	case RecordTypeSRV:
		return formatSRVValue(input)
	case RecordTypeCAA:
		return formatCAAValue(input)
	default:
		return input.Value
	}
}

func aliDNSRecord(record alidns.Record) providerRecord {
	result := providerRecord{
		ID:       record.RecordId,
		Name:     record.RR,
		Type:     record.Type,
		Value:    record.Value,
		TTL:      int(record.TTL),
		Priority: int(record.Priority),
	}
	switch record.Type {
	case RecordTypeSRV:
		result.Priority, result.Weight, result.Port, result.Value = parseSRVValue(record.Value)
	case RecordTypeCAA:
		result.Flags, result.Tag, result.Value = parseCAAValue(record.Value)
	}
	return result
}

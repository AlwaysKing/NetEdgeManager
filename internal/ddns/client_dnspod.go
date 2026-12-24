package ddns

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/nrdcg/dnspod-go"
)

type dnspodClient struct {
	client *dnspod.Client
}

func newDNSPodClient(authToken string) (*dnspodClient, error) {
	params := dnspod.CommonParams{LoginToken: authToken, Format: "json"}
	client := dnspod.NewClient(params)
	client.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	return &dnspodClient{client: client}, nil
}

func (client *dnspodClient) ListZones(ctx context.Context) ([]Zone, error) {
	domains, _, err := client.client.Domains.List()
	if err != nil {
		return nil, fmt.Errorf("获取 DNSPod 域名失败: %w", err)
	}
	result := make([]Zone, 0, len(domains))
	for _, domain := range domains {
		result = append(result, Zone{ID: domain.ID.String(), Name: domain.Name})
	}
	return result, nil
}

func (client *dnspodClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	records, _, err := client.client.Records.List(zone.ID, "")
	if err != nil {
		return nil, fmt.Errorf("获取 DNSPod 解析记录失败: %w", err)
	}
	result := make([]providerRecord, 0, len(records))
	for _, record := range records {
		result = append(result, dnspodRecord(record))
	}
	return result, nil
}

func (client *dnspodClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	record, _, err := client.client.Records.Create(zone.ID, dnspodRecordInput(input))
	if err != nil {
		return providerRecord{}, fmt.Errorf("创建 DNSPod 解析记录失败: %w", err)
	}
	converted := dnspodRecord(record)
	if converted.Name == "" {
		converted.Name = input.Name
	}
	return converted, nil
}

func (client *dnspodClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	record, _, err := client.client.Records.Update(zone.ID, recordID, dnspodRecordInput(input))
	if err != nil {
		return providerRecord{}, fmt.Errorf("更新 DNSPod 解析记录失败: %w", err)
	}
	converted := dnspodRecord(record)
	if converted.ID == "" {
		converted.ID = recordID
	}
	return converted, nil
}

func (client *dnspodClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	if _, err := client.client.Records.Delete(zone.ID, recordID); err != nil {
		return fmt.Errorf("删除 DNSPod 解析记录失败: %w", err)
	}
	return nil
}

func dnspodRecordInput(input RecordInput) dnspod.Record {
	record := dnspod.Record{
		Name:  input.Name,
		Type:  input.Type,
		Line:  "默认",
		Value: input.Value,
		TTL:   strconv.Itoa(input.TTL),
	}
	switch input.Type {
	case RecordTypeMX:
		record.MX = strconv.Itoa(input.Priority)
	case RecordTypeSRV:
		record.Value = formatSRVValue(input)
	case RecordTypeCAA:
		record.Value = formatCAAValue(input)
	}
	return record
}

func dnspodRecord(record dnspod.Record) providerRecord {
	ttl, _ := strconv.Atoi(record.TTL)
	result := providerRecord{
		ID:    record.ID,
		Name:  record.Name,
		Type:  record.Type,
		Value: record.Value,
		TTL:   ttl,
	}
	if record.MX != "" {
		result.Priority, _ = strconv.Atoi(record.MX)
	}
	switch record.Type {
	case RecordTypeSRV:
		result.Priority, result.Weight, result.Port, result.Value = parseSRVValue(record.Value)
	case RecordTypeCAA:
		result.Flags, result.Tag, result.Value = parseCAAValue(record.Value)
	}
	return result
}

package ddns

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/cloudflare/cloudflare-go"
)

type cloudflareClient struct {
	edit *cloudflare.API
	read *cloudflare.API
}

func newCloudflareClient(apiToken, zoneToken string) (*cloudflareClient, error) {
	httpClient := &http.Client{Timeout: 30 * time.Second}
	edit, err := cloudflare.NewWithAPIToken(apiToken, cloudflare.HTTPClient(httpClient))
	if err != nil {
		return nil, fmt.Errorf("初始化 Cloudflare 客户端失败: %w", err)
	}
	read := edit
	if zoneToken != "" && zoneToken != apiToken {
		read, err = cloudflare.NewWithAPIToken(zoneToken, cloudflare.HTTPClient(httpClient))
		if err != nil {
			return nil, fmt.Errorf("初始化 Cloudflare Zone 客户端失败: %w", err)
		}
	}
	return &cloudflareClient{edit: edit, read: read}, nil
}

func (client *cloudflareClient) ListZones(ctx context.Context) ([]Zone, error) {
	zones, err := client.read.ListZones(ctx)
	if err != nil {
		return nil, fmt.Errorf("获取 Cloudflare 域名失败: %w", err)
	}
	result := make([]Zone, 0, len(zones))
	for _, zone := range zones {
		result = append(result, Zone{ID: zone.ID, Name: zone.Name})
	}
	return result, nil
}

func (client *cloudflareClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	result := make([]providerRecord, 0)
	params := cloudflare.ListDNSRecordsParams{
		ResultInfo: cloudflare.ResultInfo{Page: 1, PerPage: 100},
	}
	for {
		records, info, err := client.edit.ListDNSRecords(ctx, cloudflare.ZoneIdentifier(zone.ID), params)
		if err != nil {
			return nil, fmt.Errorf("获取 Cloudflare 解析记录失败: %w", err)
		}
		for _, record := range records {
			result = append(result, cloudflareRecord(zone, record))
		}
		if info == nil || params.Page >= info.TotalPages {
			break
		}
		params.Page++
	}
	return result, nil
}

func (client *cloudflareClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	params := cloudflareCreateParams(zone, input)
	record, err := client.edit.CreateDNSRecord(ctx, cloudflare.ZoneIdentifier(zone.ID), params)
	if err != nil {
		return providerRecord{}, fmt.Errorf("创建 Cloudflare 解析记录失败: %w", err)
	}
	return cloudflareRecord(zone, record), nil
}

func (client *cloudflareClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	params := cloudflareUpdateParams(zone, recordID, input)
	record, err := client.edit.UpdateDNSRecord(ctx, cloudflare.ZoneIdentifier(zone.ID), params)
	if err != nil {
		return providerRecord{}, fmt.Errorf("更新 Cloudflare 解析记录失败: %w", err)
	}
	return cloudflareRecord(zone, record), nil
}

func (client *cloudflareClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	if err := client.edit.DeleteDNSRecord(ctx, cloudflare.ZoneIdentifier(zone.ID), recordID); err != nil {
		return fmt.Errorf("删除 Cloudflare 解析记录失败: %w", err)
	}
	return nil
}

func cloudflareCreateParams(zone Zone, input RecordInput) cloudflare.CreateDNSRecordParams {
	params := cloudflare.CreateDNSRecordParams{
		Type: input.Type,
		Name: recordFQDN(zone.Name, input.Name),
		TTL:  input.TTL,
	}
	switch input.Type {
	case RecordTypeSRV:
		params.Data = map[string]interface{}{
			"priority": input.Priority,
			"weight":   input.Weight,
			"port":     input.Port,
			"target":   input.Value,
		}
	case RecordTypeCAA:
		params.Data = map[string]interface{}{
			"flags": input.Flags,
			"tag":   input.Tag,
			"value": input.Value,
		}
	default:
		params.Content = input.Value
		if input.Type == RecordTypeMX {
			params.Priority = uint16Pointer(input.Priority)
		}
	}
	return params
}

func cloudflareUpdateParams(zone Zone, recordID string, input RecordInput) cloudflare.UpdateDNSRecordParams {
	params := cloudflare.UpdateDNSRecordParams{
		ID:   recordID,
		Type: input.Type,
		Name: recordFQDN(zone.Name, input.Name),
		TTL:  input.TTL,
	}
	switch input.Type {
	case RecordTypeSRV:
		params.Data = map[string]interface{}{
			"priority": input.Priority,
			"weight":   input.Weight,
			"port":     input.Port,
			"target":   input.Value,
		}
	case RecordTypeCAA:
		params.Data = map[string]interface{}{
			"flags": input.Flags,
			"tag":   input.Tag,
			"value": input.Value,
		}
	default:
		params.Content = input.Value
		if input.Type == RecordTypeMX {
			params.Priority = uint16Pointer(input.Priority)
		}
	}
	return params
}

func cloudflareRecord(zone Zone, record cloudflare.DNSRecord) providerRecord {
	name, err := normalizeRecordName(zone.Name, record.Name)
	if err != nil {
		name = record.Name
	}
	result := providerRecord{
		ID:    record.ID,
		Name:  name,
		Type:  record.Type,
		Value: record.Content,
		TTL:   record.TTL,
	}
	if record.Priority != nil {
		result.Priority = int(*record.Priority)
	}
	data, ok := record.Data.(map[string]interface{})
	if !ok {
		return result
	}
	switch record.Type {
	case RecordTypeSRV:
		result.Priority = intValue(data["priority"])
		result.Weight = intValue(data["weight"])
		result.Port = intValue(data["port"])
		if target, ok := data["target"].(string); ok {
			result.Value = target
		}
	case RecordTypeCAA:
		result.Flags = intValue(data["flags"])
		if tag, ok := data["tag"].(string); ok {
			result.Tag = tag
		}
		if value, ok := data["value"].(string); ok {
			result.Value = value
		}
	}
	return result
}

func intValue(value interface{}) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	case int64:
		return int(typed)
	default:
		return 0
	}
}

func uint16Pointer(value int) *uint16 {
	converted := uint16(value)
	return &converted
}

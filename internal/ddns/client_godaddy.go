package ddns

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const goDaddyBaseURL = "https://api.godaddy.com"

type goDaddyClient struct {
	apiKey     string
	apiSecret  string
	httpClient *http.Client
}

type goDaddyRecord struct {
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"`
	Data     string `json:"data"`
	TTL      int    `json:"ttl,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Service  string `json:"service,omitempty"`
	Weight   int    `json:"weight,omitempty"`
}

type goDaddyDomain struct {
	Domain string `json:"domain"`
}

func newGoDaddyClient(apiKey, apiSecret string) (*goDaddyClient, error) {
	return &goDaddyClient{
		apiKey:     apiKey,
		apiSecret:  apiSecret,
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (client *goDaddyClient) ListZones(ctx context.Context) ([]Zone, error) {
	result := make([]Zone, 0)
	marker := ""
	for {
		endpoint := goDaddyBaseURL + "/v1/domains?limit=1000"
		if marker != "" {
			endpoint += "&marker=" + url.QueryEscape(marker)
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, fmt.Errorf("创建 GoDaddy 域名请求失败: %w", err)
		}
		response, err := client.do(request)
		if err != nil {
			return nil, fmt.Errorf("获取 GoDaddy 域名失败: %w", err)
		}
		var domains []goDaddyDomain
		if err := json.Unmarshal(response.body, &domains); err != nil {
			return nil, fmt.Errorf("解析 GoDaddy 域名失败: %w", err)
		}
		for _, domain := range domains {
			if strings.TrimSpace(domain.Domain) != "" {
				result = append(result, Zone{ID: domain.Domain, Name: domain.Domain})
			}
		}
		nextMarker := response.header.Get("X-Next-Marker")
		if nextMarker == "" || nextMarker == marker || len(domains) == 0 {
			break
		}
		marker = nextMarker
	}
	return result, nil
}

func (client *goDaddyClient) ListRecords(ctx context.Context, zone Zone) ([]providerRecord, error) {
	endpoint := fmt.Sprintf("%s/v1/domains/%s/records", goDaddyBaseURL, url.PathEscape(zone.Name))
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("创建 GoDaddy 解析记录请求失败: %w", err)
	}
	response, err := client.do(request)
	if err != nil {
		return nil, fmt.Errorf("获取 GoDaddy 解析记录失败: %w", err)
	}
	var rawRecords []goDaddyRecord
	if err := json.Unmarshal(response.body, &rawRecords); err != nil {
		return nil, fmt.Errorf("解析 GoDaddy 解析记录失败: %w", err)
	}

	grouped := make(map[string]*providerRecord)
	order := make([]string, 0)
	for _, record := range rawRecords {
		name := goDaddyRecordName(record)
		key := record.Type + ":" + name
		existing, ok := grouped[key]
		if !ok {
			converted := goDaddyRecordToProvider(record, name)
			converted.ID = key
			grouped[key] = &converted
			order = append(order, key)
			continue
		}
		if record.Data != "" {
			if existing.Value == "" {
				existing.Value = record.Data
			} else {
				existing.Value += "\n" + record.Data
			}
		}
	}
	result := make([]providerRecord, 0, len(order))
	for _, key := range order {
		result = append(result, *grouped[key])
	}
	return result, nil
}

func (client *goDaddyClient) CreateRecord(ctx context.Context, zone Zone, input RecordInput) (providerRecord, error) {
	if input.Type == RecordTypeCAA {
		return providerRecord{}, validationError("GoDaddy 不支持 CAA 记录")
	}
	records := goDaddyRecordsFromInput(input)
	if err := client.putRecords(ctx, zone.Name, input.Type, input.Name, records); err != nil {
		return providerRecord{}, fmt.Errorf("创建 GoDaddy 解析记录失败: %w", err)
	}
	created := goDaddyRecordToProvider(records[0], input.Name)
	created.ID = input.Type + ":" + input.Name
	created.Value = input.Value
	return created, nil
}

func (client *goDaddyClient) UpdateRecord(ctx context.Context, zone Zone, recordID string, input RecordInput) (providerRecord, error) {
	if input.Type == RecordTypeCAA {
		return providerRecord{}, validationError("GoDaddy 不支持 CAA 记录")
	}
	oldType, oldName := splitGoDaddyRecordID(recordID)
	records := goDaddyRecordsFromInput(input)
	if err := client.putRecords(ctx, zone.Name, input.Type, input.Name, records); err != nil {
		return providerRecord{}, fmt.Errorf("更新 GoDaddy 解析记录失败: %w", err)
	}
	if oldType != "" && oldName != "" && (oldType != input.Type || oldName != input.Name) {
		if err := client.deleteRecords(ctx, zone.Name, oldType, oldName); err != nil {
			return providerRecord{}, fmt.Errorf("更新 GoDaddy 解析记录后清理旧记录失败: %w", err)
		}
	}
	updated := goDaddyRecordToProvider(records[0], input.Name)
	updated.ID = input.Type + ":" + input.Name
	updated.Value = input.Value
	return updated, nil
}

func (client *goDaddyClient) DeleteRecord(ctx context.Context, zone Zone, recordID string) error {
	recordType, name := splitGoDaddyRecordID(recordID)
	if recordType == "" || name == "" {
		return validationError("GoDaddy 记录标识无效")
	}
	if err := client.deleteRecords(ctx, zone.Name, recordType, name); err != nil {
		return fmt.Errorf("删除 GoDaddy 解析记录失败: %w", err)
	}
	return nil
}

func (client *goDaddyClient) putRecords(ctx context.Context, zoneName, recordType, name string, records []goDaddyRecord) error {
	endpoint := fmt.Sprintf(
		"%s/v1/domains/%s/records/%s/%s",
		goDaddyBaseURL,
		url.PathEscape(zoneName),
		url.PathEscape(recordType),
		url.PathEscape(name),
	)
	payload, err := json.Marshal(records)
	if err != nil {
		return fmt.Errorf("编码 GoDaddy 解析记录失败: %w", err)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, endpoint, bytes.NewReader(payload))
	if err != nil {
		return fmt.Errorf("创建 GoDaddy 解析记录请求失败: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if _, err := client.do(request); err != nil {
		return err
	}
	return nil
}

func (client *goDaddyClient) deleteRecords(ctx context.Context, zoneName, recordType, name string) error {
	endpoint := fmt.Sprintf(
		"%s/v1/domains/%s/records/%s/%s",
		goDaddyBaseURL,
		url.PathEscape(zoneName),
		url.PathEscape(recordType),
		url.PathEscape(name),
	)
	request, err := http.NewRequestWithContext(ctx, http.MethodDelete, endpoint, nil)
	if err != nil {
		return fmt.Errorf("创建 GoDaddy 删除请求失败: %w", err)
	}
	_, err = client.do(request)
	return err
}

type goDaddyResponse struct {
	body   []byte
	header http.Header
}

func (client *goDaddyClient) do(request *http.Request) (*goDaddyResponse, error) {
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Authorization", fmt.Sprintf("sso-key %s:%s", client.apiKey, client.apiSecret))
	response, err := client.httpClient.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, err
	}
	if response.StatusCode/100 != 2 {
		return nil, fmt.Errorf("GoDaddy API 返回 HTTP %d: %s", response.StatusCode, strings.TrimSpace(string(body)))
	}
	return &goDaddyResponse{body: body, header: response.Header}, nil
}

func goDaddyRecordName(record goDaddyRecord) string {
	name := strings.TrimSpace(record.Name)
	if name == "" {
		name = "@"
	}
	if record.Type == RecordTypeSRV && record.Service != "" && record.Protocol != "" {
		if name == "@" {
			return record.Service + "." + record.Protocol
		}
		return record.Service + "." + record.Protocol + "." + name
	}
	return name
}

func goDaddyRecordToProvider(record goDaddyRecord, name string) providerRecord {
	return providerRecord{
		Name:     name,
		Type:     record.Type,
		Value:    record.Data,
		TTL:      record.TTL,
		Priority: record.Priority,
		Weight:   record.Weight,
		Port:     record.Port,
	}
}

func goDaddyRecordFromInput(input RecordInput) goDaddyRecord {
	record := goDaddyRecord{
		Type: input.Type,
		Data: input.Value,
		TTL:  input.TTL,
	}
	switch input.Type {
	case RecordTypeMX:
		record.Name = input.Name
		record.Priority = input.Priority
	case RecordTypeSRV:
		record.Priority = input.Priority
		record.Weight = input.Weight
		record.Port = input.Port
		record.Service, record.Protocol, record.Name = splitGoDaddySRVName(input.Name)
	default:
		record.Name = input.Name
	}
	return record
}

func goDaddyRecordsFromInput(input RecordInput) []goDaddyRecord {
	if input.Type != RecordTypeTXT {
		return []goDaddyRecord{goDaddyRecordFromInput(input)}
	}
	lines := splitRecordValues(input.Value)
	records := make([]goDaddyRecord, 0, len(lines))
	for _, line := range lines {
		records = append(records, goDaddyRecord{
			Name: input.Name,
			Type: input.Type,
			Data: line,
			TTL:  input.TTL,
		})
	}
	return records
}

func splitGoDaddySRVName(name string) (service, protocol, host string) {
	parts := strings.Split(name, ".")
	if len(parts) >= 2 && strings.HasPrefix(parts[0], "_") && strings.HasPrefix(parts[1], "_") {
		service = parts[0]
		protocol = parts[1]
		if len(parts) > 2 {
			host = strings.Join(parts[2:], ".")
		} else {
			host = "@"
		}
		return service, protocol, host
	}
	return "", "", name
}

func splitGoDaddyRecordID(recordID string) (recordType, name string) {
	index := strings.Index(recordID, ":")
	if index <= 0 || index == len(recordID)-1 {
		return "", ""
	}
	return recordID[:index], recordID[index+1:]
}

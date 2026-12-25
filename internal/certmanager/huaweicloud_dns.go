package certmanager

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/go-acme/lego/v4/challenge/dns01"
	hwauthbasic "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	hwconfig "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/config"
	hwdns "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2"
	hwmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/model"
	hwregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/region"
)

const (
	huaweiCloudDNSPageSize                  int32 = 500
	huaweiCloudChallengeCleanupTimeout            = 2 * time.Minute
	huaweiCloudChallengeCleanupPollInterval       = 2 * time.Second
)

type huaweiCloudRecordSet struct {
	id string
}

type huaweiCloudChallengeAPI interface {
	findZoneID(zoneName string) (string, error)
	listChallengeTXTRecords(zoneID, fqdn string) ([]huaweiCloudRecordSet, error)
	deleteRecordSet(zoneID, recordID string) error
}

type huaweiCloudChallengeDNSClient struct {
	client *hwdns.DnsClient
}

func clearHuaweiCloudDNS01Records(ctx context.Context, config map[string]string, domains []string) (int, error) {
	client, err := newHuaweiCloudChallengeDNSClient(config)
	if err != nil {
		return 0, err
	}
	fqdns := uniqueHuaweiCloudChallengeFQDNs(domains, func(domain string) string {
		return dns01.GetChallengeInfo(domain, "").EffectiveFQDN
	})
	return cleanupHuaweiCloudChallengeRecords(ctx, client, fqdns, dns01.FindZoneByFqdn, huaweiCloudChallengeCleanupTimeout, huaweiCloudChallengeCleanupPollInterval)
}

func uniqueHuaweiCloudChallengeFQDNs(domains []string, resolve func(string) string) []string {
	fqdns := make([]string, 0, len(domains))
	seen := make(map[string]struct{}, len(domains))
	for _, domain := range domains {
		domain = strings.TrimPrefix(normalizeDomainName(domain), "*.")
		if domain == "" {
			continue
		}
		fqdn := normalizeDomainName(resolve(domain))
		if fqdn == "" {
			continue
		}
		fqdn += "."
		if _, exists := seen[fqdn]; exists {
			continue
		}
		seen[fqdn] = struct{}{}
		fqdns = append(fqdns, fqdn)
	}
	return fqdns
}

func cleanupHuaweiCloudChallengeRecords(ctx context.Context, client huaweiCloudChallengeAPI, fqdns []string, findZone func(string) (string, error), timeout, interval time.Duration) (int, error) {
	if len(fqdns) == 0 {
		return 0, nil
	}
	if timeout <= 0 {
		timeout = huaweiCloudChallengeCleanupTimeout
	}
	if interval <= 0 {
		interval = huaweiCloudChallengeCleanupPollInterval
	}
	zoneIDs := make(map[string]string, len(fqdns))
	removed := 0
	for _, fqdn := range fqdns {
		if err := ctx.Err(); err != nil {
			return removed, err
		}
		zoneName, err := findZone(fqdn)
		if err != nil {
			return removed, fmt.Errorf("查找 %s 的 DNS 托管区域失败: %w", fqdn, err)
		}
		zoneKey := normalizeDomainName(zoneName)
		zoneID, exists := zoneIDs[zoneKey]
		if !exists {
			zoneID, err = client.findZoneID(zoneName)
			if err != nil {
				return removed, fmt.Errorf("查找华为云 DNS 托管区域 %s 失败: %w", zoneName, err)
			}
			zoneIDs[zoneKey] = zoneID
		}
		records, err := client.listChallengeTXTRecords(zoneID, fqdn)
		if err != nil {
			return removed, fmt.Errorf("查询 %s 的 TXT 记录失败: %w", fqdn, err)
		}
		for _, record := range records {
			recordID := strings.TrimSpace(record.id)
			if recordID == "" {
				return removed, fmt.Errorf("TXT 记录 %s 缺少记录 ID", fqdn)
			}
			if err := client.deleteRecordSet(zoneID, recordID); err != nil {
				return removed, fmt.Errorf("删除 %s 的旧 TXT 记录失败: %w", fqdn, err)
			}
			removed++
		}
		if len(records) > 0 {
			if err := waitHuaweiCloudChallengeRecordsRemoved(ctx, client, zoneID, fqdn, timeout, interval); err != nil {
				return removed, err
			}
		}
	}
	return removed, nil
}

func waitHuaweiCloudChallengeRecordsRemoved(ctx context.Context, client huaweiCloudChallengeAPI, zoneID, fqdn string, timeout, interval time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		records, err := client.listChallengeTXTRecords(zoneID, fqdn)
		if err != nil {
			return fmt.Errorf("确认 %s 的旧 TXT 记录清理状态失败: %w", fqdn, err)
		}
		if len(records) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return fmt.Errorf("等待 %s 的旧 TXT 记录清理完成超时", fqdn)
		case <-ticker.C:
		}
	}
}

func newHuaweiCloudChallengeDNSClient(config map[string]string) (*huaweiCloudChallengeDNSClient, error) {
	value := func(key string) string {
		return strings.TrimSpace(config[key])
	}
	auth, err := hwauthbasic.NewCredentialsBuilder().
		WithAk(value("access_key_id")).
		WithSk(value("secret_access_key")).
		SafeBuild()
	if err != nil {
		return nil, fmt.Errorf("初始化华为云 DNS 凭据失败: %w", err)
	}
	region, err := hwregion.SafeValueOf(value("region"))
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
	return &huaweiCloudChallengeDNSClient{client: hwdns.NewDnsClient(client)}, nil
}

func (client *huaweiCloudChallengeDNSClient) findZoneID(zoneName string) (string, error) {
	target := normalizeDomainName(zoneName)
	for offset := int32(0); ; offset += huaweiCloudDNSPageSize {
		response, err := client.client.ListPublicZones(&hwmodel.ListPublicZonesRequest{
			Limit:  huaweiCloudInt32Pointer(huaweiCloudDNSPageSize),
			Offset: huaweiCloudInt32Pointer(offset),
		})
		if err != nil {
			return "", fmt.Errorf("获取华为云 DNS 托管区域失败: %w", err)
		}
		if response.Zones == nil {
			break
		}
		zones := *response.Zones
		for _, zone := range zones {
			if normalizeDomainName(huaweiCloudStringValue(zone.Name)) != target {
				continue
			}
			id := strings.TrimSpace(huaweiCloudStringValue(zone.Id))
			if id == "" {
				return "", fmt.Errorf("华为云 DNS 托管区域 %s 缺少 ID", zoneName)
			}
			return id, nil
		}
		if len(zones) < int(huaweiCloudDNSPageSize) {
			break
		}
	}
	return "", fmt.Errorf("华为云 DNS 中不存在托管区域 %s", zoneName)
}

func (client *huaweiCloudChallengeDNSClient) listChallengeTXTRecords(zoneID, fqdn string) ([]huaweiCloudRecordSet, error) {
	target := normalizeDomainName(fqdn)
	result := make([]huaweiCloudRecordSet, 0)
	for offset := int32(0); ; offset += huaweiCloudDNSPageSize {
		response, err := client.client.ListRecordSetsByZone(&hwmodel.ListRecordSetsByZoneRequest{
			ZoneId:     zoneID,
			Type:       huaweiCloudStringPointer("TXT"),
			Name:       huaweiCloudStringPointer(fqdn),
			SearchMode: huaweiCloudStringPointer("equal"),
			Limit:      huaweiCloudInt32Pointer(huaweiCloudDNSPageSize),
			Offset:     huaweiCloudInt32Pointer(offset),
		})
		if err != nil {
			return nil, fmt.Errorf("获取华为云 DNS 记录失败: %w", err)
		}
		if response.Recordsets == nil {
			break
		}
		recordsets := *response.Recordsets
		for _, recordset := range recordsets {
			if !strings.EqualFold(huaweiCloudStringValue(recordset.Type), "TXT") {
				continue
			}
			if normalizeDomainName(huaweiCloudStringValue(recordset.Name)) != target {
				continue
			}
			result = append(result, huaweiCloudRecordSet{id: huaweiCloudStringValue(recordset.Id)})
		}
		if len(recordsets) < int(huaweiCloudDNSPageSize) {
			break
		}
	}
	return result, nil
}

func (client *huaweiCloudChallengeDNSClient) deleteRecordSet(zoneID, recordID string) error {
	if _, err := client.client.DeleteRecordSet(&hwmodel.DeleteRecordSetRequest{ZoneId: zoneID, RecordsetId: recordID}); err != nil {
		return fmt.Errorf("删除华为云 DNS 记录失败: %w", err)
	}
	return nil
}

func huaweiCloudStringPointer(value string) *string {
	return &value
}

func huaweiCloudInt32Pointer(value int32) *int32 {
	return &value
}

func huaweiCloudStringValue(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

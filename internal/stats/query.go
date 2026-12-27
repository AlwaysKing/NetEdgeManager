package stats

import (
	"database/sql"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"netedgemanager/internal/forward"
)

// BucketStat 描述一个时间桶或一个时间范围的统计指标。
type BucketStat struct {
	StartedAt      int64 `json:"started_at,omitempty"`
	Visits         int64 `json:"visits"`
	Success        int64 `json:"success"`
	ClientError    int64 `json:"client_error"`
	ServerError    int64 `json:"server_error"`
	Blocked        int64 `json:"blocked"`
	NotFound       int64 `json:"not_found"`
	Upload         int64 `json:"upload"`
	Download       int64 `json:"download"`
	DurationSumMS  int64 `json:"duration_sum_ms"`
	DurationMaxMS  int64 `json:"duration_max_ms"`
	P95MS          int64 `json:"p95_ms"`
	UV             int64 `json:"uv"`
	ConcurrentPeak int64 `json:"concurrent_peak"`
}

// RuleAggregate 描述单条规则在指定时间范围内的汇总统计。
type RuleAggregate struct {
	RuleKey  string `json:"rule_key"`
	Kind     string `json:"kind"`
	SiteID   int    `json:"site_id"`
	SiteName string `json:"site_name"`
	RuleID   int    `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Detail   string `json:"detail,omitempty"`
	BucketStat
}

// SiteSeries 描述站点级时间趋势。
type SiteSeries struct {
	SiteID   int          `json:"site_id"`
	SiteName string       `json:"site_name"`
	Series   []BucketStat `json:"series"`
}

// RuleSeries 描述单条规则的时间趋势。
type RuleSeries struct {
	RuleKey  string       `json:"rule_key"`
	RuleName string       `json:"rule_name"`
	SiteID   int          `json:"site_id,omitempty"`
	SiteName string       `json:"site_name,omitempty"`
	Series   []BucketStat `json:"series"`
}

// Summary 描述两个业务模块在指定时间范围内的汇总。
type Summary struct {
	From               int64        `json:"from"`
	To                 int64        `json:"to"`
	Forward            BucketStat   `json:"forward"`
	ReverseProxy       BucketStat   `json:"reverse_proxy"`
	Total              BucketStat   `json:"total"`
	ForwardSeries      []BucketStat `json:"forward_series"`
	ReverseProxySeries []BucketStat `json:"reverse_proxy_series"`
}

// IPStat 描述按客户端地址聚合的统计。
type IPStat struct {
	IP       string `json:"ip"`
	Visits   int64  `json:"visits"`
	Upload   int64  `json:"upload"`
	Download int64  `json:"download"`
}

// ValueStat 描述按状态码、路径、地区或拦截原因聚合的计数。
type ValueStat struct {
	Name   string `json:"name"`
	Visits int64  `json:"visits"`
}

// LatencyHistogramBucket 描述耗时直方图的单个桶。
type LatencyHistogramBucket struct {
	LeMS  int64 `json:"le_ms"`
	Count int64 `json:"count"`
}

// RuleDetail 描述单条规则的完整统计详情。
type RuleDetail struct {
	RuleKey        string                   `json:"rule_key"`
	Kind           string                   `json:"kind"`
	SiteID         int                      `json:"site_id"`
	SiteName       string                   `json:"site_name"`
	RuleID         int                      `json:"rule_id"`
	RuleName       string                   `json:"rule_name"`
	Detail         string                   `json:"detail,omitempty"`
	From           int64                    `json:"from"`
	To             int64                    `json:"to"`
	Granularity    string                   `json:"granularity"`
	BucketSeconds  int64                    `json:"bucket_seconds"`
	Totals         BucketStat               `json:"totals"`
	Series         []BucketStat             `json:"series"`
	StatusCodes    []ValueStat              `json:"status_codes"`
	TopIPs         []IPStat                 `json:"top_ips"`
	TopPaths       []ValueStat              `json:"top_paths"`
	Regions        []ValueStat              `json:"regions"`
	BlockReasons   []ValueStat              `json:"block_reasons"`
	LatencyBuckets []LatencyHistogramBucket `json:"latency_buckets"`
}

// RecentRuleStat 描述规则最近 30 秒的统计。
type RecentRuleStat struct {
	Visits   int64    `json:"visits"`
	Upload   int64    `json:"upload"`
	Download int64    `json:"download"`
	TopIPs   []IPStat `json:"top_ips"`
}

// Recent30s 描述当前 30 秒周期的规则统计。
type Recent30s struct {
	BucketStart int64                     `json:"bucket_start"`
	BucketEnd   int64                     `json:"bucket_end"`
	Rules       map[string]RecentRuleStat `json:"rules"`
}

// RecentActivityRuleStat 描述规则近 5 分钟和近 1 小时的访问量。
type RecentActivityRuleStat struct {
	Visits5m   int64    `json:"visits_5m"`
	Visits1h   int64    `json:"visits_1h"`
	Upload5m   int64    `json:"upload_5m"`
	Download5m int64    `json:"download_5m"`
	Upload1h   int64    `json:"upload_1h"`
	Download1h int64    `json:"download_1h"`
	TopIPs1h   []IPStat `json:"top_ips_1h"`
}

// RecentActivity 描述近 5 分钟和近 1 小时的规则访问量。
type RecentActivity struct {
	From5m int64                             `json:"from_5m"`
	From1h int64                             `json:"from_1h"`
	To     int64                             `json:"to"`
	Rules  map[string]RecentActivityRuleStat `json:"rules"`
}

type ruleMeta struct {
	RuleKey  string
	Kind     string
	SiteID   int
	SiteName string
	RuleID   int
	RuleName string
	Detail   string
}

// Summary 返回指定时间范围内两个模块的汇总和趋势。
func (service *Service) Summary(from, to time.Time) (Summary, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return Summary{}, errors.New("统计服务尚未初始化")
	}
	if from.After(to) {
		return Summary{}, errors.New("开始时间不能晚于结束时间")
	}
	fromUnix := from.Unix()
	toUnix := to.Unix()
	summary := Summary{From: fromUnix, To: toUnix}
	forwardStat, err := service.aggregateKind(forward.RecordKindForward, from, to)
	if err != nil {
		return Summary{}, err
	}
	reverseStat, err := service.aggregateKind(forward.RecordKindReverseProxy, from, to)
	if err != nil {
		return Summary{}, err
	}
	summary.Forward = forwardStat
	summary.ReverseProxy = reverseStat
	summary.Total = addBucketStat(forwardStat, reverseStat)
	totalUV, err := service.queryDistinctUV("", "", 0, from, to)
	if err != nil {
		return Summary{}, err
	}
	summary.Total.UV = totalUV
	summary.ForwardSeries, err = service.aggregateKindSeries(forward.RecordKindForward, 0, from, to)
	if err != nil {
		return Summary{}, err
	}
	summary.ReverseProxySeries, err = service.aggregateKindSeries(forward.RecordKindReverseProxy, 0, from, to)
	if err != nil {
		return Summary{}, err
	}
	return summary, nil
}

// KindSeries 返回指定模块（及可选站点）的时间趋势。
func (service *Service) KindSeries(kind string, siteID int, from, to time.Time) ([]BucketStat, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return nil, errors.New("统计服务尚未初始化")
	}
	if from.After(to) {
		return nil, errors.New("开始时间不能晚于结束时间")
	}
	return service.aggregateKindSeries(kind, siteID, from, to)
}

// SiteSeries 返回指定模块按站点分组的趋势序列。
func (service *Service) SiteSeries(kind string, from, to time.Time) ([]SiteSeries, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return nil, errors.New("统计服务尚未初始化")
	}
	if from.After(to) {
		return nil, errors.New("开始时间不能晚于结束时间")
	}
	granularity := normalizeGranularity("auto", from, to)
	var query string
	var args []any
	if granularity == "30s" {
		query = `
			SELECT m.site_id, MAX(m.site_name), s.bucket_start, SUM(s.visits), SUM(s.success), SUM(s.client_error), SUM(s.server_error), SUM(s.blocked), SUM(s.not_found), SUM(s.upload), SUM(s.download), SUM(s.duration_sum_ms), MAX(s.duration_max_ms), MAX(s.concurrent_peak)
			FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
			WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?
			GROUP BY m.site_id, s.bucket_start
			ORDER BY m.site_id ASC, s.bucket_start ASC`
		args = []any{kind, from.Unix(), to.Unix()}
	} else {
		query = `
			SELECT x.site_id, MAX(x.site_name), x.bucket_start, SUM(x.visits), SUM(x.success), SUM(x.client_error), SUM(x.server_error), SUM(x.blocked), SUM(x.not_found), SUM(x.upload), SUM(x.download), SUM(x.duration_sum_ms), MAX(x.duration_max_ms), MAX(x.concurrent_peak)
			FROM (
				SELECT m.site_id, m.site_name, h.bucket_start, h.visits, h.success, h.client_error, h.server_error, h.blocked, h.not_found, h.upload, h.download, h.duration_sum_ms, h.duration_max_ms, h.concurrent_peak
				FROM stat_rule_hourly h JOIN stat_rule_meta m ON m.rule_key = h.rule_key
				WHERE m.kind = ? AND h.bucket_start >= ? AND h.bucket_start < ?
				UNION ALL
				SELECT m.site_id, m.site_name, (s.bucket_start / 3600) * 3600 AS bucket_start, s.visits, s.success, s.client_error, s.server_error, s.blocked, s.not_found, s.upload, s.download, s.duration_sum_ms, s.duration_max_ms, s.concurrent_peak
				FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
				WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?
			) x
			GROUP BY x.site_id, x.bucket_start
			ORDER BY x.site_id ASC, x.bucket_start ASC`
		args = []any{kind, from.Unix(), to.Unix(), kind, from.Unix(), to.Unix()}
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取站点统计趋势失败: %w", err)
	}
	defer rows.Close()
	result := make([]SiteSeries, 0)
	indexBySite := make(map[int]int)
	for rows.Next() {
		var siteID int
		var siteName string
		var stat BucketStat
		if err := rows.Scan(&siteID, &siteName, &stat.StartedAt, &stat.Visits, &stat.Success, &stat.ClientError, &stat.ServerError, &stat.Blocked, &stat.NotFound, &stat.Upload, &stat.Download, &stat.DurationSumMS, &stat.DurationMaxMS, &stat.ConcurrentPeak); err != nil {
			return nil, fmt.Errorf("读取站点统计趋势失败: %w", err)
		}
		index, exists := indexBySite[siteID]
		if !exists {
			index = len(result)
			indexBySite[siteID] = index
			result = append(result, SiteSeries{SiteID: siteID, SiteName: siteName, Series: make([]BucketStat, 0)})
		}
		if result[index].SiteName == "" {
			result[index].SiteName = siteName
		}
		result[index].Series = append(result[index].Series, stat)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// RuleSeries 返回指定模块（及可选站点）下按规则分组的趋势序列。
func (service *Service) RuleSeries(kind string, siteID int, from, to time.Time) ([]RuleSeries, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return nil, errors.New("统计服务尚未初始化")
	}
	if from.After(to) {
		return nil, errors.New("开始时间不能晚于结束时间")
	}
	granularity := normalizeGranularity("auto", from, to)
	siteClause := ""
	if siteID > 0 {
		siteClause = ` AND m.site_id = ?`
	}
	var query string
	var args []any
	if granularity == "30s" {
		query = `
			SELECT s.rule_key, MAX(m.rule_name), MAX(m.site_id), MAX(m.site_name), s.bucket_start, SUM(s.visits), SUM(s.success), SUM(s.client_error), SUM(s.server_error), SUM(s.blocked), SUM(s.not_found), SUM(s.upload), SUM(s.download), SUM(s.duration_sum_ms), MAX(s.duration_max_ms), MAX(s.concurrent_peak)
			FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
			WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?` + siteClause + `
			GROUP BY s.rule_key, s.bucket_start
			ORDER BY s.rule_key ASC, s.bucket_start ASC`
		args = []any{kind, from.Unix(), to.Unix()}
		if siteID > 0 {
			args = append(args, siteID)
		}
	} else {
		query = `
			SELECT x.rule_key, MAX(x.rule_name), MAX(x.site_id), MAX(x.site_name), x.bucket_start, SUM(x.visits), SUM(x.success), SUM(x.client_error), SUM(x.server_error), SUM(x.blocked), SUM(x.not_found), SUM(x.upload), SUM(x.download), SUM(x.duration_sum_ms), MAX(x.duration_max_ms), MAX(x.concurrent_peak)
			FROM (
				SELECT m.rule_key, m.rule_name, m.site_id, m.site_name, h.bucket_start, h.visits, h.success, h.client_error, h.server_error, h.blocked, h.not_found, h.upload, h.download, h.duration_sum_ms, h.duration_max_ms, h.concurrent_peak
				FROM stat_rule_hourly h JOIN stat_rule_meta m ON m.rule_key = h.rule_key
				WHERE m.kind = ? AND h.bucket_start >= ? AND h.bucket_start < ?` + siteClause + `
				UNION ALL
				SELECT m.rule_key, m.rule_name, m.site_id, m.site_name, (s.bucket_start / 3600) * 3600 AS bucket_start, s.visits, s.success, s.client_error, s.server_error, s.blocked, s.not_found, s.upload, s.download, s.duration_sum_ms, s.duration_max_ms, s.concurrent_peak
				FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
				WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?` + siteClause + `
			) x
			GROUP BY x.rule_key, x.bucket_start
			ORDER BY x.rule_key ASC, x.bucket_start ASC`
		args = []any{kind, from.Unix(), to.Unix()}
		if siteID > 0 {
			args = append(args, siteID)
		}
		args = append(args, kind, from.Unix(), to.Unix())
		if siteID > 0 {
			args = append(args, siteID)
		}
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取规则统计趋势失败: %w", err)
	}
	defer rows.Close()
	result := make([]RuleSeries, 0)
	indexByRule := make(map[string]int)
	for rows.Next() {
		var ruleKey string
		var ruleName string
		var itemSiteID int
		var siteName string
		var stat BucketStat
		if err := rows.Scan(&ruleKey, &ruleName, &itemSiteID, &siteName, &stat.StartedAt, &stat.Visits, &stat.Success, &stat.ClientError, &stat.ServerError, &stat.Blocked, &stat.NotFound, &stat.Upload, &stat.Download, &stat.DurationSumMS, &stat.DurationMaxMS, &stat.ConcurrentPeak); err != nil {
			return nil, fmt.Errorf("读取规则统计趋势失败: %w", err)
		}
		index, exists := indexByRule[ruleKey]
		if !exists {
			index = len(result)
			indexByRule[ruleKey] = index
			result = append(result, RuleSeries{RuleKey: ruleKey, RuleName: ruleName, SiteID: itemSiteID, SiteName: siteName, Series: make([]BucketStat, 0)})
		}
		result[index].Series = append(result[index].Series, stat)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

// RuleAggregates 返回指定模块与站点下每条规则的汇总统计。
func (service *Service) RuleAggregates(kind string, siteID int, from, to time.Time) ([]RuleAggregate, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return nil, errors.New("统计服务尚未初始化")
	}
	fromUnix := from.Unix()
	toUnix := to.Unix()
	metas, err := service.loadRuleMetaMap()
	if err != nil {
		return nil, err
	}
	query := `
		SELECT x.rule_key, SUM(x.visits), SUM(x.success), SUM(x.client_error), SUM(x.server_error), SUM(x.blocked), SUM(x.not_found), SUM(x.upload), SUM(x.download), SUM(x.duration_sum_ms), MAX(x.duration_max_ms), MAX(x.concurrent_peak)
		FROM (
			SELECT rule_key, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak
			FROM stat_rule_hourly WHERE bucket_start >= ? AND bucket_start < ?
			UNION ALL
			SELECT rule_key, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak
			FROM stat_rule_30s WHERE bucket_start >= ? AND bucket_start < ?
		) x
		WHERE x.rule_key IN (SELECT rule_key FROM stat_rule_meta WHERE kind = ?`
	args := []any{fromUnix, toUnix, fromUnix, toUnix, kind}
	if siteID > 0 {
		query += ` AND site_id = ?`
		args = append(args, siteID)
	}
	query += `) GROUP BY x.rule_key`
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取规则统计汇总失败: %w", err)
	}
	defer rows.Close()

	aggregates := make([]RuleAggregate, 0)
	for rows.Next() {
		var item RuleAggregate
		if err := rows.Scan(&item.RuleKey, &item.Visits, &item.Success, &item.ClientError, &item.ServerError, &item.Blocked, &item.NotFound, &item.Upload, &item.Download, &item.DurationSumMS, &item.DurationMaxMS, &item.ConcurrentPeak); err != nil {
			return nil, fmt.Errorf("读取规则统计汇总失败: %w", err)
		}
		meta := metas[item.RuleKey]
		item.Kind = meta.Kind
		item.SiteID = meta.SiteID
		item.SiteName = meta.SiteName
		item.RuleID = meta.RuleID
		item.RuleName = meta.RuleName
		item.Detail = meta.Detail
		aggregates = append(aggregates, item)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历规则统计汇总失败: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}

	uvByRule, err := service.queryDistinctUVByRule(kind, siteID, from, to)
	if err != nil {
		return nil, err
	}
	p95ByRule, err := service.queryP95ByRule(kind, siteID, from, to)
	if err != nil {
		return nil, err
	}
	for index := range aggregates {
		key := aggregates[index].RuleKey
		aggregates[index].UV = uvByRule[key]
		aggregates[index].P95MS = p95ByRule[key]
	}
	sort.Slice(aggregates, func(left, right int) bool {
		if aggregates[left].Visits != aggregates[right].Visits {
			return aggregates[left].Visits > aggregates[right].Visits
		}
		leftTraffic := aggregates[left].Upload + aggregates[left].Download
		rightTraffic := aggregates[right].Upload + aggregates[right].Download
		if leftTraffic != rightTraffic {
			return leftTraffic > rightTraffic
		}
		return aggregates[left].RuleKey < aggregates[right].RuleKey
	})
	return aggregates, nil
}

// Recent30s 返回当前 30 秒周期的规则统计与 Top 3 客户端地址。
func (service *Service) Recent30s(kind string, siteID int, now time.Time) (Recent30s, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return Recent30s{}, errors.New("统计服务尚未初始化")
	}
	bucket := alignUnix(now.Unix(), bucketSeconds30)
	result := Recent30s{BucketStart: bucket, BucketEnd: bucket + bucketSeconds30, Rules: make(map[string]RecentRuleStat)}
	query := `
		SELECT r.rule_key, r.visits, r.upload, r.download
		FROM stat_rule_30s r JOIN stat_rule_meta m ON m.rule_key = r.rule_key
		WHERE r.bucket_start = ? AND m.kind = ?`
	args := []any{bucket, kind}
	if siteID > 0 {
		query += ` AND m.site_id = ?`
		args = append(args, siteID)
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return Recent30s{}, fmt.Errorf("读取近 30 秒规则统计失败: %w", err)
	}
	for rows.Next() {
		var key string
		var stat RecentRuleStat
		if err := rows.Scan(&key, &stat.Visits, &stat.Upload, &stat.Download); err != nil {
			rows.Close()
			return Recent30s{}, fmt.Errorf("读取近 30 秒规则统计失败: %w", err)
		}
		result.Rules[key] = stat
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return Recent30s{}, err
	}
	if err := rows.Close(); err != nil {
		return Recent30s{}, err
	}

	ipQuery := `
		SELECT ip.rule_key, ip.client_ip, ip.visits, ip.upload, ip.download
		FROM stat_ip_30s ip JOIN stat_rule_meta m ON m.rule_key = ip.rule_key
		WHERE ip.bucket_start = ? AND m.kind = ?`
	ipArgs := []any{bucket, kind}
	if siteID > 0 {
		ipQuery += ` AND m.site_id = ?`
		ipArgs = append(ipArgs, siteID)
	}
	ipQuery += ` ORDER BY ip.rule_key ASC, ip.visits DESC, (ip.upload + ip.download) DESC, ip.client_ip ASC`
	ipRows, err := service.db.sqlDB.Query(ipQuery, ipArgs...)
	if err != nil {
		return Recent30s{}, fmt.Errorf("读取近 30 秒客户端统计失败: %w", err)
	}
	defer ipRows.Close()
	for ipRows.Next() {
		var ruleKey string
		var item IPStat
		if err := ipRows.Scan(&ruleKey, &item.IP, &item.Visits, &item.Upload, &item.Download); err != nil {
			return Recent30s{}, fmt.Errorf("读取近 30 秒客户端统计失败: %w", err)
		}
		stat, exists := result.Rules[ruleKey]
		if !exists {
			continue
		}
		if len(stat.TopIPs) < 3 {
			stat.TopIPs = append(stat.TopIPs, item)
			result.Rules[ruleKey] = stat
		}
	}
	if err := ipRows.Err(); err != nil {
		return Recent30s{}, err
	}
	return result, nil
}

// RecentActivity 返回规则近 5 分钟和近 1 小时的访问量及近 1 小时 Top 3 客户端地址。
func (service *Service) RecentActivity(kind string, siteID int, now time.Time) (RecentActivity, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return RecentActivity{}, errors.New("统计服务尚未初始化")
	}
	bucketEnd := alignUnix(now.Unix(), bucketSeconds30) + bucketSeconds30
	from5m := bucketEnd - 10*bucketSeconds30
	from1h := bucketEnd - 120*bucketSeconds30
	result := RecentActivity{
		From5m: from5m,
		From1h: from1h,
		To:     bucketEnd,
		Rules:  make(map[string]RecentActivityRuleStat),
	}

	query := `
		SELECT r.rule_key,
			COALESCE(SUM(CASE WHEN r.bucket_start >= ? THEN r.visits ELSE 0 END), 0),
			COALESCE(SUM(r.visits), 0),
			COALESCE(SUM(CASE WHEN r.bucket_start >= ? THEN r.upload ELSE 0 END), 0),
			COALESCE(SUM(r.upload), 0),
			COALESCE(SUM(CASE WHEN r.bucket_start >= ? THEN r.download ELSE 0 END), 0),
			COALESCE(SUM(r.download), 0)
		FROM stat_rule_30s r JOIN stat_rule_meta m ON m.rule_key = r.rule_key
		WHERE r.bucket_start >= ? AND r.bucket_start < ? AND m.kind = ?`
	args := []any{from5m, from5m, from5m, from1h, bucketEnd, kind}
	if siteID > 0 {
		query += ` AND m.site_id = ?`
		args = append(args, siteID)
	}
	query += ` GROUP BY r.rule_key ORDER BY r.rule_key ASC`
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return RecentActivity{}, fmt.Errorf("读取近 5 分钟和近 1 小时规则访问量失败: %w", err)
	}
	for rows.Next() {
		var key string
		var stat RecentActivityRuleStat
		if err := rows.Scan(
			&key,
			&stat.Visits5m,
			&stat.Visits1h,
			&stat.Upload5m,
			&stat.Upload1h,
			&stat.Download5m,
			&stat.Download1h,
		); err != nil {
			rows.Close()
			return RecentActivity{}, fmt.Errorf("读取近 5 分钟和近 1 小时规则访问量失败: %w", err)
		}
		stat.TopIPs1h = []IPStat{}
		result.Rules[key] = stat
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return RecentActivity{}, err
	}
	if err := rows.Close(); err != nil {
		return RecentActivity{}, err
	}

	ipQuery := `
		SELECT ip.rule_key, ip.client_ip,
			SUM(ip.visits), SUM(ip.upload), SUM(ip.download)
		FROM stat_ip_30s ip JOIN stat_rule_meta m ON m.rule_key = ip.rule_key
		WHERE ip.bucket_start >= ? AND ip.bucket_start < ? AND m.kind = ?`
	ipArgs := []any{from1h, bucketEnd, kind}
	if siteID > 0 {
		ipQuery += ` AND m.site_id = ?`
		ipArgs = append(ipArgs, siteID)
	}
	ipQuery += `
		GROUP BY ip.rule_key, ip.client_ip
		ORDER BY ip.rule_key ASC, SUM(ip.visits) DESC,
			SUM(ip.upload + ip.download) DESC, ip.client_ip ASC`
	ipRows, err := service.db.sqlDB.Query(ipQuery, ipArgs...)
	if err != nil {
		return RecentActivity{}, fmt.Errorf("读取近 1 小时客户端访问量失败: %w", err)
	}
	defer ipRows.Close()
	for ipRows.Next() {
		var ruleKey string
		var item IPStat
		if err := ipRows.Scan(&ruleKey, &item.IP, &item.Visits, &item.Upload, &item.Download); err != nil {
			return RecentActivity{}, fmt.Errorf("读取近 1 小时客户端访问量失败: %w", err)
		}
		stat, exists := result.Rules[ruleKey]
		if !exists || len(stat.TopIPs1h) >= 3 {
			continue
		}
		stat.TopIPs1h = append(stat.TopIPs1h, item)
		result.Rules[ruleKey] = stat
	}
	if err := ipRows.Err(); err != nil {
		return RecentActivity{}, err
	}
	return result, nil
}

// RuleDetail 返回单条规则在指定时间范围的明细统计。
func (service *Service) RuleDetail(ruleKey string, from, to time.Time, granularity string) (RuleDetail, error) {
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		return RuleDetail{}, errors.New("统计服务尚未初始化")
	}
	ruleKey = strings.TrimSpace(ruleKey)
	if ruleKey == "" {
		return RuleDetail{}, errors.New("规则统计键不能为空")
	}
	if from.After(to) {
		return RuleDetail{}, errors.New("开始时间不能晚于结束时间")
	}
	granularity = normalizeGranularity(granularity, from, to)
	bucketSeconds := bucketSeconds30
	if granularity == "1h" {
		bucketSeconds = bucketSecondsHour
	}
	detail := RuleDetail{
		RuleKey:        ruleKey,
		From:           from.Unix(),
		To:             to.Unix(),
		Granularity:    granularity,
		BucketSeconds:  bucketSeconds,
		Series:         make([]BucketStat, 0),
		StatusCodes:    make([]ValueStat, 0),
		TopIPs:         make([]IPStat, 0),
		TopPaths:       make([]ValueStat, 0),
		Regions:        make([]ValueStat, 0),
		BlockReasons:   make([]ValueStat, 0),
		LatencyBuckets: make([]LatencyHistogramBucket, 0),
	}
	metas, err := service.loadRuleMetaMap()
	if err != nil {
		return RuleDetail{}, err
	}
	if meta, exists := metas[ruleKey]; exists {
		detail.Kind = meta.Kind
		detail.SiteID = meta.SiteID
		detail.SiteName = meta.SiteName
		detail.RuleID = meta.RuleID
		detail.RuleName = meta.RuleName
		detail.Detail = meta.Detail
	}

	totals, err := service.queryRuleTotals(ruleKey, from, to)
	if err != nil {
		return RuleDetail{}, err
	}
	totals.UV, err = service.queryDistinctUV(ruleKey, "", 0, from, to)
	if err != nil {
		return RuleDetail{}, err
	}
	totals.P95MS, err = service.queryRuleP95(ruleKey, from, to)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.Totals = totals

	detail.Series, err = service.ruleSeries(ruleKey, from, to, granularity)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.StatusCodes, err = service.dimensionValues(tablesStatus, ruleKey, from, to, 30)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.TopPaths, err = service.dimensionValues(tablesPath, ruleKey, from, to, 20)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.Regions, err = service.dimensionValues(tablesRegion, ruleKey, from, to, 20)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.BlockReasons, err = service.dimensionValues(tablesBlockReason, ruleKey, from, to, 20)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.TopIPs, err = service.topIPs(ruleKey, from, to, 20)
	if err != nil {
		return RuleDetail{}, err
	}
	detail.LatencyBuckets, err = service.latencyBuckets(ruleKey, from, to)
	if err != nil {
		return RuleDetail{}, err
	}
	return detail, nil
}

type dimensionTables struct {
	Hourly string
	Recent string
}

var (
	tablesStatus      = dimensionTables{Hourly: "stat_status_hourly", Recent: "stat_status_30s"}
	tablesPath        = dimensionTables{Hourly: "stat_path_hourly", Recent: "stat_path_30s"}
	tablesRegion      = dimensionTables{Hourly: "stat_region_hourly", Recent: "stat_region_30s"}
	tablesBlockReason = dimensionTables{Hourly: "stat_block_reason_hourly", Recent: "stat_block_reason_30s"}
)

func (service *Service) aggregateKind(kind string, from, to time.Time) (BucketStat, error) {
	query := `
		SELECT COALESCE(SUM(x.visits), 0), COALESCE(SUM(x.success), 0), COALESCE(SUM(x.client_error), 0), COALESCE(SUM(x.server_error), 0), COALESCE(SUM(x.blocked), 0), COALESCE(SUM(x.not_found), 0), COALESCE(SUM(x.upload), 0), COALESCE(SUM(x.download), 0), COALESCE(SUM(x.duration_sum_ms), 0), COALESCE(MAX(x.duration_max_ms), 0), COALESCE(MAX(x.concurrent_peak), 0)
		FROM (
			SELECT h.rule_key, h.visits, h.success, h.client_error, h.server_error, h.blocked, h.not_found, h.upload, h.download, h.duration_sum_ms, h.duration_max_ms, h.concurrent_peak
			FROM stat_rule_hourly h JOIN stat_rule_meta m ON m.rule_key = h.rule_key
			WHERE m.kind = ? AND h.bucket_start >= ? AND h.bucket_start < ?
			UNION ALL
			SELECT s.rule_key, s.visits, s.success, s.client_error, s.server_error, s.blocked, s.not_found, s.upload, s.download, s.duration_sum_ms, s.duration_max_ms, s.concurrent_peak
			FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
			WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?
		) x`
	args := []any{kind, from.Unix(), to.Unix(), kind, from.Unix(), to.Unix()}
	var stat BucketStat
	err := service.db.sqlDB.QueryRow(query, args...).Scan(&stat.Visits, &stat.Success, &stat.ClientError, &stat.ServerError, &stat.Blocked, &stat.NotFound, &stat.Upload, &stat.Download, &stat.DurationSumMS, &stat.DurationMaxMS, &stat.ConcurrentPeak)
	if err != nil {
		return BucketStat{}, fmt.Errorf("汇总模块统计失败: %w", err)
	}
	stat.UV, err = service.queryDistinctUV("", kind, 0, from, to)
	if err != nil {
		return BucketStat{}, err
	}
	stat.P95MS, err = service.queryKindP95(kind, from, to)
	if err != nil {
		return BucketStat{}, err
	}
	return stat, nil
}

func (service *Service) aggregateKindSeries(kind string, siteID int, from, to time.Time) ([]BucketStat, error) {
	granularity := normalizeGranularity("auto", from, to)
	siteClause := ""
	if siteID > 0 {
		siteClause = ` AND m.site_id = ?`
	}
	if granularity == "30s" {
		query := `
			SELECT s.bucket_start, SUM(s.visits), SUM(s.success), SUM(s.client_error), SUM(s.server_error), SUM(s.blocked), SUM(s.not_found), SUM(s.upload), SUM(s.download), SUM(s.duration_sum_ms), MAX(s.duration_max_ms), MAX(s.concurrent_peak)
			FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
			WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?` + siteClause + `
			GROUP BY s.bucket_start ORDER BY s.bucket_start ASC`
		args := []any{kind, from.Unix(), to.Unix()}
		if siteID > 0 {
			args = append(args, siteID)
		}
		rows, err := service.db.sqlDB.Query(query, args...)
		if err != nil {
			return nil, fmt.Errorf("读取模块统计趋势失败: %w", err)
		}
		return scanBucketStats(rows)
	}
	query := `
		SELECT bucket_start, SUM(visits), SUM(success), SUM(client_error), SUM(server_error), SUM(blocked), SUM(not_found), SUM(upload), SUM(download), SUM(duration_sum_ms), MAX(duration_max_ms), MAX(concurrent_peak)
		FROM (
			SELECT h.bucket_start, h.visits, h.success, h.client_error, h.server_error, h.blocked, h.not_found, h.upload, h.download, h.duration_sum_ms, h.duration_max_ms, h.concurrent_peak
			FROM stat_rule_hourly h JOIN stat_rule_meta m ON m.rule_key = h.rule_key
			WHERE m.kind = ? AND h.bucket_start >= ? AND h.bucket_start < ?` + siteClause + `
			UNION ALL
			SELECT (s.bucket_start / 3600) * 3600 AS bucket_start, s.visits, s.success, s.client_error, s.server_error, s.blocked, s.not_found, s.upload, s.download, s.duration_sum_ms, s.duration_max_ms, s.concurrent_peak
			FROM stat_rule_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key
			WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?` + siteClause + `
		) x GROUP BY bucket_start ORDER BY bucket_start ASC`
	args := []any{kind, from.Unix(), to.Unix()}
	if siteID > 0 {
		args = append(args, siteID)
	}
	args = append(args, kind, from.Unix(), to.Unix())
	if siteID > 0 {
		args = append(args, siteID)
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取模块统计趋势失败: %w", err)
	}
	return scanBucketStats(rows)
}

func (service *Service) queryRuleTotals(ruleKey string, from, to time.Time) (BucketStat, error) {
	query := `
		SELECT COALESCE(SUM(x.visits), 0), COALESCE(SUM(x.success), 0), COALESCE(SUM(x.client_error), 0), COALESCE(SUM(x.server_error), 0), COALESCE(SUM(x.blocked), 0), COALESCE(SUM(x.not_found), 0), COALESCE(SUM(x.upload), 0), COALESCE(SUM(x.download), 0), COALESCE(SUM(x.duration_sum_ms), 0), COALESCE(MAX(x.duration_max_ms), 0), COALESCE(MAX(x.concurrent_peak), 0)
		FROM (
			SELECT visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak FROM stat_rule_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			UNION ALL
			SELECT visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak FROM stat_rule_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
		) x`
	var stat BucketStat
	err := service.db.sqlDB.QueryRow(query, ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix()).Scan(&stat.Visits, &stat.Success, &stat.ClientError, &stat.ServerError, &stat.Blocked, &stat.NotFound, &stat.Upload, &stat.Download, &stat.DurationSumMS, &stat.DurationMaxMS, &stat.ConcurrentPeak)
	if err != nil {
		return BucketStat{}, fmt.Errorf("读取规则统计汇总失败: %w", err)
	}
	return stat, nil
}

func (service *Service) ruleSeries(ruleKey string, from, to time.Time, granularity string) ([]BucketStat, error) {
	var points []BucketStat
	var err error
	if granularity == "30s" {
		points, err = scanBucketStatsQuery(service.db.sqlDB, `SELECT bucket_start, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak FROM stat_rule_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ? ORDER BY bucket_start ASC`, ruleKey, from.Unix(), to.Unix())
	} else {
		points, err = scanBucketStatsQuery(service.db.sqlDB, `
			SELECT bucket_start, SUM(visits), SUM(success), SUM(client_error), SUM(server_error), SUM(blocked), SUM(not_found), SUM(upload), SUM(download), SUM(duration_sum_ms), MAX(duration_max_ms), MAX(concurrent_peak)
			FROM (
				SELECT bucket_start, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak FROM stat_rule_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
				UNION ALL
				SELECT (bucket_start / 3600) * 3600 AS bucket_start, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak FROM stat_rule_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			) x GROUP BY bucket_start ORDER BY bucket_start ASC`, ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix())
	}
	if err != nil {
		return nil, err
	}
	if len(points) == 0 {
		return points, nil
	}
	indexByBucket := make(map[int64]int, len(points))
	for index := range points {
		indexByBucket[points[index].StartedAt] = index
	}
	p95ByBucket, err := service.queryRuleP95ByBucket(ruleKey, from, to, granularity)
	if err != nil {
		return nil, err
	}
	uvByBucket, err := service.queryRuleUVByBucket(ruleKey, from, to, granularity)
	if err != nil {
		return nil, err
	}
	for bucket, value := range p95ByBucket {
		if index, exists := indexByBucket[bucket]; exists {
			points[index].P95MS = value
		}
	}
	for bucket, value := range uvByBucket {
		if index, exists := indexByBucket[bucket]; exists {
			points[index].UV = value
		}
	}
	return points, nil
}

func (service *Service) queryRuleP95ByBucket(ruleKey string, from, to time.Time, granularity string) (map[int64]int64, error) {
	var query string
	var args []any
	if granularity == "30s" {
		query = `SELECT bucket_start, le_ms, count FROM stat_latency_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ? ORDER BY bucket_start ASC, le_ms ASC`
		args = []any{ruleKey, from.Unix(), to.Unix()}
	} else {
		query = `
			SELECT bucket_start, le_ms, SUM(count)
			FROM (
				SELECT bucket_start, le_ms, count FROM stat_latency_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
				UNION ALL
				SELECT (bucket_start / 3600) * 3600 AS bucket_start, le_ms, count FROM stat_latency_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			) x GROUP BY bucket_start, le_ms ORDER BY bucket_start ASC, le_ms ASC`
		args = []any{ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix()}
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取耗时分布失败: %w", err)
	}
	defer rows.Close()
	counts := make(map[int64]map[int64]int64)
	for rows.Next() {
		var bucket, le, count int64
		if err := rows.Scan(&bucket, &le, &count); err != nil {
			return nil, err
		}
		if counts[bucket] == nil {
			counts[bucket] = make(map[int64]int64)
		}
		counts[bucket][le] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make(map[int64]int64, len(counts))
	for bucket, histogram := range counts {
		result[bucket] = percentileFromHistogram(histogram)
	}
	return result, nil
}

func (service *Service) queryRuleUVByBucket(ruleKey string, from, to time.Time, granularity string) (map[int64]int64, error) {
	result := make(map[int64]int64)
	if granularity == "30s" {
		rows, err := service.db.sqlDB.Query(`SELECT bucket_start, COUNT(DISTINCT ip_hash) FROM stat_ip_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ? GROUP BY bucket_start`, ruleKey, from.Unix(), to.Unix())
		if err != nil {
			return nil, fmt.Errorf("读取独立 IP 趋势失败: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var bucket, count int64
			if err := rows.Scan(&bucket, &count); err != nil {
				return nil, err
			}
			result[bucket] = count
		}
		return result, rows.Err()
	}
	rows, err := service.db.sqlDB.Query(`SELECT bucket_start, COUNT(DISTINCT ip_hash) FROM stat_uv_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ? GROUP BY bucket_start`, ruleKey, from.Unix(), to.Unix())
	if err != nil {
		return nil, fmt.Errorf("读取独立 IP 趋势失败: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var bucket, count int64
		if err := rows.Scan(&bucket, &count); err != nil {
			return nil, err
		}
		result[bucket] = count
	}
	return result, rows.Err()
}

func (service *Service) queryDistinctUV(ruleKey string, kind string, siteID int, from, to time.Time) (int64, error) {
	shortRange := to.Sub(from) <= time.Duration(recentWindow)*time.Second
	var query string
	var args []any
	if shortRange {
		query = `SELECT COUNT(DISTINCT ip.ip_hash) FROM stat_ip_30s ip JOIN stat_rule_meta m ON m.rule_key = ip.rule_key WHERE ip.bucket_start >= ? AND ip.bucket_start < ?`
		args = []any{from.Unix(), to.Unix()}
	} else {
		query = `SELECT COUNT(DISTINCT u.ip_hash) FROM stat_uv_daily u JOIN stat_rule_meta m ON m.rule_key = u.rule_key WHERE u.day >= ? AND u.day <= ?`
		args = []any{from.Local().Format("2006-01-02"), to.Local().Format("2006-01-02")}
	}
	if ruleKey != "" {
		query += ` AND m.rule_key = ?`
		args = append(args, ruleKey)
	}
	if kind != "" {
		query += ` AND m.kind = ?`
		args = append(args, kind)
	}
	if siteID > 0 {
		query += ` AND m.site_id = ?`
		args = append(args, siteID)
	}
	var count int64
	if err := service.db.sqlDB.QueryRow(query, args...).Scan(&count); err != nil {
		return 0, fmt.Errorf("统计独立 IP 失败: %w", err)
	}
	return count, nil
}

func (service *Service) queryDistinctUVByRule(kind string, siteID int, from, to time.Time) (map[string]int64, error) {
	shortRange := to.Sub(from) <= time.Duration(recentWindow)*time.Second
	var query string
	var args []any
	if shortRange {
		query = `SELECT ip.rule_key, COUNT(DISTINCT ip.ip_hash) FROM stat_ip_30s ip JOIN stat_rule_meta m ON m.rule_key = ip.rule_key WHERE ip.bucket_start >= ? AND ip.bucket_start < ? AND m.kind = ?`
		args = []any{from.Unix(), to.Unix(), kind}
	} else {
		query = `SELECT u.rule_key, COUNT(DISTINCT u.ip_hash) FROM stat_uv_daily u JOIN stat_rule_meta m ON m.rule_key = u.rule_key WHERE u.day >= ? AND u.day <= ? AND m.kind = ?`
		args = []any{from.Local().Format("2006-01-02"), to.Local().Format("2006-01-02"), kind}
	}
	if siteID > 0 {
		query += ` AND m.site_id = ?`
		args = append(args, siteID)
	}
	query += ` GROUP BY ip.rule_key`
	if !shortRange {
		query = strings.Replace(query, `GROUP BY ip.rule_key`, `GROUP BY u.rule_key`, 1)
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("统计规则独立 IP 失败: %w", err)
	}
	defer rows.Close()
	result := make(map[string]int64)
	for rows.Next() {
		var key string
		var count int64
		if err := rows.Scan(&key, &count); err != nil {
			return nil, err
		}
		result[key] = count
	}
	return result, rows.Err()
}

func (service *Service) queryRuleP95(ruleKey string, from, to time.Time) (int64, error) {
	rows, err := service.db.sqlDB.Query(`
		SELECT le_ms, SUM(count) FROM (
			SELECT le_ms, count FROM stat_latency_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			UNION ALL
			SELECT le_ms, count FROM stat_latency_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
		) x GROUP BY le_ms ORDER BY le_ms ASC`, ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix())
	if err != nil {
		return 0, fmt.Errorf("读取耗时分布失败: %w", err)
	}
	defer rows.Close()
	histogram := make(map[int64]int64)
	for rows.Next() {
		var le, count int64
		if err := rows.Scan(&le, &count); err != nil {
			return 0, err
		}
		histogram[le] = count
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return percentileFromHistogram(histogram), nil
}

func (service *Service) queryKindP95(kind string, from, to time.Time) (int64, error) {
	rows, err := service.db.sqlDB.Query(`
		SELECT le_ms, SUM(count) FROM (
			SELECT h.le_ms, h.count FROM stat_latency_hourly h JOIN stat_rule_meta m ON m.rule_key = h.rule_key WHERE m.kind = ? AND h.bucket_start >= ? AND h.bucket_start < ?
			UNION ALL
			SELECT s.le_ms, s.count FROM stat_latency_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ?
		) x GROUP BY le_ms ORDER BY le_ms ASC`, kind, from.Unix(), to.Unix(), kind, from.Unix(), to.Unix())
	if err != nil {
		return 0, fmt.Errorf("读取模块耗时分布失败: %w", err)
	}
	defer rows.Close()
	histogram := make(map[int64]int64)
	for rows.Next() {
		var le, count int64
		if err := rows.Scan(&le, &count); err != nil {
			return 0, err
		}
		histogram[le] = count
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	return percentileFromHistogram(histogram), nil
}

func (service *Service) queryP95ByRule(kind string, siteID int, from, to time.Time) (map[string]int64, error) {
	query := `
		SELECT rule_key, le_ms, SUM(count) FROM (
			SELECT h.rule_key, h.le_ms, h.count FROM stat_latency_hourly h JOIN stat_rule_meta m ON m.rule_key = h.rule_key WHERE m.kind = ? AND h.bucket_start >= ? AND h.bucket_start < ? [SITE]
			UNION ALL
			SELECT s.rule_key, s.le_ms, s.count FROM stat_latency_30s s JOIN stat_rule_meta m ON m.rule_key = s.rule_key WHERE m.kind = ? AND s.bucket_start >= ? AND s.bucket_start < ? [SITE]
		) x GROUP BY rule_key, le_ms ORDER BY rule_key ASC, le_ms ASC`
	args := []any{kind, from.Unix(), to.Unix()}
	siteClause := ""
	if siteID > 0 {
		siteClause = ` AND m.site_id = ?`
	}
	query = strings.ReplaceAll(query, " [SITE]", siteClause)
	if siteID > 0 {
		args = append(args, siteID)
	}
	args = append(args, kind, from.Unix(), to.Unix())
	if siteID > 0 {
		args = append(args, siteID)
	}
	rows, err := service.db.sqlDB.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取规则耗时分布失败: %w", err)
	}
	defer rows.Close()
	histograms := make(map[string]map[int64]int64)
	for rows.Next() {
		var key string
		var le, count int64
		if err := rows.Scan(&key, &le, &count); err != nil {
			return nil, err
		}
		if histograms[key] == nil {
			histograms[key] = make(map[int64]int64)
		}
		histograms[key][le] = count
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	result := make(map[string]int64, len(histograms))
	for key, histogram := range histograms {
		result[key] = percentileFromHistogram(histogram)
	}
	return result, nil
}

func (service *Service) dimensionValues(tables dimensionTables, ruleKey string, from, to time.Time, limit int) ([]ValueStat, error) {
	query := fmt.Sprintf(`
		SELECT value, SUM(visits) AS total FROM (
			SELECT CAST(%s AS TEXT) AS value, visits FROM %s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			UNION ALL
			SELECT CAST(%s AS TEXT) AS value, visits FROM %s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
		) x GROUP BY value ORDER BY total DESC, value ASC LIMIT ?`,
		dimensionColumn(tables), tables.Hourly, dimensionColumn(tables), tables.Recent)
	rows, err := service.db.sqlDB.Query(query, ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("读取维度统计失败: %w", err)
	}
	defer rows.Close()
	result := make([]ValueStat, 0, limit)
	for rows.Next() {
		var item ValueStat
		if err := rows.Scan(&item.Name, &item.Visits); err != nil {
			return nil, err
		}
		if tables == tablesBlockReason && item.Name == "" {
			item.Name = "防护规则拒绝"
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func dimensionColumn(tables dimensionTables) string {
	switch tables {
	case tablesStatus:
		return "status_code"
	case tablesPath:
		return "path"
	case tablesRegion:
		return "region"
	case tablesBlockReason:
		return "reason"
	default:
		return "reason"
	}
}

func (service *Service) topIPs(ruleKey string, from, to time.Time, limit int) ([]IPStat, error) {
	rows, err := service.db.sqlDB.Query(`
		SELECT client_ip, SUM(visits), SUM(upload), SUM(download) FROM (
			SELECT client_ip, visits, upload, download FROM stat_ip_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			UNION ALL
			SELECT client_ip, visits, upload, download FROM stat_ip_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
		) x GROUP BY client_ip ORDER BY SUM(visits) DESC, SUM(upload + download) DESC, client_ip ASC LIMIT ?`, ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix(), limit)
	if err != nil {
		return nil, fmt.Errorf("读取客户端 IP 排行失败: %w", err)
	}
	defer rows.Close()
	result := make([]IPStat, 0, limit)
	for rows.Next() {
		var item IPStat
		if err := rows.Scan(&item.IP, &item.Visits, &item.Upload, &item.Download); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (service *Service) latencyBuckets(ruleKey string, from, to time.Time) ([]LatencyHistogramBucket, error) {
	rows, err := service.db.sqlDB.Query(`
		SELECT le_ms, SUM(count) FROM (
			SELECT le_ms, count FROM stat_latency_hourly WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
			UNION ALL
			SELECT le_ms, count FROM stat_latency_30s WHERE rule_key = ? AND bucket_start >= ? AND bucket_start < ?
		) x GROUP BY le_ms ORDER BY le_ms ASC`, ruleKey, from.Unix(), to.Unix(), ruleKey, from.Unix(), to.Unix())
	if err != nil {
		return nil, fmt.Errorf("读取耗时分布失败: %w", err)
	}
	defer rows.Close()
	result := make([]LatencyHistogramBucket, 0, len(latencyBoundaries))
	for rows.Next() {
		var item LatencyHistogramBucket
		if err := rows.Scan(&item.LeMS, &item.Count); err != nil {
			return nil, err
		}
		result = append(result, item)
	}
	return result, rows.Err()
}

func (service *Service) loadRuleMetaMap() (map[string]ruleMeta, error) {
	rows, err := service.db.sqlDB.Query(`SELECT rule_key, kind, site_id, site_name, rule_id, rule_name, detail FROM stat_rule_meta`)
	if err != nil {
		return nil, fmt.Errorf("读取规则统计元信息失败: %w", err)
	}
	defer rows.Close()
	result := make(map[string]ruleMeta)
	for rows.Next() {
		var meta ruleMeta
		if err := rows.Scan(&meta.RuleKey, &meta.Kind, &meta.SiteID, &meta.SiteName, &meta.RuleID, &meta.RuleName, &meta.Detail); err != nil {
			return nil, err
		}
		result[meta.RuleKey] = meta
	}
	return result, rows.Err()
}

func scanBucketStats(rows *sql.Rows) ([]BucketStat, error) {
	defer rows.Close()
	result := make([]BucketStat, 0)
	for rows.Next() {
		var item BucketStat
		if err := rows.Scan(&item.StartedAt, &item.Visits, &item.Success, &item.ClientError, &item.ServerError, &item.Blocked, &item.NotFound, &item.Upload, &item.Download, &item.DurationSumMS, &item.DurationMaxMS, &item.ConcurrentPeak); err != nil {
			return nil, fmt.Errorf("读取统计趋势失败: %w", err)
		}
		result = append(result, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return result, nil
}

func scanBucketStatsQuery(db *sql.DB, query string, args ...any) ([]BucketStat, error) {
	rows, err := db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("读取统计趋势失败: %w", err)
	}
	return scanBucketStats(rows)
}

func addBucketStat(left BucketStat, right BucketStat) BucketStat {
	return BucketStat{
		Visits:         left.Visits + right.Visits,
		Success:        left.Success + right.Success,
		ClientError:    left.ClientError + right.ClientError,
		ServerError:    left.ServerError + right.ServerError,
		Blocked:        left.Blocked + right.Blocked,
		NotFound:       left.NotFound + right.NotFound,
		Upload:         left.Upload + right.Upload,
		Download:       left.Download + right.Download,
		DurationSumMS:  left.DurationSumMS + right.DurationSumMS,
		DurationMaxMS:  maxInt64(left.DurationMaxMS, right.DurationMaxMS),
		P95MS:          maxInt64(left.P95MS, right.P95MS),
		UV:             left.UV + right.UV,
		ConcurrentPeak: maxInt64(left.ConcurrentPeak, right.ConcurrentPeak),
	}
}

func percentileFromHistogram(histogram map[int64]int64) int64 {
	var total int64
	for _, count := range histogram {
		total += count
	}
	if total <= 0 {
		return 0
	}
	target := (total*95 + 99) / 100
	var cumulative int64
	for _, boundary := range latencyBoundaries {
		cumulative += histogram[boundary]
		if cumulative >= target {
			return boundary
		}
	}
	return latencyBoundaries[len(latencyBoundaries)-1]
}

func normalizeGranularity(value string, from, to time.Time) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "30s":
		return "30s"
	case "1h", "hour", "hourly":
		return "1h"
	default:
		if to.Sub(from) <= time.Duration(recentWindow)*time.Second {
			return "30s"
		}
		return "1h"
	}
}

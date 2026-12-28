package admin

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"netedgemanager/internal/forward"
	"netedgemanager/internal/stats"
)

func TestStatsAPIEndpoints(t *testing.T) {
	database, err := stats.OpenDatabase(filepath.Join(t.TempDir(), "stats.db"))
	if err != nil {
		t.Fatalf("stats.OpenDatabase() error = %v", err)
	}
	defer database.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	service := stats.NewService(database, logger)

	// 避免恰好跨越 30 秒桶边界导致近 30 秒断言不稳定。
	now := time.Now()
	bucket := now.Truncate(30 * time.Second)
	if now.Sub(bucket) > 25*time.Second {
		time.Sleep(time.Until(bucket.Add(31 * time.Second)))
		bucket = time.Now().Truncate(30 * time.Second)
	}
	records := []forward.ForwardRecord{
		{
			ID: 1, StartedAt: bucket.Add(time.Second), Kind: forward.RecordKindReverseProxy,
			RuleKey: "reverse_proxy:test-uid", SiteID: 2, SiteName: "测试站点", RuleID: 3,
			RuleName: "测试站点 / api", Client: "203.0.113.8:52000", Path: "/api/list",
			Upload: 100, Download: 900, DurationMS: 80, StatusCode: 200, Result: forward.RecordResultSuccess,
		},
	}
	service.SetRecordSource(func(afterID uint64, limit int) ([]forward.ForwardRecord, error) {
		if afterID == 0 {
			return records, nil
		}
		return nil, nil
	})
	if err := service.Start(); err != nil {
		t.Fatalf("service.Start() error = %v", err)
	}
	defer service.Stop()

	deadline := time.Now().Add(3 * time.Second)
	for {
		summary, err := service.Summary(time.Now().Add(-time.Hour), time.Now())
		if err == nil && summary.ReverseProxy.Visits == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("统计服务未在限定时间内完成回补: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}

	server := &Server{statsService: service, logger: logger}
	httpServer := httptest.NewServer(server.routes())
	defer httpServer.Close()

	requestJSON := func(path string, target any) {
		t.Helper()
		response, err := http.Get(httpServer.URL + path)
		if err != nil {
			t.Fatalf("GET %s error = %v", path, err)
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(response.Body)
			t.Fatalf("GET %s status = %d, body = %s", path, response.StatusCode, string(body))
		}
		if err := json.NewDecoder(response.Body).Decode(target); err != nil {
			t.Fatalf("解析 %s 响应失败: %v", path, err)
		}
	}

	var summary stats.Summary
	requestJSON("/api/stats/summary?range=24h", &summary)
	if summary.ReverseProxy.Visits != 1 || summary.ReverseProxy.Upload != 100 || summary.ReverseProxy.Download != 900 {
		t.Fatalf("统计总览响应 = %#v", summary.ReverseProxy)
	}

	var recent stats.Recent30s
	requestJSON("/api/stats/recent30s?kind=reverse_proxy&site_id=2", &recent)
	recentRule := recent.Rules["reverse_proxy:test-uid"]
	if recentRule.Visits != 1 || len(recentRule.TopIPs) != 1 || recentRule.TopIPs[0].IP != "203.0.113.8" {
		t.Fatalf("近 30 秒响应 = %#v", recentRule)
	}
	var activity stats.RecentActivity
	requestJSON("/api/stats/recent-activity?kind=reverse_proxy&site_id=2", &activity)
	activityRule := activity.Rules["reverse_proxy:test-uid"]
	if activityRule.Visits5m != 1 || activityRule.Visits1h != 1 ||
		len(activityRule.TopIPs1h) != 1 || activityRule.TopIPs1h[0].IP != "203.0.113.8" {
		t.Fatalf("近 5 分钟/近 1 小时响应 = %#v", activityRule)
	}
	var processMetrics stats.ProcessMetrics
	requestJSON("/api/stats/process?range=24h", &processMetrics)
	if processMetrics.Granularity != "30s" || processMetrics.BucketSeconds != 30 {
		t.Fatalf("进程资源统计响应 = %#v", processMetrics)
	}

	var rules struct {
		Rules      []stats.RuleAggregate `json:"rules"`
		Series     []stats.BucketStat    `json:"series"`
		RuleSeries []stats.RuleSeries    `json:"rule_series"`
	}
	requestJSON("/api/stats/rules?kind=reverse_proxy&site_id=2&range=24h", &rules)
	if len(rules.Rules) != 1 || rules.Rules[0].RuleName != "测试站点 / api" || len(rules.Series) != 1 || rules.Series[0].Visits != 1 || len(rules.RuleSeries) != 1 || rules.RuleSeries[0].RuleKey != "reverse_proxy:test-uid" || len(rules.RuleSeries[0].Series) != 1 || rules.RuleSeries[0].Series[0].Visits != 1 {
		t.Fatalf("规则统计响应 = %#v", rules.Rules)
	}
	var allRules struct {
		SiteSeries []stats.SiteSeries `json:"site_series"`
	}
	requestJSON("/api/stats/rules?kind=reverse_proxy&range=24h", &allRules)
	if len(allRules.SiteSeries) != 1 || allRules.SiteSeries[0].SiteID != 2 || len(allRules.SiteSeries[0].Series) != 1 || allRules.SiteSeries[0].Series[0].Visits != 1 {
		t.Fatalf("站点统计趋势响应 = %#v", allRules.SiteSeries)
	}

	var detail stats.RuleDetail
	requestJSON("/api/stats/rule?rule_key=reverse_proxy:test-uid&range=24h", &detail)
	if detail.Granularity != "30s" || detail.Totals.Visits != 1 || len(detail.TopPaths) != 1 || detail.TopPaths[0].Name != "/api/list" {
		t.Fatalf("规则详情响应 = %#v", detail)
	}

	var hourDetail stats.RuleDetail
	requestJSON("/api/stats/rule?rule_key=reverse_proxy:test-uid&range=1h", &hourDetail)
	if hourDetail.Granularity != "30s" || hourDetail.Totals.Visits != 1 {
		t.Fatalf("最近 1 小时详情响应 = %#v", hourDetail)
	}
}

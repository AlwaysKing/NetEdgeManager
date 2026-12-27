package stats

import (
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"netedgemanager/internal/forward"
)

func TestServiceAggregatesRecentAndRollsUpHourly(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stats.db")
	database, err := OpenDatabase(path)
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()

	base := int64(1_800_000_000)
	now := time.Unix(base+15, 0).Local()
	service := NewService(database, slog.New(slog.NewTextHandler(io.Discard, nil)))
	service.now = func() time.Time { return now }
	service.SetLocationResolver(func(string) string { return "测试地区" })

	records := []forward.ForwardRecord{
		{
			ID: 1, StartedAt: time.Unix(base+5, 0).Local(), Kind: forward.RecordKindReverseProxy,
			RuleKey: "reverse_proxy:one", RuleID: 1, RuleName: "站点 / api", SiteID: 1, SiteName: "站点",
			Client: "203.0.113.1:41000", Target: "http://127.0.0.1:8080", Path: "/api/test?token=1",
			Upload: 100, Download: 900, DurationMS: 120, StatusCode: 200, Result: forward.RecordResultSuccess,
		},
		{
			ID: 2, StartedAt: time.Unix(base+8, 0).Local(), Kind: forward.RecordKindReverseProxy,
			RuleKey: "reverse_proxy:one", RuleID: 1, RuleName: "站点 / api", SiteID: 1, SiteName: "站点",
			Client: "203.0.113.2:42000", Target: "http://127.0.0.1:8080", Path: "/blocked",
			DurationMS: 5, StatusCode: 403, Result: forward.RecordResultBlocked, Reason: "地区限制",
		},
		{
			ID: 4, StartedAt: time.Unix(base+2, 0).Local(), Kind: forward.RecordKindForward,
			RuleKey: "forward:two", RuleID: 2, RuleName: "数据库转发", Protocol: "tcp",
			LocalPort: 5432, Target: "127.0.0.1:5432", Client: "198.51.100.1:50000",
			Upload: 100, Download: 200, Result: forward.RecordResultActive,
		},
		{
			ID: 5, StartedAt: time.Unix(base+10, 0).Local(), Kind: forward.RecordKindForward,
			RuleKey: "forward:two", RuleID: 2, RuleName: "数据库转发", Protocol: "tcp",
			LocalPort: 5432, Target: "127.0.0.1:5432", Client: "198.51.100.2:50001",
			Result: forward.RecordResultBlocked, Detail: "黑名单命中",
		},
		{
			ID: 6, StartedAt: time.Unix(base-120, 0).Local(), Kind: forward.RecordKindReverseProxy,
			RuleKey: "reverse_proxy:one", RuleID: 1, RuleName: "站点 / api", SiteID: 1, SiteName: "站点",
			Client: "203.0.113.3:43000", Upload: 200, Download: 300, StatusCode: 200,
			Result: forward.RecordResultSuccess,
		},
		{
			ID: 7, StartedAt: time.Unix(base-1800, 0).Local(), Kind: forward.RecordKindReverseProxy,
			RuleKey: "reverse_proxy:one", RuleID: 1, RuleName: "站点 / api", SiteID: 1, SiteName: "站点",
			Client: "203.0.113.4:44000", StatusCode: 502, Result: forward.RecordResultFailed,
		},
		// 同一反向代理记录重复投递时只能统计一次。
		{
			ID: 1, StartedAt: time.Unix(base+5, 0).Local(), Kind: forward.RecordKindReverseProxy,
			RuleKey: "reverse_proxy:one", RuleID: 1, RuleName: "站点 / api", SiteID: 1, SiteName: "站点",
			Client: "203.0.113.1:41000", Upload: 100, Download: 900, DurationMS: 120, StatusCode: 200,
			Result: forward.RecordResultSuccess,
		},
	}
	if err := service.processRecords(records, nil, true); err != nil {
		t.Fatalf("processRecords() error = %v", err)
	}
	completedForward := forward.ForwardRecord{
		ID: 4, StartedAt: time.Unix(base+2, 0).Local(), Kind: forward.RecordKindForward,
		RuleKey: "forward:two", RuleID: 2, RuleName: "数据库转发", Protocol: "tcp",
		LocalPort: 5432, Target: "127.0.0.1:5432", Client: "198.51.100.1:50000",
		Upload: 150, Download: 250, DurationMS: 40, Result: forward.RecordResultSuccess,
	}
	if err := service.processRecords([]forward.ForwardRecord{completedForward}, nil, true); err != nil {
		t.Fatalf("processRecords(completed) error = %v", err)
	}
	if err := service.processRecords(records, nil, true); err != nil {
		t.Fatalf("重复 processRecords() error = %v", err)
	}

	recent, err := service.Recent30s(forward.RecordKindReverseProxy, 0, now)
	if err != nil {
		t.Fatalf("Recent30s() error = %v", err)
	}
	ruleRecent := recent.Rules["reverse_proxy:one"]
	if ruleRecent.Visits != 2 || ruleRecent.Upload != 100 || ruleRecent.Download != 900 {
		t.Fatalf("近 30 秒反向代理统计 = %#v", ruleRecent)
	}
	if len(ruleRecent.TopIPs) != 2 || ruleRecent.TopIPs[0].IP != "203.0.113.1" {
		t.Fatalf("Top IP 排序 = %#v", ruleRecent.TopIPs)
	}
	activity, err := service.RecentActivity(forward.RecordKindReverseProxy, 0, now)
	if err != nil {
		t.Fatalf("RecentActivity() error = %v", err)
	}
	ruleActivity := activity.Rules["reverse_proxy:one"]
	if ruleActivity.Visits5m != 3 || ruleActivity.Visits1h != 4 ||
		ruleActivity.Upload5m != 300 || ruleActivity.Download5m != 1200 ||
		ruleActivity.Upload1h != 300 || ruleActivity.Download1h != 1200 {
		t.Fatalf("近 5 分钟/近 1 小时统计 = %#v", ruleActivity)
	}
	if len(ruleActivity.TopIPs1h) != 3 || ruleActivity.TopIPs1h[0].IP != "203.0.113.1" {
		t.Fatalf("近 1 小时 Top IP = %#v", ruleActivity.TopIPs1h)
	}
	forwardActivity, err := service.RecentActivity(forward.RecordKindForward, 0, now)
	if err != nil {
		t.Fatalf("流量转发 RecentActivity() error = %v", err)
	}
	forwardRuleActivity := forwardActivity.Rules["forward:two"]
	if forwardRuleActivity.Visits5m != 2 || forwardRuleActivity.Visits1h != 2 {
		t.Fatalf("流量转发近 5 分钟/近 1 小时统计 = %#v", forwardRuleActivity)
	}

	from := time.Unix(base-60, 0).Local()
	to := time.Unix(base+60, 0).Local()
	reverseAggregates, err := service.RuleAggregates(forward.RecordKindReverseProxy, 0, from, to)
	if err != nil {
		t.Fatalf("RuleAggregates() error = %v", err)
	}
	if len(reverseAggregates) != 1 {
		t.Fatalf("反向代理规则汇总条数 = %d", len(reverseAggregates))
	}
	reverseAggregate := reverseAggregates[0]
	if reverseAggregate.Visits != 2 || reverseAggregate.Success != 1 || reverseAggregate.Blocked != 1 ||
		reverseAggregate.Upload != 100 || reverseAggregate.Download != 900 || reverseAggregate.UV != 2 ||
		reverseAggregate.P95MS != 250 {
		t.Fatalf("反向代理规则汇总 = %#v", reverseAggregate)
	}

	forwardAggregates, err := service.RuleAggregates(forward.RecordKindForward, 0, from, to)
	if err != nil {
		t.Fatalf("流量转发 RuleAggregates() error = %v", err)
	}
	if len(forwardAggregates) != 1 {
		t.Fatalf("流量转发规则汇总条数 = %d", len(forwardAggregates))
	}
	forwardAggregate := forwardAggregates[0]
	if forwardAggregate.Visits != 2 || forwardAggregate.Success != 1 || forwardAggregate.Blocked != 1 ||
		forwardAggregate.Upload != 150 || forwardAggregate.Download != 250 || forwardAggregate.UV != 2 {
		t.Fatalf("流量转发规则汇总 = %#v", forwardAggregate)
	}

	detail, err := service.RuleDetail("reverse_proxy:one", from, to, "auto")
	if err != nil {
		t.Fatalf("RuleDetail() error = %v", err)
	}
	if detail.Granularity != "30s" || len(detail.TopPaths) != 2 || detail.TopPaths[0].Name != "/api/test" {
		t.Fatalf("规则详情 = %#v", detail)
	}
	if len(detail.StatusCodes) != 2 || len(detail.BlockReasons) != 1 || detail.BlockReasons[0].Name != "地区限制" {
		t.Fatalf("状态码或拦截原因 = %#v / %#v", detail.StatusCodes, detail.BlockReasons)
	}
	if len(detail.Regions) != 1 || detail.Regions[0].Name != "测试地区" {
		t.Fatalf("地区分布 = %#v", detail.Regions)
	}

	later := now.Add(25 * time.Hour)
	if err := service.rollup(later); err != nil {
		t.Fatalf("rollup() error = %v", err)
	}
	if err := service.rollup(later); err != nil {
		t.Fatalf("重复 rollup() error = %v", err)
	}
	rolledDetail, err := service.RuleDetail("reverse_proxy:one", from, later, "1h")
	if err != nil {
		t.Fatalf("rollup 后 RuleDetail() error = %v", err)
	}
	if rolledDetail.Totals.Visits != 2 || rolledDetail.Totals.Blocked != 1 || rolledDetail.Totals.Upload != 100 {
		t.Fatalf("rollup 后汇总 = %#v", rolledDetail.Totals)
	}
	if len(rolledDetail.Series) != 1 || rolledDetail.Totals.UV != 4 {
		t.Fatalf("rollup 后趋势 = %#v / UV=%d", rolledDetail.Series, rolledDetail.Totals.UV)
	}
}

func TestEnsureLegacyRuleKey(t *testing.T) {
	forwardRecord := forward.ForwardRecord{Kind: forward.RecordKindForward, RuleID: 7}
	ensureLegacyRuleKey(&forwardRecord)
	if forwardRecord.RuleKey != "forward:legacy:7" {
		t.Fatalf("旧流量转发统计键 = %q", forwardRecord.RuleKey)
	}

	reverseRecord := forward.ForwardRecord{
		Kind:     forward.RecordKindReverseProxy,
		RuleID:   3,
		RuleName: "线上站点 / api",
	}
	ensureLegacyRuleKey(&reverseRecord)
	if reverseRecord.RuleKey != "reverse_proxy:legacy:3" || reverseRecord.SiteName != "线上站点" || reverseRecord.SiteID <= 0 {
		t.Fatalf("旧反向代理统计键 = %#v", reverseRecord)
	}
}

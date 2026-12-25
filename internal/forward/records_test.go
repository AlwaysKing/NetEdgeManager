package forward

import (
	"database/sql"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"netedgemanager/internal/geoip"
)

func TestRecordStoreKeepsLatestRecords(t *testing.T) {
	store := newRecordStore(3)
	for index := 1; index <= 5; index++ {
		store.add(ForwardRecord{RuleName: fmt.Sprintf("rule-%d", index)})
	}

	records := store.snapshot()
	if len(records) != 3 {
		t.Fatalf("len(records) = %d, want 3", len(records))
	}
	if records[0].RuleName != "rule-5" || records[0].ID != 5 {
		t.Fatalf("最新记录 = %#v", records[0])
	}
	if records[0].Protocol != protocolTCP {
		t.Fatalf("默认记录协议 = %q, want tcp", records[0].Protocol)
	}
	if records[2].RuleName != "rule-3" || records[2].ID != 3 {
		t.Fatalf("最旧记录 = %#v", records[2])
	}

	store.clear()
	if records := store.snapshot(); len(records) != 0 {
		t.Fatalf("清空后的记录 = %#v", records)
	}
}

func TestRecordStoreFiltersByTime(t *testing.T) {
	store := newRecordStore(10)
	now := time.Now()
	for index := 4; index >= 1; index-- {
		store.add(ForwardRecord{StartedAt: now.Add(-time.Duration(index) * time.Minute), RuleName: fmt.Sprintf("rule-%d", index)})
	}
	page := store.queryMemory(ForwardRecordQuery{
		Page:     1,
		PageSize: 10,
		StartAt:  now.Add(-150 * time.Second),
	})
	if page.Total != 2 || len(page.Records) != 2 {
		t.Fatalf("开始时间过滤结果 = %#v", page)
	}
	for _, record := range page.Records {
		if record.StartedAt.Before(now.Add(-150 * time.Second)) {
			t.Fatalf("开始时间过滤包含过早记录: %#v", record)
		}
	}
	page = store.queryMemory(ForwardRecordQuery{
		Page:     1,
		PageSize: 10,
		EndAt:    now.Add(-150 * time.Second),
	})
	if page.Total != 2 || len(page.Records) != 2 {
		t.Fatalf("结束时间过滤结果 = %#v", page)
	}
	for _, record := range page.Records {
		if record.StartedAt.After(now.Add(-150 * time.Second)) {
			t.Fatalf("结束时间过滤包含过晚记录: %#v", record)
		}
	}

	startedAt := time.UnixMilli(1700000000123).Add(800 * time.Microsecond)
	endAt := time.UnixMilli(1700000000123).Add(999 * time.Microsecond)
	if !matchesRecordQuery(ForwardRecord{StartedAt: startedAt}, ForwardRecordQuery{EndAt: endAt}) {
		t.Fatal("内存查询应与数据库一样按毫秒比较时间边界")
	}
}

func TestDescribeClientLocation(t *testing.T) {
	locator := fakeGeoLocator{
		"203.0.113.10": {Country: "CN", CountryName: "中国", Subdivision: "SH", SubdivisionName: "Shanghai"},
		"198.51.100.8": {Country: "US", CountryName: "美国"},
	}
	tests := []struct {
		name     string
		address  string
		locator  geoip.Locator
		wantText string
		wantType string
	}{
		{name: "局域网", address: net.JoinHostPort("192.168.100.1", "50000"), locator: locator, wantText: "局域网", wantType: ClientLocationTypePrivate},
		{name: "国内", address: net.JoinHostPort("203.0.113.10", "41000"), locator: locator, wantText: "上海", wantType: ClientLocationTypeDomestic},
		{name: "国外", address: net.JoinHostPort("198.51.100.8", "42000"), locator: locator, wantText: "美国", wantType: ClientLocationTypeForeign},
		{name: "未命中", address: net.JoinHostPort("203.0.113.20", "43000"), locator: locator, wantText: "未知", wantType: ClientLocationTypeUnknown},
		{name: "无数据库", address: net.JoinHostPort("203.0.113.10", "41000"), locator: nil, wantText: "未知", wantType: ClientLocationTypeUnknown},
		{name: "无效地址", address: "invalid", locator: locator, wantText: "未知", wantType: ClientLocationTypeUnknown},
	}
	for _, test := range tests {
		text, locationType := describeClientLocation(test.address, test.locator)
		if text != test.wantText || locationType != test.wantType {
			t.Fatalf("%s describeClientLocation() = (%q, %q), want (%q, %q)", test.name, text, locationType, test.wantText, test.wantType)
		}
	}
}

func TestManagerRecordsRefreshClientLocation(t *testing.T) {
	manager := NewManager(nil)
	defer manager.Close()
	manager.logs.AddCompleted(ForwardRecord{Client: net.JoinHostPort("203.0.113.10", "41000")})

	manager.SetGeoIP(fakeGeoLocator{
		"203.0.113.10": {Country: "CN", CountryName: "中国", Subdivision: "GD"},
	})
	records := manager.Records()
	if len(records) != 1 || records[0].ClientLocation != "广东" || records[0].ClientLocationType != ClientLocationTypeDomestic {
		t.Fatalf("国内归属地 = %#v", records)
	}

	manager.SetGeoIP(fakeGeoLocator{
		"203.0.113.10": {Country: "US", CountryName: "美国"},
	})
	records = manager.Records()
	if len(records) != 1 || records[0].ClientLocation != "美国" || records[0].ClientLocationType != ClientLocationTypeForeign {
		t.Fatalf("更新数据库后的归属地 = %#v", records)
	}
}

func TestManagerAddsReverseProxyRecord(t *testing.T) {
	manager := NewManager(nil)
	defer manager.Close()
	id := manager.AddRecord(ForwardRecord{Kind: RecordKindReverseProxy, RuleID: 3, RuleName: "站点 / api", LocalPort: 8443, Result: RecordResultRedirect, Detail: "访问认证跳转"})
	if id == 0 {
		t.Fatalf("AddRecord() 返回空 ID")
	}
	page, err := manager.QueryRecords(ForwardRecordQuery{Page: 1, PageSize: 10, Kind: RecordKindReverseProxy})
	if err != nil || page.Total != 1 || page.Records[0].Kind != RecordKindReverseProxy || page.Records[0].Result != RecordResultRedirect {
		t.Fatalf("反向代理记录 = %#v err=%v", page, err)
	}
}

func TestDatabaseRecordStorePersistsAndUpdates(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "records.db")
	database, err := OpenRecordDatabase(databasePath)
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	store := newDatabaseRecordStore(database)
	id, err := store.add(ForwardRecord{StartedAt: time.Now(), Protocol: protocolUDP, RuleID: 1, RuleName: "database", LocalPort: 8080, Client: "127.0.0.1:41000", Target: "127.0.0.1:9000", Result: RecordResultActive})
	if err != nil {
		t.Fatalf("add() error = %v", err)
	}
	if err := store.update(id, 100, 200, 5000, RecordResultSuccess, ""); err != nil {
		t.Fatalf("update() error = %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("database.Close() error = %v", err)
	}

	reopened, err := OpenRecordDatabase(databasePath)
	if err != nil {
		t.Fatalf("重新打开数据库失败: %v", err)
	}
	defer reopened.Close()
	page, err := newDatabaseRecordStore(reopened).query(ForwardRecordQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("query() error = %v", err)
	}
	if len(page.Records) != 1 || page.Total != 1 || page.AllTotal != 1 {
		t.Fatalf("持久化记录 = %#v", page)
	}
	record := page.Records[0]
	if record.ID != id || record.Protocol != protocolUDP || record.Upload != 100 || record.Download != 200 || record.DurationMS != 5000 || record.Result != RecordResultSuccess {
		t.Fatalf("持久化后的记录 = %#v", record)
	}
}

func TestDatabaseRecordStoreRecoversActiveRecords(t *testing.T) {
	database, err := OpenRecordDatabase(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()
	store := newDatabaseRecordStore(database)
	if _, err := store.add(ForwardRecord{StartedAt: time.Now(), RuleName: "active", Result: RecordResultActive}); err != nil {
		t.Fatalf("add() error = %v", err)
	}
	if err := store.recoverActive(); err != nil {
		t.Fatalf("recoverActive() error = %v", err)
	}
	page, err := store.query(ForwardRecordQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("query() error = %v", err)
	}
	if len(page.Records) != 1 || page.Records[0].Result != RecordResultClosed || !strings.Contains(page.Records[0].Detail, "服务重启") {
		t.Fatalf("重启恢复后的记录 = %#v", page.Records)
	}
}

func TestDatabaseRecordStoreRetentionPolicy(t *testing.T) {
	database, err := OpenRecordDatabase(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()
	store := newDatabaseRecordStore(database)
	now := time.Now()
	for index := range 4 {
		if _, err := store.add(ForwardRecord{StartedAt: now.AddDate(0, -4, 0).Add(time.Duration(index) * time.Minute), RuleName: fmt.Sprintf("old-%d", index), Result: RecordResultSuccess}); err != nil {
			t.Fatal(err)
		}
	}
	for index := range 3 {
		if _, err := store.add(ForwardRecord{StartedAt: now.AddDate(0, -1, 0).Add(time.Duration(index) * time.Minute), RuleName: fmt.Sprintf("recent-%d", index), Result: RecordResultSuccess}); err != nil {
			t.Fatal(err)
		}
	}

	deleted, err := store.maintainRetention(now, 7)
	if err != nil || deleted != 0 {
		t.Fatalf("未超过数量上限时不应清理: deleted=%d err=%v", deleted, err)
	}
	deleted, err = store.maintainRetention(now, 6)
	if err != nil || deleted != 1 {
		t.Fatalf("超过数量上限时应删除最旧记录: deleted=%d err=%v", deleted, err)
	}
	deleted, err = store.maintainRetention(now, 2)
	if err != nil || deleted != 3 {
		t.Fatalf("清理旧记录时不应删除三个月内记录: deleted=%d err=%v", deleted, err)
	}

	page, err := store.query(ForwardRecordQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("query() error = %v", err)
	}
	if page.Total != 3 {
		t.Fatalf("保留的三个月内记录数 = %d, want 3", page.Total)
	}
	for _, record := range page.Records {
		if !strings.HasPrefix(record.RuleName, "recent-") {
			t.Fatalf("不应保留超过三个月且超过数量上限的记录: %#v", record)
		}
	}
}

func TestDatabaseRecordStoreQueryPagingAndFilters(t *testing.T) {
	database, err := OpenRecordDatabase(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()
	store := newDatabaseRecordStore(database)
	now := time.Now()
	records := []ForwardRecord{
		{StartedAt: now.Add(-4 * time.Minute), RuleID: 1, RuleName: "alpha", LocalPort: 8080, Client: "192.168.1.2:40000", Target: "127.0.0.1:9000", Result: RecordResultSuccess},
		{StartedAt: now.Add(-3 * time.Minute), RuleID: 2, RuleName: "beta", LocalPort: 8081, Client: "10.0.0.2:40001", Target: "127.0.0.1:9001", Result: RecordResultFailed, Detail: "connection refused"},
		{StartedAt: now.Add(-2 * time.Minute), RuleID: 1, RuleName: "alpha", LocalPort: 8080, Client: "192.168.1.3:40002", Target: "127.0.0.1:9000", Result: RecordResultActive},
		{StartedAt: now.Add(-time.Minute), RuleID: 2, RuleName: "beta", LocalPort: 8081, Client: "10.0.0.3:40003", Target: "127.0.0.1:9001", Result: RecordResultSuccess},
	}
	for _, record := range records {
		if _, err := store.add(record); err != nil {
			t.Fatal(err)
		}
	}

	page, err := store.query(ForwardRecordQuery{Page: 1, PageSize: 2})
	if err != nil {
		t.Fatalf("query() error = %v", err)
	}
	if page.Total != 4 || page.AllTotal != 4 || page.Page != 1 || len(page.Records) != 2 || page.Records[0].RuleName != "beta" {
		t.Fatalf("分页结果 = %#v", page)
	}
	if len(page.RuleOptions) != 2 {
		t.Fatalf("规则筛选选项 = %#v", page.RuleOptions)
	}

	filtered, err := store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Result: RecordResultActive})
	if err != nil || filtered.Total != 1 || filtered.Records[0].RuleID != 1 {
		t.Fatalf("按状态过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Rule: "2"})
	if err != nil || filtered.Total != 2 {
		t.Fatalf("按规则 ID 过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Rule: "port:8080", Keyword: "192.168.1.3"})
	if err != nil || filtered.Total != 1 || filtered.Records[0].Client != "192.168.1.3:40002" {
		t.Fatalf("按端口和关键词过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Keyword: "成功"})
	if err != nil || filtered.Total != 2 {
		t.Fatalf("按中文状态过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{
		Page:     1,
		PageSize: 10,
		StartAt:  now.Add(-150 * time.Second),
		EndAt:    now.Add(-30 * time.Second),
	})
	if err != nil || filtered.Total != 2 {
		t.Fatalf("按时间范围过滤 = %#v err=%v", filtered, err)
	}
}

func TestDatabaseRecordStoreKindsAndRuleFilters(t *testing.T) {
	database, err := OpenRecordDatabase(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()
	store := newDatabaseRecordStore(database)
	now := time.Now()
	records := []ForwardRecord{
		{StartedAt: now.Add(-2 * time.Minute), Kind: RecordKindForward, RuleID: 1, RuleName: "流量规则", LocalPort: 8080, Result: RecordResultSuccess},
		{StartedAt: now.Add(-time.Minute), Kind: RecordKindReverseProxy, RuleID: 1, RuleName: "记录站点 / api", LocalPort: 9090, Result: RecordResultRedirect, Detail: "访问认证跳转"},
		{StartedAt: now, Kind: RecordKindReverseProxy, RuleID: 0, RuleName: "记录站点 / 未匹配规则", LocalPort: 9090, Result: RecordResultNotFound, Detail: "未匹配子域名规则"},
		{StartedAt: now.Add(time.Minute), Kind: RecordKindAuth, RuleID: 9, RuleName: "访问认证", LocalPort: 9090, Target: "https://www.a.com/private", Result: RecordResultSuccess, Detail: "访问认证页面"},
	}
	for _, record := range records {
		if _, err := store.add(record); err != nil {
			t.Fatalf("add() error = %v", err)
		}
	}

	page, err := store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Kind: RecordKindReverseProxy})
	if err != nil || page.Total != 2 || len(page.RuleOptions) != 4 {
		t.Fatalf("按类型过滤 = %#v err=%v", page, err)
	}
	filtered, err := store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Rule: "reverse_proxy:1:9090"})
	if err != nil || filtered.Total != 1 || filtered.Records[0].Result != RecordResultRedirect {
		t.Fatalf("按反向代理规则过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Rule: "reverse_proxy:0:9090:记录站点 / 未匹配规则"})
	if err != nil || filtered.Total != 1 || filtered.Records[0].Result != RecordResultNotFound {
		t.Fatalf("按反向代理兜底规则过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Rule: "1"})
	if err != nil || filtered.Total != 1 || filtered.Records[0].Kind != RecordKindForward {
		t.Fatalf("按旧版规则 ID 过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Keyword: "反向代理"})
	if err != nil || filtered.Total != 2 {
		t.Fatalf("按类型关键词过滤 = %#v err=%v", filtered, err)
	}
	filtered, err = store.query(ForwardRecordQuery{Page: 1, PageSize: 10, Kind: RecordKindAuth, Rule: "auth:9:9090"})
	if err != nil || filtered.Total != 1 || filtered.Records[0].Target != "https://www.a.com/private" {
		t.Fatalf("认证记录过滤 = %#v err=%v", filtered, err)
	}
}

func TestDatabaseRecordStoreMigratesKindColumn(t *testing.T) {
	databasePath := filepath.Join(t.TempDir(), "records.db")
	legacy, err := sql.Open("sqlite", databasePath)
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	if _, err := legacy.Exec(`CREATE TABLE forward_records (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		started_at INTEGER NOT NULL,
		rule_id INTEGER NOT NULL,
		rule_name TEXT NOT NULL,
		local_port INTEGER NOT NULL,
		client TEXT NOT NULL,
		target TEXT NOT NULL,
		upload INTEGER NOT NULL DEFAULT 0,
		download INTEGER NOT NULL DEFAULT 0,
		duration_ms INTEGER NOT NULL DEFAULT 0,
		result TEXT NOT NULL,
		detail TEXT NOT NULL DEFAULT ''
	)`); err != nil {
		t.Fatalf("创建旧版记录表失败: %v", err)
	}
	if _, err := legacy.Exec(
		`INSERT INTO forward_records (started_at, rule_id, rule_name, local_port, client, target, result) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		time.Now().UnixMilli(),
		1,
		"旧记录",
		8080,
		"127.0.0.1:40000",
		"127.0.0.1:9000",
		RecordResultSuccess,
	); err != nil {
		t.Fatalf("写入旧版记录失败: %v", err)
	}
	if err := legacy.Close(); err != nil {
		t.Fatalf("关闭旧版数据库失败: %v", err)
	}

	database, err := OpenRecordDatabase(databasePath)
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()
	page, err := newDatabaseRecordStore(database).query(ForwardRecordQuery{Page: 1, PageSize: 10})
	if err != nil || page.Total != 1 || page.Records[0].Kind != RecordKindForward || page.Records[0].Protocol != protocolTCP {
		t.Fatalf("迁移后的旧记录 = %#v err=%v", page, err)
	}
}

func TestSeparatedDatabasesAllowConcurrentConfigAndRecordWrites(t *testing.T) {
	directory := t.TempDir()
	database, err := OpenDatabase(filepath.Join(directory, "config.db"))
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()
	recordDatabase, err := OpenRecordDatabase(filepath.Join(directory, "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer recordDatabase.Close()
	store := newDatabaseRecordStore(recordDatabase)
	recordID, err := store.add(ForwardRecord{StartedAt: time.Now(), RuleName: "concurrent", Result: RecordResultActive})
	if err != nil {
		t.Fatalf("add() error = %v", err)
	}

	var waitGroup sync.WaitGroup
	errorsCh := make(chan error, 200)
	for range 4 {
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for index := range 25 {
				if err := store.update(recordID, int64(index), int64(index*2), int64(index*100), RecordResultActive, ""); err != nil {
					errorsCh <- err
				}
			}
		}()
		waitGroup.Add(1)
		go func() {
			defer waitGroup.Done()
			for range 25 {
				if err := database.SaveConfig(Config{AdminPort: defaultAdminPort}); err != nil {
					errorsCh <- err
				}
			}
		}()
	}
	waitGroup.Wait()
	close(errorsCh)
	for writeErr := range errorsCh {
		t.Fatalf("独立数据库并发写入失败: %v", writeErr)
	}
}

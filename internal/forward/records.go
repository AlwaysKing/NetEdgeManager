package forward

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"netedgemanager/internal/geoip"
)

const (
	RecordResultActive   = "active"
	RecordResultSuccess  = "success"
	RecordResultFailed   = "failed"
	RecordResultBlocked  = "blocked"
	RecordResultClosed   = "closed"
	RecordResultRedirect = "redirect"
	RecordResultNotFound = "not_found"

	RecordKindForward      = "forward"
	RecordKindReverseProxy = "reverse_proxy"
	RecordKindAuth         = "auth"

	ClientLocationTypePrivate  = "private"
	ClientLocationTypeDomestic = "domestic"
	ClientLocationTypeForeign  = "foreign"
	ClientLocationTypeUnknown  = "unknown"

	defaultRecordPageSize = 10
	maxRecordPageSize     = 100
	maxForwardRecords     = 500
)

var recordResultLabels = map[string]string{
	RecordResultActive:   "进行中",
	RecordResultSuccess:  "成功",
	RecordResultFailed:   "失败",
	RecordResultBlocked:  "已拦截",
	RecordResultClosed:   "已关闭",
	RecordResultRedirect: "跳转",
	RecordResultNotFound: "未找到",
}

var recordKindLabels = map[string]string{
	RecordKindForward:      "流量转发",
	RecordKindReverseProxy: "反向代理",
	RecordKindAuth:         "认证",
}

func normalizedRecordKind(kind string) string {
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return RecordKindForward
	}
	return kind
}

func normalizedRecordProtocol(protocol string) string {
	if strings.EqualFold(strings.TrimSpace(protocol), protocolUDP) {
		return protocolUDP
	}
	return protocolTCP
}

// ForwardRecord 描述一次流量转发连接或反向代理请求的处理结果。
type ForwardRecord struct {
	ID                 uint64    `json:"id"`
	StartedAt          time.Time `json:"started_at"`
	Kind               string    `json:"kind"`
	Protocol           string    `json:"protocol,omitempty"`
	RuleID             int       `json:"rule_id"`
	RuleName           string    `json:"rule_name"`
	RuleKey            string    `json:"rule_key,omitempty"`
	SiteID             int       `json:"site_id,omitempty"`
	SiteName           string    `json:"site_name,omitempty"`
	StatusCode         int       `json:"status_code,omitempty"`
	Path               string    `json:"path,omitempty"`
	Reason             string    `json:"reason,omitempty"`
	LocalPort          int       `json:"local_port"`
	Client             string    `json:"client"`
	ClientLocation     string    `json:"client_location,omitempty"`
	ClientLocationType string    `json:"client_location_type,omitempty"`
	Target             string    `json:"target"`
	Upload             int64     `json:"upload"`
	Download           int64     `json:"download"`
	DurationMS         int64     `json:"duration_ms"`
	Result             string    `json:"result"`
	Detail             string    `json:"detail,omitempty"`
}

// ForwardRecordQuery 描述转发记录的分页和筛选条件。
type ForwardRecordQuery struct {
	Page     int
	PageSize int
	Keyword  string
	Result   string
	Rule     string
	Kind     string
	StartAt  time.Time
	EndAt    time.Time
}

// ForwardRecordPage 描述一页转发记录及相关统计。
type ForwardRecordPage struct {
	Records     []ForwardRecord    `json:"records"`
	Total       int                `json:"total"`
	AllTotal    int                `json:"all_total"`
	Page        int                `json:"page"`
	PageSize    int                `json:"page_size"`
	RuleOptions []RecordRuleOption `json:"rule_options"`
}

// RecordRuleOption 描述记录筛选下拉中的规则选项。
type RecordRuleOption struct {
	Kind      string `json:"kind"`
	RuleID    int    `json:"rule_id"`
	RuleName  string `json:"rule_name"`
	LocalPort int    `json:"local_port"`
	Value     string `json:"value"`
}

func describeClientLocation(address string, locator geoip.Locator) (string, string) {
	ip := clientIPFromAddress(address)
	if ip == nil {
		return "未知", ClientLocationTypeUnknown
	}
	if isPrivateIP(ip) {
		return "局域网", ClientLocationTypePrivate
	}
	if locator == nil {
		return "未知", ClientLocationTypeUnknown
	}
	location, ok := locator.Lookup(ip)
	if !ok {
		return "未知", ClientLocationTypeUnknown
	}
	label := location.DisplayName()
	if label == "" {
		return "未知", ClientLocationTypeUnknown
	}
	if location.IsDomestic() {
		return label, ClientLocationTypeDomestic
	}
	return label, ClientLocationTypeForeign
}

func clientIPFromAddress(address string) net.IP {
	host := strings.TrimSpace(address)
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		host = parsedHost
	}
	host = strings.Trim(host, "[]")
	if index := strings.LastIndex(host, "%"); index >= 0 {
		host = host[:index]
	}
	return net.ParseIP(host)
}

type recordStore struct {
	mu       sync.Mutex
	limit    int
	nextID   uint64
	records  []ForwardRecord
	database *RecordDatabase
}

func newRecordStore(limit int) *recordStore {
	if limit < 1 {
		limit = 1
	}
	return &recordStore{limit: limit, records: make([]ForwardRecord, 0, limit)}
}

func newDatabaseRecordStore(database *RecordDatabase) *recordStore {
	return &recordStore{database: database}
}

func (store *recordStore) add(record ForwardRecord) (uint64, error) {
	if record.StartedAt.IsZero() {
		record.StartedAt = time.Now()
	}
	record.Kind = normalizedRecordKind(record.Kind)
	record.Protocol = normalizedRecordProtocol(record.Protocol)
	if store.database != nil {
		result, err := store.database.sqlDB.Exec(
			`INSERT INTO forward_records (started_at, kind, protocol, rule_id, rule_name, rule_key, site_id, site_name, status_code, path, reason, local_port, client, target, upload, download, duration_ms, result, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			record.StartedAt.UnixMilli(),
			record.Kind,
			record.Protocol,
			record.RuleID,
			record.RuleName,
			record.RuleKey,
			record.SiteID,
			record.SiteName,
			record.StatusCode,
			record.Path,
			record.Reason,
			record.LocalPort,
			record.Client,
			record.Target,
			record.Upload,
			record.Download,
			record.DurationMS,
			record.Result,
			record.Detail,
		)
		if err != nil {
			return 0, fmt.Errorf("写入转发记录失败: %w", err)
		}
		id, err := result.LastInsertId()
		if err != nil {
			return 0, fmt.Errorf("读取转发记录 ID 失败: %w", err)
		}
		return uint64(id), nil
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	store.nextID++
	record.ID = store.nextID
	if len(store.records) == store.limit {
		copy(store.records, store.records[1:])
		store.records[len(store.records)-1] = record
		return record.ID, nil
	}
	store.records = append(store.records, record)
	return record.ID, nil
}

func (store *recordStore) update(id uint64, upload int64, download int64, durationMS int64, result string, detail string) error {
	if id == 0 {
		return nil
	}
	if store.database != nil {
		_, err := store.database.sqlDB.Exec(
			`UPDATE forward_records SET upload = ?, download = ?, duration_ms = ?, result = ?, detail = ? WHERE id = ?`,
			upload,
			download,
			durationMS,
			result,
			detail,
			int64(id),
		)
		if err != nil {
			return fmt.Errorf("更新转发记录失败: %w", err)
		}
		return nil
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	for index := range store.records {
		if store.records[index].ID == id {
			store.records[index].Upload = upload
			store.records[index].Download = download
			store.records[index].DurationMS = durationMS
			store.records[index].Result = result
			store.records[index].Detail = detail
			return nil
		}
	}
	return nil
}

func (store *recordStore) snapshot() []ForwardRecord {
	store.mu.Lock()
	defer store.mu.Unlock()
	records := make([]ForwardRecord, len(store.records))
	for index, record := range store.records {
		records[len(store.records)-1-index] = record
	}
	return records
}

func (store *recordStore) maxID() (uint64, error) {
	if store.database != nil {
		var maxID int64
		if err := store.database.sqlDB.QueryRow(`SELECT COALESCE(MAX(id), 0) FROM forward_records`).Scan(&maxID); err != nil {
			return 0, fmt.Errorf("读取转发记录最大 ID 失败: %w", err)
		}
		return uint64(maxID), nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.nextID, nil
}

func (store *recordStore) recordsAfterID(afterID uint64, limit int) ([]ForwardRecord, error) {
	if limit < 1 {
		limit = 500
	}
	if store.database != nil {
		rows, err := store.database.sqlDB.Query(
			`SELECT id, started_at, kind, protocol, rule_id, rule_name, rule_key, site_id, site_name, status_code, path, reason, local_port, client, target, upload, download, duration_ms, result, detail FROM forward_records WHERE id > ? ORDER BY id ASC LIMIT ?`,
			int64(afterID),
			limit,
		)
		if err != nil {
			return nil, fmt.Errorf("读取增量转发记录失败: %w", err)
		}
		defer rows.Close()
		records := make([]ForwardRecord, 0, limit)
		for rows.Next() {
			var record ForwardRecord
			var startedAt int64
			if err := rows.Scan(&record.ID, &startedAt, &record.Kind, &record.Protocol, &record.RuleID, &record.RuleName, &record.RuleKey, &record.SiteID, &record.SiteName, &record.StatusCode, &record.Path, &record.Reason, &record.LocalPort, &record.Client, &record.Target, &record.Upload, &record.Download, &record.DurationMS, &record.Result, &record.Detail); err != nil {
				return nil, fmt.Errorf("读取增量转发记录失败: %w", err)
			}
			record.StartedAt = time.UnixMilli(startedAt)
			record.Kind = normalizedRecordKind(record.Kind)
			record.Protocol = normalizedRecordProtocol(record.Protocol)
			records = append(records, record)
		}
		if err := rows.Err(); err != nil {
			return nil, fmt.Errorf("遍历增量转发记录失败: %w", err)
		}
		return records, nil
	}

	store.mu.Lock()
	snapshot := append([]ForwardRecord(nil), store.records...)
	store.mu.Unlock()
	sort.Slice(snapshot, func(left, right int) bool {
		return snapshot[left].ID < snapshot[right].ID
	})
	records := make([]ForwardRecord, 0, limit)
	for _, record := range snapshot {
		if record.ID <= afterID {
			continue
		}
		records = append(records, record)
		if len(records) >= limit {
			break
		}
	}
	return records, nil
}

// LoadRecordsAfterID 按记录 ID 升序读取转发记录，供统计服务回补使用。
func LoadRecordsAfterID(database *RecordDatabase, afterID uint64, limit int) ([]ForwardRecord, error) {
	if database == nil {
		return nil, nil
	}
	store := newDatabaseRecordStore(database)
	return store.recordsAfterID(afterID, limit)
}

func (store *recordStore) upsertBatch(records []ForwardRecord) error {
	if len(records) == 0 {
		return nil
	}
	if store.database != nil {
		transaction, err := store.database.sqlDB.Begin()
		if err != nil {
			return fmt.Errorf("开始转发记录事务失败: %w", err)
		}
		defer transaction.Rollback()
		statement, err := transaction.Prepare(
			`INSERT INTO forward_records (id, started_at, kind, protocol, rule_id, rule_name, rule_key, site_id, site_name, status_code, path, reason, local_port, client, target, upload, download, duration_ms, result, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET started_at = excluded.started_at, kind = excluded.kind, protocol = excluded.protocol, rule_id = excluded.rule_id, rule_name = excluded.rule_name, rule_key = excluded.rule_key, site_id = excluded.site_id, site_name = excluded.site_name, status_code = excluded.status_code, path = excluded.path, reason = excluded.reason, local_port = excluded.local_port, client = excluded.client, target = excluded.target, upload = excluded.upload, download = excluded.download, duration_ms = excluded.duration_ms, result = excluded.result, detail = excluded.detail`,
		)
		if err != nil {
			return fmt.Errorf("准备转发记录写入失败: %w", err)
		}
		for _, record := range records {
			if record.StartedAt.IsZero() {
				record.StartedAt = time.Now()
			}
			record.Kind = normalizedRecordKind(record.Kind)
			record.Protocol = normalizedRecordProtocol(record.Protocol)
			if _, err := statement.Exec(
				int64(record.ID),
				record.StartedAt.UnixMilli(),
				record.Kind,
				record.Protocol,
				record.RuleID,
				record.RuleName,
				record.RuleKey,
				record.SiteID,
				record.SiteName,
				record.StatusCode,
				record.Path,
				record.Reason,
				record.LocalPort,
				record.Client,
				record.Target,
				record.Upload,
				record.Download,
				record.DurationMS,
				record.Result,
				record.Detail,
			); err != nil {
				statement.Close()
				return fmt.Errorf("批量写入转发记录失败: %w", err)
			}
		}
		if err := statement.Close(); err != nil {
			return fmt.Errorf("关闭转发记录写入语句失败: %w", err)
		}
		if err := transaction.Commit(); err != nil {
			return fmt.Errorf("提交转发记录事务失败: %w", err)
		}
		return nil
	}

	store.mu.Lock()
	defer store.mu.Unlock()
	for _, record := range records {
		if record.ID == 0 {
			store.nextID++
			record.ID = store.nextID
		}
		record.Protocol = normalizedRecordProtocol(record.Protocol)
		if record.ID > store.nextID {
			store.nextID = record.ID
		}
		found := -1
		for index := range store.records {
			if store.records[index].ID == record.ID {
				found = index
				break
			}
		}
		if found >= 0 {
			store.records[found] = record
			continue
		}
		if len(store.records) == store.limit {
			copy(store.records, store.records[1:])
			store.records[len(store.records)-1] = record
		} else {
			store.records = append(store.records, record)
		}
	}
	return nil
}

func (store *recordStore) query(query ForwardRecordQuery) (ForwardRecordPage, error) {
	page, pageSize := normalizeRecordPage(query.Page, query.PageSize)
	query.Page = page
	query.PageSize = pageSize

	if store.database != nil {
		return store.queryDatabase(query)
	}
	return store.queryMemory(query), nil
}

func (store *recordStore) queryMemory(query ForwardRecordQuery) ForwardRecordPage {
	store.mu.Lock()
	allRecords := append([]ForwardRecord(nil), store.records...)
	store.mu.Unlock()

	filtered := make([]ForwardRecord, 0, len(allRecords))
	for index := len(allRecords) - 1; index >= 0; index-- {
		if matchesRecordQuery(allRecords[index], query) {
			filtered = append(filtered, allRecords[index])
		}
	}
	ruleOptions := collectRuleOptions(allRecords)

	total := len(filtered)
	page := clampRecordPage(query.Page, query.PageSize, total)
	start := (page - 1) * query.PageSize
	end := start + query.PageSize
	if start > total {
		start = total
	}
	if end > total {
		end = total
	}
	records := make([]ForwardRecord, end-start)
	copy(records, filtered[start:end])
	return ForwardRecordPage{Records: records, Total: total, AllTotal: len(allRecords), Page: page, PageSize: query.PageSize, RuleOptions: ruleOptions}
}

func (store *recordStore) queryDatabase(query ForwardRecordQuery) (ForwardRecordPage, error) {
	whereClause, args := buildRecordWhere(query)
	var allTotal int
	if err := store.database.sqlDB.QueryRow(`SELECT COUNT(*) FROM forward_records`).Scan(&allTotal); err != nil {
		return ForwardRecordPage{}, fmt.Errorf("统计转发记录失败: %w", err)
	}
	var total int
	if err := store.database.sqlDB.QueryRow(`SELECT COUNT(*) FROM forward_records `+whereClause, args...).Scan(&total); err != nil {
		return ForwardRecordPage{}, fmt.Errorf("筛选转发记录失败: %w", err)
	}
	page := clampRecordPage(query.Page, query.PageSize, total)
	offset := (page - 1) * query.PageSize

	queryArgs := append(append([]any(nil), args...), query.PageSize, offset)
	rows, err := store.database.sqlDB.Query(
		`SELECT id, started_at, kind, protocol, rule_id, rule_name, rule_key, site_id, site_name, status_code, path, reason, local_port, client, target, upload, download, duration_ms, result, detail FROM forward_records `+whereClause+` ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?`,
		queryArgs...,
	)
	if err != nil {
		return ForwardRecordPage{}, fmt.Errorf("查询转发记录失败: %w", err)
	}
	defer rows.Close()

	records := make([]ForwardRecord, 0, query.PageSize)
	for rows.Next() {
		var record ForwardRecord
		var startedAt int64
		if err := rows.Scan(&record.ID, &startedAt, &record.Kind, &record.Protocol, &record.RuleID, &record.RuleName, &record.RuleKey, &record.SiteID, &record.SiteName, &record.StatusCode, &record.Path, &record.Reason, &record.LocalPort, &record.Client, &record.Target, &record.Upload, &record.Download, &record.DurationMS, &record.Result, &record.Detail); err != nil {
			return ForwardRecordPage{}, fmt.Errorf("读取转发记录失败: %w", err)
		}
		record.StartedAt = time.UnixMilli(startedAt)
		record.Kind = normalizedRecordKind(record.Kind)
		record.Protocol = normalizedRecordProtocol(record.Protocol)
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return ForwardRecordPage{}, fmt.Errorf("读取转发记录失败: %w", err)
	}
	if err := rows.Close(); err != nil {
		return ForwardRecordPage{}, fmt.Errorf("关闭转发记录结果集失败: %w", err)
	}

	ruleOptions, err := store.queryRuleOptions()
	if err != nil {
		return ForwardRecordPage{}, err
	}
	return ForwardRecordPage{Records: records, Total: total, AllTotal: allTotal, Page: page, PageSize: query.PageSize, RuleOptions: ruleOptions}, nil
}

func (store *recordStore) queryRuleOptions() ([]RecordRuleOption, error) {
	rows, err := store.database.sqlDB.Query(
		`SELECT r.kind, r.rule_id, r.rule_name, r.local_port FROM forward_records r JOIN (SELECT MAX(id) AS id FROM forward_records GROUP BY kind, rule_id, CASE WHEN rule_id = 0 THEN rule_name ELSE '' END, local_port) latest ON latest.id = r.id ORDER BY r.local_port, r.kind, r.rule_id`,
	)
	if err != nil {
		return nil, fmt.Errorf("查询记录规则选项失败: %w", err)
	}
	defer rows.Close()

	options := make([]RecordRuleOption, 0)
	for rows.Next() {
		var option RecordRuleOption
		if err := rows.Scan(&option.Kind, &option.RuleID, &option.RuleName, &option.LocalPort); err != nil {
			return nil, fmt.Errorf("读取记录规则选项失败: %w", err)
		}
		option.Kind = normalizedRecordKind(option.Kind)
		option.Value = recordRuleOptionValue(option.Kind, option.RuleID, option.RuleName, option.LocalPort)
		options = append(options, option)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("读取记录规则选项失败: %w", err)
	}
	return options, nil
}

func (store *recordStore) clear() error {
	if store.database != nil {
		if _, err := store.database.sqlDB.Exec(`DELETE FROM forward_records`); err != nil {
			return fmt.Errorf("清空转发记录失败: %w", err)
		}
		return nil
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.records = store.records[:0]
	return nil
}

func (store *recordStore) recoverActive() error {
	if store.database == nil {
		return nil
	}
	_, err := store.database.sqlDB.Exec(
		`UPDATE forward_records SET result = ?, detail = ? WHERE result = ?`,
		RecordResultClosed,
		"服务重启时连接已中断",
		RecordResultActive,
	)
	if err != nil {
		return fmt.Errorf("恢复中断的转发记录失败: %w", err)
	}
	return nil
}

func (store *recordStore) maintainRetention(now time.Time, maxRecords int) (int64, error) {
	if store.database == nil {
		return 0, nil
	}
	if maxRecords < 1 {
		maxRecords = recordRetentionLimit
	}
	var total int
	if err := store.database.sqlDB.QueryRow(`SELECT COUNT(*) FROM forward_records`).Scan(&total); err != nil {
		return 0, fmt.Errorf("统计转发记录失败: %w", err)
	}
	if total <= maxRecords {
		return 0, nil
	}
	cutoff := now.AddDate(0, -recordRetentionMonths, 0).UnixMilli()
	result, err := store.database.sqlDB.Exec(
		`DELETE FROM forward_records WHERE id IN (SELECT id FROM forward_records WHERE started_at < ? ORDER BY started_at ASC, id ASC LIMIT ?)`,
		cutoff,
		total-maxRecords,
	)
	if err != nil {
		return 0, fmt.Errorf("清理过期转发记录失败: %w", err)
	}
	deleted, err := result.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("读取清理结果失败: %w", err)
	}
	return deleted, nil
}

func normalizeRecordPage(page int, pageSize int) (int, int) {
	if page < 1 {
		page = 1
	}
	if pageSize < 1 {
		pageSize = defaultRecordPageSize
	}
	if pageSize > maxRecordPageSize {
		pageSize = maxRecordPageSize
	}
	return page, pageSize
}

func clampRecordPage(page int, pageSize int, total int) int {
	totalPages := (total + pageSize - 1) / pageSize
	if totalPages == 0 {
		return 1
	}
	if page > totalPages {
		return totalPages
	}
	return page
}

func buildRecordWhere(query ForwardRecordQuery) (string, []any) {
	conditions := make([]string, 0, 4)
	args := make([]any, 0, 16)

	keyword := strings.ToLower(strings.TrimSpace(query.Keyword))
	if keyword != "" {
		like := "%" + escapeLikePattern(keyword) + "%"
		parts := []string{
			`LOWER(rule_name) LIKE ? ESCAPE '\'`,
			`CAST(rule_id AS TEXT) LIKE ? ESCAPE '\'`,
			`CAST(local_port AS TEXT) LIKE ? ESCAPE '\'`,
			`LOWER(client) LIKE ? ESCAPE '\'`,
			`LOWER(target) LIKE ? ESCAPE '\'`,
			`LOWER(detail) LIKE ? ESCAPE '\'`,
			`LOWER(result) LIKE ? ESCAPE '\'`,
			`LOWER(kind) LIKE ? ESCAPE '\'`,
			`LOWER(protocol) LIKE ? ESCAPE '\'`,
		}
		for range 9 {
			args = append(args, like)
		}
		for code, label := range recordResultLabels {
			if strings.Contains(strings.ToLower(label), keyword) {
				parts = append(parts, `result = ?`)
				args = append(args, code)
			}
		}
		for code, label := range recordKindLabels {
			if strings.Contains(strings.ToLower(label), keyword) {
				parts = append(parts, `kind = ?`)
				args = append(args, code)
			}
		}
		conditions = append(conditions, "("+strings.Join(parts, " OR ")+")")
	}
	if result := strings.TrimSpace(query.Result); result != "" {
		conditions = append(conditions, `result = ?`)
		args = append(args, result)
	}
	if kind := strings.TrimSpace(query.Kind); kind != "" {
		conditions = append(conditions, `kind = ?`)
		args = append(args, normalizedRecordKind(kind))
	}
	if rule := strings.TrimSpace(query.Rule); rule != "" {
		if strings.HasPrefix(rule, "port:") {
			if port, err := strconv.Atoi(strings.TrimPrefix(rule, "port:")); err == nil && port > 0 {
				conditions = append(conditions, `local_port = ?`)
				args = append(args, port)
			}
		} else if filter, ok := parseRecordRuleFilter(rule); ok {
			if filter.kind != "" {
				conditions = append(conditions, `kind = ?`)
				args = append(args, filter.kind)
			}
			if filter.ruleID > 0 {
				conditions = append(conditions, `rule_id = ?`)
				args = append(args, filter.ruleID)
			}
			if filter.localPort > 0 {
				conditions = append(conditions, `local_port = ?`)
				args = append(args, filter.localPort)
			}
			if filter.ruleName != "" {
				conditions = append(conditions, `rule_name = ?`)
				args = append(args, filter.ruleName)
			}
		}
	}
	if !query.StartAt.IsZero() {
		conditions = append(conditions, `started_at >= ?`)
		args = append(args, query.StartAt.UnixMilli())
	}
	if !query.EndAt.IsZero() {
		conditions = append(conditions, `started_at <= ?`)
		args = append(args, query.EndAt.UnixMilli())
	}
	if len(conditions) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conditions, " AND "), args
}

func matchesRecordQuery(record ForwardRecord, query ForwardRecordQuery) bool {
	record.Kind = normalizedRecordKind(record.Kind)
	record.Protocol = normalizedRecordProtocol(record.Protocol)
	if result := strings.TrimSpace(query.Result); result != "" && record.Result != result {
		return false
	}
	if kind := strings.TrimSpace(query.Kind); kind != "" && record.Kind != normalizedRecordKind(kind) {
		return false
	}
	if rule := strings.TrimSpace(query.Rule); rule != "" {
		if strings.HasPrefix(rule, "port:") {
			port, err := strconv.Atoi(strings.TrimPrefix(rule, "port:"))
			if err != nil || record.LocalPort != port {
				return false
			}
		} else if filter, ok := parseRecordRuleFilter(rule); ok {
			if filter.kind != "" && record.Kind != filter.kind {
				return false
			}
			if filter.ruleID > 0 && record.RuleID != filter.ruleID {
				return false
			}
			if filter.localPort > 0 && record.LocalPort != filter.localPort {
				return false
			}
			if filter.ruleName != "" && record.RuleName != filter.ruleName {
				return false
			}
		} else {
			return false
		}
	}
	startedAtMillis := record.StartedAt.UnixMilli()
	if !query.StartAt.IsZero() && startedAtMillis < query.StartAt.UnixMilli() {
		return false
	}
	if !query.EndAt.IsZero() && startedAtMillis > query.EndAt.UnixMilli() {
		return false
	}
	keyword := strings.ToLower(strings.TrimSpace(query.Keyword))
	if keyword == "" {
		return true
	}
	values := []string{
		record.Kind,
		recordKindLabels[record.Kind],
		record.Protocol,
		record.RuleName,
		strconv.Itoa(record.RuleID),
		strconv.Itoa(record.LocalPort),
		record.Client,
		record.Target,
		record.Detail,
		record.Result,
		recordResultLabels[record.Result],
		record.StartedAt.Format("2006-01-02 15:04:05"),
	}
	for _, value := range values {
		if strings.Contains(strings.ToLower(value), keyword) {
			return true
		}
	}
	return false
}

func collectRuleOptions(records []ForwardRecord) []RecordRuleOption {
	optionsByKey := make(map[string]RecordRuleOption)
	for _, record := range records {
		option := buildRecordRuleOption(record.Kind, record.RuleID, record.RuleName, record.LocalPort)
		optionsByKey[option.Value] = option
	}
	options := make([]RecordRuleOption, 0, len(optionsByKey))
	for _, option := range optionsByKey {
		options = append(options, option)
	}
	sort.Slice(options, func(left, right int) bool {
		if options[left].LocalPort != options[right].LocalPort {
			return options[left].LocalPort < options[right].LocalPort
		}
		if options[left].Kind != options[right].Kind {
			return options[left].Kind < options[right].Kind
		}
		return options[left].RuleID < options[right].RuleID
	})
	return options
}

type recordRuleFilter struct {
	kind      string
	ruleID    int
	localPort int
	ruleName  string
}

func parseRecordRuleFilter(value string) (recordRuleFilter, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return recordRuleFilter{}, false
	}
	if ruleID, err := strconv.Atoi(value); err == nil && ruleID > 0 {
		return recordRuleFilter{kind: RecordKindForward, ruleID: ruleID}, true
	}
	parts := strings.SplitN(value, ":", 4)
	if len(parts) < 2 {
		return recordRuleFilter{}, false
	}
	kind := parts[0]
	if kind != RecordKindForward && kind != RecordKindReverseProxy && kind != RecordKindAuth {
		return recordRuleFilter{}, false
	}
	ruleID, err := strconv.Atoi(parts[1])
	if err != nil || ruleID < 0 {
		return recordRuleFilter{}, false
	}
	filter := recordRuleFilter{kind: kind, ruleID: ruleID}
	if len(parts) >= 3 {
		port, err := strconv.Atoi(parts[2])
		if err != nil || port <= 0 {
			return recordRuleFilter{}, false
		}
		filter.localPort = port
	}
	if len(parts) == 4 {
		filter.ruleName = parts[3]
	}
	return filter, true
}

func buildRecordRuleOption(kind string, ruleID int, ruleName string, localPort int) RecordRuleOption {
	kind = normalizedRecordKind(kind)
	return RecordRuleOption{
		Kind:      kind,
		RuleID:    ruleID,
		RuleName:  ruleName,
		LocalPort: localPort,
		Value:     recordRuleOptionValue(kind, ruleID, ruleName, localPort),
	}
}

func recordRuleOptionValue(kind string, ruleID int, ruleName string, localPort int) string {
	kind = normalizedRecordKind(kind)
	if ruleID > 0 {
		return fmt.Sprintf("%s:%d:%d", kind, ruleID, localPort)
	}
	return fmt.Sprintf("%s:0:%d:%s", kind, localPort, ruleName)
}

func escapeLikePattern(value string) string {
	replacer := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return replacer.Replace(value)
}

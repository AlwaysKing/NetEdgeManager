package stats

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"netedgemanager/internal/forward"
)

const (
	serviceFlushInterval     = 500 * time.Millisecond
	serviceSampleInterval    = 1 * time.Second
	serviceCatchUpInterval   = 5 * time.Second
	serviceRollupInterval    = 15 * time.Second
	serviceRetentionInterval = 1 * time.Hour
	processSampleInterval    = 15 * time.Second
	processRawRetention      = 7 * 24 * time.Hour
	processArchiveRetention  = 90 * 24 * time.Hour
	serviceBackfillBatch     = 500
	serviceCatchUpChunks     = 8
	lastScannedMetaKey       = "last_scanned_id"
	lastProcessArchiveKey    = "last_process_archive_hour"
)

var latencyBoundaries = []int64{10, 50, 100, 250, 500, 1000, 2000, 5000, 10000, 30000}

type forwardProgress struct {
	Upload    int64
	Download  int64
	Completed bool
	StartedAt int64
	Exists    bool
}

type bucketKey struct {
	RuleKey string
	Bucket  int64
}

type ruleBucketDelta struct {
	Visits         int64
	Success        int64
	ClientError    int64
	ServerError    int64
	Blocked        int64
	NotFound       int64
	Upload         int64
	Download       int64
	DurationSum    int64
	DurationMax    int64
	ConcurrentPeak int64
}

type bucketCodeKey struct {
	RuleKey string
	Bucket  int64
	Code    int
}

type bucketReasonKey struct {
	RuleKey string
	Bucket  int64
	Reason  string
}

type bucketIPKey struct {
	RuleKey  string
	Bucket   int64
	ClientIP string
}

type ipDelta struct {
	IPHash   string
	Visits   int64
	Upload   int64
	Download int64
}

type uvKey struct {
	RuleKey string
	Bucket  int64
	Hash    string
}

type uvDayKey struct {
	RuleKey string
	Day     string
	Hash    string
}

type bucketPathKey struct {
	RuleKey string
	Bucket  int64
	Path    string
}

type bucketRegionKey struct {
	RuleKey string
	Bucket  int64
	Region  string
}

type bucketLatencyKey struct {
	RuleKey string
	Bucket  int64
	LeMS    int64
}

type ruleMetaDelta struct {
	Kind     string
	SiteID   int
	SiteName string
	RuleID   int
	RuleName string
	Detail   string
}

type statAggregate struct {
	rules     map[bucketKey]*ruleBucketDelta
	statuses  map[bucketCodeKey]int64
	reasons   map[bucketReasonKey]int64
	ips       map[bucketIPKey]*ipDelta
	uvHours   map[uvKey]struct{}
	uvDays    map[uvDayKey]struct{}
	paths     map[bucketPathKey]int64
	regions   map[bucketRegionKey]int64
	latencies map[bucketLatencyKey]int64
	metas     map[string]ruleMetaDelta
	progress  map[uint64]forwardProgress
	seen      map[uint64]struct{}
	maxID     uint64
}

func newStatAggregate() *statAggregate {
	return &statAggregate{
		rules:     make(map[bucketKey]*ruleBucketDelta),
		statuses:  make(map[bucketCodeKey]int64),
		reasons:   make(map[bucketReasonKey]int64),
		ips:       make(map[bucketIPKey]*ipDelta),
		uvHours:   make(map[uvKey]struct{}),
		uvDays:    make(map[uvDayKey]struct{}),
		paths:     make(map[bucketPathKey]int64),
		regions:   make(map[bucketRegionKey]int64),
		latencies: make(map[bucketLatencyKey]int64),
		metas:     make(map[string]ruleMetaDelta),
		progress:  make(map[uint64]forwardProgress),
		seen:      make(map[uint64]struct{}),
	}
}

func (aggregate *statAggregate) rule(key bucketKey) *ruleBucketDelta {
	delta := aggregate.rules[key]
	if delta == nil {
		delta = &ruleBucketDelta{}
		aggregate.rules[key] = delta
	}
	return delta
}

func (aggregate *statAggregate) ip(key bucketIPKey, ipHash string) *ipDelta {
	delta := aggregate.ips[key]
	if delta == nil {
		delta = &ipDelta{IPHash: ipHash}
		aggregate.ips[key] = delta
	}
	return delta
}

// Service 异步接收转发记录并写入独立统计库。
type Service struct {
	db     *Database
	logger *slog.Logger
	now    func() time.Time

	hookMu           sync.Mutex
	locationResolver func(string) string
	recordSource     func(afterID uint64, limit int) ([]forward.ForwardRecord, error)
	activeSnapshots  []func() map[string]int64
	processCollector processMetricCollector

	queueMu sync.Mutex
	queue   []forward.ForwardRecord

	lifecycleMu sync.Mutex
	started     bool
	stopCh      chan struct{}
	doneCh      chan struct{}
	lastScanned uint64
}

// NewService 创建统计服务。
func NewService(database *Database, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{db: database, logger: logger, now: time.Now}
}

// SetLocationResolver 设置客户端地区解析函数。
func (service *Service) SetLocationResolver(resolver func(string) string) {
	service.hookMu.Lock()
	service.locationResolver = resolver
	service.hookMu.Unlock()
}

// SetRecordSource 设置按记录 ID 读取原始记录的来源，用于启动回补与定时追赶。
func (service *Service) SetRecordSource(source func(afterID uint64, limit int) ([]forward.ForwardRecord, error)) {
	service.hookMu.Lock()
	service.recordSource = source
	service.hookMu.Unlock()
}

// AddActiveSnapshot 添加活跃连接数快照来源，用于采样并发峰值。
func (service *Service) AddActiveSnapshot(snapshot func() map[string]int64) {
	if snapshot == nil {
		return
	}
	service.hookMu.Lock()
	service.activeSnapshots = append(service.activeSnapshots, snapshot)
	service.hookMu.Unlock()
}

// Enqueue 将已写盘的记录非阻塞地交给统计后台线程。
func (service *Service) Enqueue(records []forward.ForwardRecord) {
	if service == nil || len(records) == 0 {
		return
	}
	filtered := make([]forward.ForwardRecord, 0, len(records))
	for _, record := range records {
		if record.ID == 0 || strings.TrimSpace(record.RuleKey) == "" {
			continue
		}
		if record.Kind != forward.RecordKindForward && record.Kind != forward.RecordKindReverseProxy {
			continue
		}
		filtered = append(filtered, record)
	}
	if len(filtered) == 0 {
		return
	}
	service.queueMu.Lock()
	service.queue = append(service.queue, filtered...)
	service.queueMu.Unlock()
}

// Start 回补历史记录并启动后台采样、写入、汇总与清理线程。
func (service *Service) Start() error {
	service.lifecycleMu.Lock()
	if service.started {
		service.lifecycleMu.Unlock()
		return nil
	}
	if service == nil || service.db == nil || service.db.sqlDB == nil {
		service.lifecycleMu.Unlock()
		return errors.New("统计数据库尚未初始化")
	}
	service.started = true
	service.stopCh = make(chan struct{})
	service.doneCh = make(chan struct{})
	if service.processCollector == nil {
		collector, err := newOSProcessMetricCollector()
		if err != nil {
			service.logger.Warn("初始化进程指标采集失败", "error", err)
		} else {
			service.processCollector = collector
		}
	}
	service.lifecycleMu.Unlock()

	service.lastScanned = service.loadMetaUint(lastScannedMetaKey)
	go service.run()
	return nil
}

func (service *Service) run() {
	defer close(service.doneCh)
	if err := service.backfillSource(); err != nil {
		service.logger.Warn("回补历史统计失败", "error", err)
	}
	ticker := time.NewTicker(serviceFlushInterval)
	defer ticker.Stop()
	lastSample := time.Time{}
	lastProcessSample := time.Now()
	lastCatchUp := time.Now()
	lastRollup := time.Now()
	lastRetention := time.Time{}
	peaks := make(map[bucketKey]int64)

	for {
		select {
		case now := <-ticker.C:
			if now.Sub(lastSample) >= serviceSampleInterval {
				service.samplePeaks(now, peaks)
				lastSample = now
			}
			if now.Sub(lastProcessSample) >= processSampleInterval {
				service.sampleProcessMetrics(now)
				lastProcessSample = now
			}
			if err := service.flushQueue(peaks); err != nil {
				service.logger.Error("写入统计数据失败", "error", err)
			} else {
				peaks = make(map[bucketKey]int64)
			}
			if now.Sub(lastCatchUp) >= serviceCatchUpInterval {
				if err := service.catchUpSource(); err != nil {
					service.logger.Warn("追赶转发记录到统计库失败", "error", err)
				}
				lastCatchUp = now
			}
			if now.Sub(lastRollup) >= serviceRollupInterval {
				if err := service.rollup(now); err != nil {
					service.logger.Error("汇总统计时间桶失败", "error", err)
				}
				if err := service.rollupProcessSamples(now); err != nil {
					service.logger.Error("汇总进程资源统计失败", "error", err)
				}
				lastRollup = now
			}
			if now.Sub(lastRetention) >= serviceRetentionInterval {
				if err := service.rollupProcessSamples(now); err != nil {
					service.logger.Error("清理前归档进程资源统计失败", "error", err)
				}
				if err := service.prune(now); err != nil {
					service.logger.Warn("清理过期统计失败", "error", err)
				}
				lastRetention = now
			}
		case <-service.stopCh:
			now := service.now()
			service.samplePeaks(now, peaks)
			if err := service.flushQueue(peaks); err != nil {
				service.logger.Error("关闭前写入统计数据失败", "error", err)
			}
			return
		}
	}
}

// Stop 停止后台线程并尽量把队列中的统计写入数据库。
func (service *Service) Stop() {
	if service == nil {
		return
	}
	service.lifecycleMu.Lock()
	if !service.started {
		service.lifecycleMu.Unlock()
		return
	}
	stopCh := service.stopCh
	doneCh := service.doneCh
	service.started = false
	service.lifecycleMu.Unlock()
	close(stopCh)
	<-doneCh
}

func (service *Service) flushQueue(peaks map[bucketKey]int64) error {
	service.queueMu.Lock()
	batch := service.queue
	service.queue = nil
	service.queueMu.Unlock()
	if len(batch) == 0 && len(peaks) == 0 {
		return nil
	}
	if err := service.processRecords(batch, peaks, false); err != nil {
		service.queueMu.Lock()
		service.queue = append(batch, service.queue...)
		service.queueMu.Unlock()
		return err
	}
	return nil
}

func (service *Service) samplePeaks(now time.Time, peaks map[bucketKey]int64) {
	service.hookMu.Lock()
	snapshots := append([]func() map[string]int64(nil), service.activeSnapshots...)
	service.hookMu.Unlock()
	if len(snapshots) == 0 {
		return
	}
	bucket := alignUnix(now.Unix(), bucketSeconds30)
	counts := make(map[string]int64)
	for _, snapshot := range snapshots {
		for key, count := range snapshot() {
			if key != "" && count > 0 {
				counts[key] += count
			}
		}
	}
	for ruleKey, count := range counts {
		key := bucketKey{RuleKey: ruleKey, Bucket: bucket}
		if count > peaks[key] {
			peaks[key] = count
		}
	}
}

func (service *Service) backfillSource() error {
	for {
		if service.stopped() {
			return nil
		}
		records, err := service.fetchSource(service.lastScanned, serviceBackfillBatch)
		if err != nil || len(records) == 0 {
			return err
		}
		if err := service.processRecords(records, nil, true); err != nil {
			return err
		}
		if len(records) < serviceBackfillBatch {
			return nil
		}
	}
}

func (service *Service) catchUpSource() error {
	for range serviceCatchUpChunks {
		if service.stopped() {
			return nil
		}
		records, err := service.fetchSource(service.lastScanned, serviceBackfillBatch)
		if err != nil || len(records) == 0 {
			return err
		}
		if err := service.processRecords(records, nil, true); err != nil {
			return err
		}
		if len(records) < serviceBackfillBatch {
			return nil
		}
	}
	return nil
}

func (service *Service) stopped() bool {
	select {
	case <-service.stopCh:
		return true
	default:
		return false
	}
}

func (service *Service) fetchSource(afterID uint64, limit int) ([]forward.ForwardRecord, error) {
	service.hookMu.Lock()
	source := service.recordSource
	service.hookMu.Unlock()
	if source == nil {
		return nil, nil
	}
	return source(afterID, limit)
}

func (service *Service) processRecords(records []forward.ForwardRecord, peaks map[bucketKey]int64, advance bool) error {
	now := service.now()
	nowUnix := now.Unix()
	transaction, err := service.db.sqlDB.Begin()
	if err != nil {
		return fmt.Errorf("开始统计事务失败: %w", err)
	}
	defer transaction.Rollback()

	aggregate := newStatAggregate()
	for _, record := range records {
		if record.ID > aggregate.maxID {
			aggregate.maxID = record.ID
		}
		ensureLegacyRuleKey(&record)
		if record.ID == 0 || strings.TrimSpace(record.RuleKey) == "" {
			continue
		}
		switch record.Kind {
		case forward.RecordKindReverseProxy:
			if _, exists := aggregate.seen[record.ID]; exists {
				continue
			}
			var marker int
			err := transaction.QueryRow(`SELECT 1 FROM stat_seen_records WHERE record_id = ?`, int64(record.ID)).Scan(&marker)
			if err == nil {
				continue
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("检查已统计记录失败: %w", err)
			}
			aggregate.seen[record.ID] = struct{}{}
			service.addReverseProxyRecord(aggregate, record, nowUnix)
		case forward.RecordKindForward:
			previous := forwardProgress{}
			var completed int
			err := transaction.QueryRow(
				`SELECT upload, download, completed, started_at FROM stat_forward_progress WHERE record_id = ?`,
				int64(record.ID),
			).Scan(&previous.Upload, &previous.Download, &completed, &previous.StartedAt)
			if err == nil {
				previous.Exists = true
				previous.Completed = completed != 0
			} else if !errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("读取流量转发统计进度失败: %w", err)
			}
			service.addForwardRecord(aggregate, record, previous, nowUnix)
		}
	}
	for key, peak := range peaks {
		if peak <= 0 {
			continue
		}
		delta := aggregate.rule(key)
		if peak > delta.ConcurrentPeak {
			delta.ConcurrentPeak = peak
		}
	}

	if err := service.writeAggregate(transaction, aggregate); err != nil {
		return err
	}
	if advance && aggregate.maxID > service.lastScanned {
		if _, err := transaction.Exec(
			`INSERT INTO stat_meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`,
			lastScannedMetaKey,
			strconv.FormatUint(aggregate.maxID, 10),
		); err != nil {
			return fmt.Errorf("更新统计记录水位失败: %w", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("提交统计事务失败: %w", err)
	}
	if advance && aggregate.maxID > service.lastScanned {
		service.lastScanned = aggregate.maxID
	}
	return nil
}

func (service *Service) addReverseProxyRecord(aggregate *statAggregate, record forward.ForwardRecord, nowUnix int64) {
	startedUnix := record.StartedAt.Unix()
	bucket := alignUnix(startedUnix, bucketSeconds30)
	key := bucketKey{RuleKey: record.RuleKey, Bucket: bucket}
	delta := aggregate.rule(key)
	delta.Visits++
	delta.Upload += maxInt64(record.Upload, 0)
	delta.Download += maxInt64(record.Download, 0)
	outcome := reverseProxyOutcome(record)
	applyOutcome(delta, outcome)
	duration := maxInt64(record.DurationMS, 0)
	delta.DurationSum += duration
	if duration > delta.DurationMax {
		delta.DurationMax = duration
	}
	if record.StatusCode > 0 {
		aggregate.statuses[bucketCodeKey{RuleKey: record.RuleKey, Bucket: bucket, Code: record.StatusCode}]++
	}
	if outcome == "blocked" {
		reason := recordReason(record)
		aggregate.reasons[bucketReasonKey{RuleKey: record.RuleKey, Bucket: bucket, Reason: reason}]++
	}
	path := normalizeRequestPath(record.Path)
	if path != "" {
		aggregate.paths[bucketPathKey{RuleKey: record.RuleKey, Bucket: bucket, Path: path}]++
	}
	service.addLatency(aggregate, record.RuleKey, bucket, duration)
	service.addClient(aggregate, record.RuleKey, bucket, alignUnix(bucket, bucketSecondsHour), record.Client, 1, record.Upload, record.Download, record.StartedAt)
	service.updateRuleMeta(aggregate, record)
}

func (service *Service) addForwardRecord(aggregate *statAggregate, record forward.ForwardRecord, previous forwardProgress, nowUnix int64) {
	completed := isCompletedRecord(record)
	if previous.Exists && previous.Completed {
		return
	}
	startedUnix := record.StartedAt.Unix()
	visitBucket := alignUnix(startedUnix, bucketSeconds30)
	trafficBucket := visitBucket
	if previous.Exists {
		trafficBucket = alignUnix(nowUnix, bucketSeconds30)
	}
	uploadDelta := maxInt64(record.Upload, 0)
	downloadDelta := maxInt64(record.Download, 0)
	visits := int64(1)
	if previous.Exists {
		uploadDelta = maxInt64(record.Upload-previous.Upload, 0)
		downloadDelta = maxInt64(record.Download-previous.Download, 0)
		visits = 0
	}
	if visits > 0 {
		visitDelta := aggregate.rule(bucketKey{RuleKey: record.RuleKey, Bucket: visitBucket})
		visitDelta.Visits++
	}
	if uploadDelta > 0 || downloadDelta > 0 {
		trafficDelta := aggregate.rule(bucketKey{RuleKey: record.RuleKey, Bucket: trafficBucket})
		trafficDelta.Upload += uploadDelta
		trafficDelta.Download += downloadDelta
	}
	if completed {
		resultDelta := aggregate.rule(bucketKey{RuleKey: record.RuleKey, Bucket: visitBucket})
		applyOutcome(resultDelta, forwardOutcome(record))
		duration := maxInt64(record.DurationMS, 0)
		resultDelta.DurationSum += duration
		if duration > resultDelta.DurationMax {
			resultDelta.DurationMax = duration
		}
		service.addLatency(aggregate, record.RuleKey, visitBucket, duration)
		if forwardOutcome(record) == "blocked" {
			reason := recordReason(record)
			aggregate.reasons[bucketReasonKey{RuleKey: record.RuleKey, Bucket: visitBucket, Reason: reason}]++
		}
	}
	if !previous.Exists {
		service.addClient(aggregate, record.RuleKey, visitBucket, alignUnix(visitBucket, bucketSecondsHour), record.Client, 1, record.Upload, record.Download, record.StartedAt)
	} else if uploadDelta > 0 || downloadDelta > 0 {
		service.addClientBytes(aggregate, record.RuleKey, trafficBucket, record.Client, uploadDelta, downloadDelta)
	}
	aggregate.progress[record.ID] = forwardProgress{
		Upload:    maxInt64(record.Upload, 0),
		Download:  maxInt64(record.Download, 0),
		Completed: completed,
		StartedAt: startedUnix,
		Exists:    true,
	}
	service.updateRuleMeta(aggregate, record)
}

func (service *Service) addClient(
	aggregate *statAggregate,
	ruleKey string,
	bucket int64,
	hourBucket int64,
	address string,
	visits int64,
	upload int64,
	download int64,
	startedAt time.Time,
) {
	ip := clientIP(address)
	if ip == "" {
		return
	}
	hash := hashClientIP(ip)
	ipDelta := aggregate.ip(bucketIPKey{RuleKey: ruleKey, Bucket: bucket, ClientIP: ip}, hash)
	ipDelta.Visits += visits
	ipDelta.Upload += maxInt64(upload, 0)
	ipDelta.Download += maxInt64(download, 0)
	aggregate.uvHours[uvKey{RuleKey: ruleKey, Bucket: hourBucket, Hash: hash}] = struct{}{}
	aggregate.uvDays[uvDayKey{RuleKey: ruleKey, Day: startedAt.Local().Format("2006-01-02"), Hash: hash}] = struct{}{}
	region := service.resolveRegion(address)
	aggregate.regions[bucketRegionKey{RuleKey: ruleKey, Bucket: bucket, Region: region}] += maxInt64(visits, 0)
}

func (service *Service) addClientBytes(aggregate *statAggregate, ruleKey string, bucket int64, address string, upload int64, download int64) {
	ip := clientIP(address)
	if ip == "" || (upload <= 0 && download <= 0) {
		return
	}
	hash := hashClientIP(ip)
	ipDelta := aggregate.ip(bucketIPKey{RuleKey: ruleKey, Bucket: bucket, ClientIP: ip}, hash)
	ipDelta.Upload += upload
	ipDelta.Download += download
}

func (service *Service) resolveRegion(address string) string {
	service.hookMu.Lock()
	resolver := service.locationResolver
	service.hookMu.Unlock()
	if resolver == nil {
		return "未知"
	}
	region := strings.TrimSpace(resolver(address))
	if region == "" {
		return "未知"
	}
	return region
}

func (service *Service) addLatency(aggregate *statAggregate, ruleKey string, bucket int64, durationMS int64) {
	boundary := latencyBoundaries[len(latencyBoundaries)-1]
	for _, candidate := range latencyBoundaries {
		if durationMS <= candidate {
			boundary = candidate
			break
		}
	}
	aggregate.latencies[bucketLatencyKey{RuleKey: ruleKey, Bucket: bucket, LeMS: boundary}]++
}

func (service *Service) updateRuleMeta(aggregate *statAggregate, record forward.ForwardRecord) {
	if _, exists := aggregate.metas[record.RuleKey]; exists {
		return
	}
	kind := record.Kind
	detail := strings.TrimSpace(record.Target)
	if kind == forward.RecordKindForward {
		detail = fmt.Sprintf("%s · 本地 %d → %s", strings.ToUpper(record.Protocol), record.LocalPort, strings.TrimSpace(record.Target))
	}
	aggregate.metas[record.RuleKey] = ruleMetaDelta{
		Kind:     kind,
		SiteID:   record.SiteID,
		SiteName: strings.TrimSpace(record.SiteName),
		RuleID:   record.RuleID,
		RuleName: strings.TrimSpace(record.RuleName),
		Detail:   detail,
	}
}

func (service *Service) writeAggregate(transaction *sql.Tx, aggregate *statAggregate) error {
	for key, delta := range aggregate.rules {
		if _, err := transaction.Exec(
			`INSERT INTO stat_rule_30s (rule_key, bucket_start, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start) DO UPDATE SET visits = visits + excluded.visits, success = success + excluded.success, client_error = client_error + excluded.client_error, server_error = server_error + excluded.server_error, blocked = blocked + excluded.blocked, not_found = not_found + excluded.not_found, upload = upload + excluded.upload, download = download + excluded.download, duration_sum_ms = duration_sum_ms + excluded.duration_sum_ms, duration_max_ms = MAX(duration_max_ms, excluded.duration_max_ms), concurrent_peak = MAX(concurrent_peak, excluded.concurrent_peak)`,
			key.RuleKey,
			key.Bucket,
			delta.Visits,
			delta.Success,
			delta.ClientError,
			delta.ServerError,
			delta.Blocked,
			delta.NotFound,
			delta.Upload,
			delta.Download,
			delta.DurationSum,
			delta.DurationMax,
			delta.ConcurrentPeak,
		); err != nil {
			return fmt.Errorf("写入规则统计失败: %w", err)
		}
	}
	for key, visits := range aggregate.statuses {
		if _, err := transaction.Exec(
			`INSERT INTO stat_status_30s (rule_key, bucket_start, status_code, visits) VALUES (?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start, status_code) DO UPDATE SET visits = visits + excluded.visits`,
			key.RuleKey,
			key.Bucket,
			key.Code,
			visits,
		); err != nil {
			return fmt.Errorf("写入状态码统计失败: %w", err)
		}
	}
	for key, visits := range aggregate.reasons {
		if _, err := transaction.Exec(
			`INSERT INTO stat_block_reason_30s (rule_key, bucket_start, reason, visits) VALUES (?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start, reason) DO UPDATE SET visits = visits + excluded.visits`,
			key.RuleKey,
			key.Bucket,
			key.Reason,
			visits,
		); err != nil {
			return fmt.Errorf("写入拦截原因统计失败: %w", err)
		}
	}
	for key, delta := range aggregate.ips {
		if _, err := transaction.Exec(
			`INSERT INTO stat_ip_30s (rule_key, bucket_start, client_ip, ip_hash, visits, upload, download) VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start, client_ip) DO UPDATE SET visits = visits + excluded.visits, upload = upload + excluded.upload, download = download + excluded.download`,
			key.RuleKey,
			key.Bucket,
			key.ClientIP,
			delta.IPHash,
			delta.Visits,
			delta.Upload,
			delta.Download,
		); err != nil {
			return fmt.Errorf("写入客户端 IP 统计失败: %w", err)
		}
	}
	for key := range aggregate.uvHours {
		if _, err := transaction.Exec(
			`INSERT OR IGNORE INTO stat_uv_hourly (rule_key, bucket_start, ip_hash) VALUES (?, ?, ?)`,
			key.RuleKey,
			key.Bucket,
			key.Hash,
		); err != nil {
			return fmt.Errorf("写入小时独立 IP 失败: %w", err)
		}
	}
	for key := range aggregate.uvDays {
		if _, err := transaction.Exec(
			`INSERT OR IGNORE INTO stat_uv_daily (rule_key, day, ip_hash) VALUES (?, ?, ?)`,
			key.RuleKey,
			key.Day,
			key.Hash,
		); err != nil {
			return fmt.Errorf("写入每日独立 IP 失败: %w", err)
		}
	}
	for key, visits := range aggregate.paths {
		if _, err := transaction.Exec(
			`INSERT INTO stat_path_30s (rule_key, bucket_start, path, visits) VALUES (?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start, path) DO UPDATE SET visits = visits + excluded.visits`,
			key.RuleKey,
			key.Bucket,
			key.Path,
			visits,
		); err != nil {
			return fmt.Errorf("写入访问路径统计失败: %w", err)
		}
	}
	for key, visits := range aggregate.regions {
		if _, err := transaction.Exec(
			`INSERT INTO stat_region_30s (rule_key, bucket_start, region, visits) VALUES (?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start, region) DO UPDATE SET visits = visits + excluded.visits`,
			key.RuleKey,
			key.Bucket,
			key.Region,
			visits,
		); err != nil {
			return fmt.Errorf("写入地区统计失败: %w", err)
		}
	}
	for key, count := range aggregate.latencies {
		if _, err := transaction.Exec(
			`INSERT INTO stat_latency_30s (rule_key, bucket_start, le_ms, count) VALUES (?, ?, ?, ?) ON CONFLICT(rule_key, bucket_start, le_ms) DO UPDATE SET count = count + excluded.count`,
			key.RuleKey,
			key.Bucket,
			key.LeMS,
			count,
		); err != nil {
			return fmt.Errorf("写入耗时分布失败: %w", err)
		}
	}
	for key, meta := range aggregate.metas {
		if _, err := transaction.Exec(
			`INSERT INTO stat_rule_meta (rule_key, kind, site_id, site_name, rule_id, rule_name, detail, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(rule_key) DO UPDATE SET kind = excluded.kind, site_id = excluded.site_id, site_name = excluded.site_name, rule_id = excluded.rule_id, rule_name = excluded.rule_name, detail = excluded.detail, updated_at = excluded.updated_at`,
			key,
			meta.Kind,
			meta.SiteID,
			meta.SiteName,
			meta.RuleID,
			meta.RuleName,
			meta.Detail,
			service.now().Unix(),
		); err != nil {
			return fmt.Errorf("写入规则统计元信息失败: %w", err)
		}
	}
	for recordID := range aggregate.seen {
		if _, err := transaction.Exec(
			`INSERT OR IGNORE INTO stat_seen_records (record_id, processed_at) VALUES (?, ?)`,
			int64(recordID),
			service.now().Unix(),
		); err != nil {
			return fmt.Errorf("写入已统计记录标记失败: %w", err)
		}
	}
	for recordID, progress := range aggregate.progress {
		completed := 0
		if progress.Completed {
			completed = 1
		}
		if _, err := transaction.Exec(
			`INSERT INTO stat_forward_progress (record_id, upload, download, completed, started_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(record_id) DO UPDATE SET upload = excluded.upload, download = excluded.download, completed = excluded.completed, started_at = excluded.started_at`,
			int64(recordID),
			progress.Upload,
			progress.Download,
			completed,
			progress.StartedAt,
		); err != nil {
			return fmt.Errorf("写入流量转发统计进度失败: %w", err)
		}
	}
	return nil
}

func (service *Service) rollup(now time.Time) error {
	cutoff := alignUnix(now.Add(-time.Duration(recentWindow)*time.Second).Unix(), bucketSeconds30)
	transaction, err := service.db.sqlDB.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()

	statements := []string{
		`INSERT INTO stat_rule_hourly (rule_key, bucket_start, visits, success, client_error, server_error, blocked, not_found, upload, download, duration_sum_ms, duration_max_ms, concurrent_peak)
		 SELECT rule_key, (bucket_start / 3600) * 3600, SUM(visits), SUM(success), SUM(client_error), SUM(server_error), SUM(blocked), SUM(not_found), SUM(upload), SUM(download), SUM(duration_sum_ms), MAX(duration_max_ms), MAX(concurrent_peak)
		 FROM stat_rule_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600
		 ON CONFLICT(rule_key, bucket_start) DO UPDATE SET visits = visits + excluded.visits, success = success + excluded.success, client_error = client_error + excluded.client_error, server_error = server_error + excluded.server_error, blocked = blocked + excluded.blocked, not_found = not_found + excluded.not_found, upload = upload + excluded.upload, download = download + excluded.download, duration_sum_ms = duration_sum_ms + excluded.duration_sum_ms, duration_max_ms = MAX(duration_max_ms, excluded.duration_max_ms), concurrent_peak = MAX(concurrent_peak, excluded.concurrent_peak)`,
		`DELETE FROM stat_rule_30s WHERE bucket_start < ?`,
		`INSERT INTO stat_status_hourly (rule_key, bucket_start, status_code, visits)
		 SELECT rule_key, (bucket_start / 3600) * 3600, status_code, SUM(visits)
		 FROM stat_status_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600, status_code
		 ON CONFLICT(rule_key, bucket_start, status_code) DO UPDATE SET visits = visits + excluded.visits`,
		`DELETE FROM stat_status_30s WHERE bucket_start < ?`,
		`INSERT INTO stat_block_reason_hourly (rule_key, bucket_start, reason, visits)
		 SELECT rule_key, (bucket_start / 3600) * 3600, reason, SUM(visits)
		 FROM stat_block_reason_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600, reason
		 ON CONFLICT(rule_key, bucket_start, reason) DO UPDATE SET visits = visits + excluded.visits`,
		`DELETE FROM stat_block_reason_30s WHERE bucket_start < ?`,
		`INSERT OR IGNORE INTO stat_uv_hourly (rule_key, bucket_start, ip_hash)
		 SELECT rule_key, (bucket_start / 3600) * 3600, ip_hash FROM stat_ip_30s WHERE bucket_start < ?`,
		`INSERT INTO stat_ip_hourly (rule_key, bucket_start, client_ip, ip_hash, visits, upload, download)
		 SELECT rule_key, (bucket_start / 3600) * 3600, client_ip, ip_hash, SUM(visits), SUM(upload), SUM(download)
		 FROM stat_ip_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600, client_ip, ip_hash
		 ON CONFLICT(rule_key, bucket_start, client_ip) DO UPDATE SET ip_hash = excluded.ip_hash, visits = visits + excluded.visits, upload = upload + excluded.upload, download = download + excluded.download`,
		`DELETE FROM stat_ip_30s WHERE bucket_start < ?`,
		`INSERT INTO stat_path_hourly (rule_key, bucket_start, path, visits)
		 SELECT rule_key, (bucket_start / 3600) * 3600, path, SUM(visits)
		 FROM stat_path_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600, path
		 ON CONFLICT(rule_key, bucket_start, path) DO UPDATE SET visits = visits + excluded.visits`,
		`DELETE FROM stat_path_30s WHERE bucket_start < ?`,
		`INSERT INTO stat_region_hourly (rule_key, bucket_start, region, visits)
		 SELECT rule_key, (bucket_start / 3600) * 3600, region, SUM(visits)
		 FROM stat_region_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600, region
		 ON CONFLICT(rule_key, bucket_start, region) DO UPDATE SET visits = visits + excluded.visits`,
		`DELETE FROM stat_region_30s WHERE bucket_start < ?`,
		`INSERT INTO stat_latency_hourly (rule_key, bucket_start, le_ms, count)
		 SELECT rule_key, (bucket_start / 3600) * 3600, le_ms, SUM(count)
		 FROM stat_latency_30s WHERE bucket_start < ? GROUP BY rule_key, (bucket_start / 3600) * 3600, le_ms
		 ON CONFLICT(rule_key, bucket_start, le_ms) DO UPDATE SET count = count + excluded.count`,
		`DELETE FROM stat_latency_30s WHERE bucket_start < ?`,
	}
	for _, statement := range statements {
		if _, err := transaction.Exec(statement, cutoff); err != nil {
			return fmt.Errorf("汇总统计时间桶失败: %w", err)
		}
	}
	return transaction.Commit()
}

func (service *Service) prune(now time.Time) error {
	hourlyCutoff := now.Unix() - hourlyRetention
	ipCutoff := now.Unix() - ipHourlyRetention
	pathCutoff := now.Unix() - pathHourlyRetention
	progressCutoff := now.Unix() - progressRetention
	processRawCutoff := now.Add(-processRawRetention).Unix()
	processArchiveCutoff := now.Add(-processArchiveRetention).Unix()
	dayCutoff := now.AddDate(0, 0, -365).Local().Format("2006-01-02")
	transaction, err := service.db.sqlDB.Begin()
	if err != nil {
		return err
	}
	defer transaction.Rollback()
	statements := []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM stat_rule_hourly WHERE bucket_start < ?`, []any{hourlyCutoff}},
		{`DELETE FROM stat_status_hourly WHERE bucket_start < ?`, []any{hourlyCutoff}},
		{`DELETE FROM stat_block_reason_hourly WHERE bucket_start < ?`, []any{hourlyCutoff}},
		{`DELETE FROM stat_uv_hourly WHERE bucket_start < ?`, []any{hourlyCutoff}},
		{`DELETE FROM stat_region_hourly WHERE bucket_start < ?`, []any{hourlyCutoff}},
		{`DELETE FROM stat_latency_hourly WHERE bucket_start < ?`, []any{hourlyCutoff}},
		{`DELETE FROM stat_uv_daily WHERE day < ?`, []any{dayCutoff}},
		{`DELETE FROM stat_ip_hourly WHERE bucket_start < ?`, []any{ipCutoff}},
		{`DELETE FROM stat_path_hourly WHERE bucket_start < ?`, []any{pathCutoff}},
		{`DELETE FROM stat_forward_progress WHERE started_at < ? AND completed = 1`, []any{progressCutoff}},
		{`DELETE FROM stat_seen_records WHERE processed_at < ?`, []any{progressCutoff}},
		{`DELETE FROM stat_process_15s WHERE sampled_at < ?`, []any{processRawCutoff}},
		{`DELETE FROM stat_process_hourly WHERE bucket_start < ?`, []any{processArchiveCutoff}},
		{`DELETE FROM stat_process_anomaly WHERE bucket_start < ?`, []any{processArchiveCutoff}},
	}
	for _, item := range statements {
		if _, err := transaction.Exec(item.sql, item.args...); err != nil {
			return fmt.Errorf("清理过期统计失败: %w", err)
		}
	}
	return transaction.Commit()
}

func (service *Service) loadMetaUint(key string) uint64 {
	if service.db == nil || service.db.sqlDB == nil {
		return 0
	}
	var raw string
	if err := service.db.sqlDB.QueryRow(`SELECT value FROM stat_meta WHERE key = ?`, key).Scan(&raw); err != nil {
		return 0
	}
	value, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return 0
	}
	return value
}

func ensureLegacyRuleKey(record *forward.ForwardRecord) {
	if record == nil || strings.TrimSpace(record.RuleKey) != "" || record.RuleID <= 0 {
		return
	}
	switch record.Kind {
	case forward.RecordKindForward:
		record.RuleKey = fmt.Sprintf("forward:legacy:%d", record.RuleID)
	case forward.RecordKindReverseProxy:
		record.RuleKey = fmt.Sprintf("reverse_proxy:legacy:%d", record.RuleID)
		if strings.TrimSpace(record.SiteName) != "" || record.SiteID > 0 {
			return
		}
		name := strings.TrimSpace(record.RuleName)
		if index := strings.Index(name, " / "); index > 0 {
			siteName := strings.TrimSpace(name[:index])
			if siteName != "" {
				record.SiteName = siteName
				record.SiteID = legacySiteID(siteName)
			}
		}
	}
}

func legacySiteID(name string) int {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(strings.TrimSpace(name)))
	id := int(hash.Sum32() & 0x7fffffff)
	if id == 0 {
		return 1
	}
	return id
}

func alignUnix(unix int64, size int64) int64 {
	if size <= 0 || unix < 0 {
		return 0
	}
	return unix - unix%size
}

func applyOutcome(delta *ruleBucketDelta, outcome string) {
	switch outcome {
	case "success":
		delta.Success++
	case "client_error":
		delta.ClientError++
	case "server_error":
		delta.ServerError++
	case "blocked":
		delta.Blocked++
	case "not_found":
		delta.NotFound++
	}
}

func reverseProxyOutcome(record forward.ForwardRecord) string {
	switch record.Result {
	case forward.RecordResultBlocked:
		return "blocked"
	case forward.RecordResultNotFound:
		return "not_found"
	case forward.RecordResultFailed:
		return "server_error"
	}
	switch {
	case record.StatusCode >= 500:
		return "server_error"
	case record.StatusCode >= 400:
		return "client_error"
	case record.StatusCode >= 200 && record.StatusCode < 400:
		return "success"
	case record.Result == forward.RecordResultRedirect || record.Result == forward.RecordResultSuccess:
		return "success"
	default:
		return "success"
	}
}

func forwardOutcome(record forward.ForwardRecord) string {
	switch record.Result {
	case forward.RecordResultBlocked:
		return "blocked"
	case forward.RecordResultFailed, forward.RecordResultClosed:
		return "server_error"
	default:
		return "success"
	}
}

func isCompletedRecord(record forward.ForwardRecord) bool {
	result := strings.TrimSpace(record.Result)
	return result != "" && result != forward.RecordResultActive
}

func clientIP(address string) string {
	address = strings.TrimSpace(address)
	if address == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(address); err == nil {
		address = host
	}
	address = strings.Trim(address, "[]")
	if index := strings.LastIndex(address, "%"); index >= 0 {
		address = address[:index]
	}
	return strings.TrimSpace(address)
}

func hashClientIP(ip string) string {
	sum := sha256.Sum256([]byte(ip))
	return hex.EncodeToString(sum[:16])
}

func normalizeRequestPath(path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return ""
	}
	if index := strings.Index(path, "?"); index >= 0 {
		path = path[:index]
	}
	runes := []rune(path)
	if len(runes) > 256 {
		path = string(runes[:256])
	}
	return path
}

func recordReason(record forward.ForwardRecord) string {
	reason := strings.TrimSpace(record.Reason)
	if reason == "" {
		reason = strings.TrimSpace(record.Detail)
	}
	if reason == "" {
		return "防护规则拒绝"
	}
	runes := []rune(reason)
	if len(runes) > 120 {
		reason = string(runes[:120])
	}
	return reason
}

func maxInt64(value int64, floor int64) int64 {
	if value > floor {
		return value
	}
	return floor
}

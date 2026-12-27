package forward

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const defaultLogFlushInterval = time.Second

type pendingLogRecord struct {
	record    ForwardRecord
	upload    *atomic.Int64
	download  *atomic.Int64
	dirty     bool
	completed bool
	version   uint64
}

// LogCenter 集中缓存转发记录，并统一批量写入数据库。
type LogCenter struct {
	logger     *slog.Logger
	store      *recordStore
	now        func() time.Time
	mu         sync.Mutex
	pending    map[uint64]*pendingLogRecord
	nextID     uint64
	flushMu    sync.Mutex
	closeMu    sync.Mutex
	commitHook func([]ForwardRecord)
	started    bool
	cancel     context.CancelFunc
	done       chan struct{}
	closeErr   error

	flushInterval   time.Duration
	retentionPeriod time.Duration
	lastRetentionAt time.Time
}

func newLogCenter(logger *slog.Logger, store *recordStore) (*LogCenter, error) {
	if logger == nil {
		logger = slog.Default()
	}
	nextID, err := store.maxID()
	if err != nil {
		return nil, err
	}
	return &LogCenter{
		logger:          logger,
		store:           store,
		now:             time.Now,
		pending:         make(map[uint64]*pendingLogRecord),
		nextID:          nextID,
		flushInterval:   defaultLogFlushInterval,
		retentionPeriod: recordRetentionPeriod,
		lastRetentionAt: time.Now(),
	}, nil
}

func (center *LogCenter) Start() {
	center.closeMu.Lock()
	if center.started {
		center.closeMu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	center.cancel = cancel
	center.done = make(chan struct{})
	center.started = true
	center.closeMu.Unlock()
	go center.run(ctx, center.done)
}

func (center *LogCenter) run(ctx context.Context, done chan struct{}) {
	defer close(done)
	interval := center.flushInterval
	if interval <= 0 {
		interval = defaultLogFlushInterval
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			if err := center.flush(); err != nil {
				center.logger.Error("刷新转发日志缓存失败", "error", err)
			}
			center.maintainRetention(now)
		}
	}
}

func (center *LogCenter) maintainRetention(now time.Time) {
	if center.store.database == nil || now.Sub(center.lastRetentionAt) < center.retentionPeriod {
		return
	}
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	deleted, err := center.store.maintainRetention(now, recordRetentionLimit)
	if err != nil {
		center.logger.Warn("清理过期转发记录失败", "error", err)
		return
	}
	center.lastRetentionAt = now
	if deleted > 0 {
		center.logger.Info("已清理超过保留策略的转发记录", "count", deleted)
	}
}

// AddActive 注册一条进行中的记录，转发线程只提供原子流量计数，不直接访问数据库。
func (center *LogCenter) AddActive(record ForwardRecord, upload *atomic.Int64, download *atomic.Int64) uint64 {
	if record.StartedAt.IsZero() {
		record.StartedAt = center.now()
	}
	record.Kind = normalizedRecordKind(record.Kind)
	record.Protocol = normalizedRecordProtocol(record.Protocol)
	if record.Result == "" {
		record.Result = RecordResultActive
	}
	center.mu.Lock()
	defer center.mu.Unlock()
	center.nextID++
	record.ID = center.nextID
	center.pending[record.ID] = &pendingLogRecord{record: record, upload: upload, download: download, dirty: true, version: 1}
	return record.ID
}

// AddCompleted 注册一条已经结束的记录。
func (center *LogCenter) AddCompleted(record ForwardRecord) uint64 {
	if record.StartedAt.IsZero() {
		record.StartedAt = center.now()
	}
	record.Kind = normalizedRecordKind(record.Kind)
	record.Protocol = normalizedRecordProtocol(record.Protocol)
	center.mu.Lock()
	defer center.mu.Unlock()
	center.nextID++
	record.ID = center.nextID
	center.pending[record.ID] = &pendingLogRecord{record: record, dirty: true, completed: true, version: 1}
	return record.ID
}

// Finish 将连接最终状态写入内存缓存，等待日志中心统一落库。
func (center *LogCenter) Finish(id uint64, result string, detail string) {
	center.mu.Lock()
	defer center.mu.Unlock()
	entry, exists := center.pending[id]
	if !exists {
		return
	}
	if entry.upload != nil {
		entry.record.Upload = entry.upload.Load()
	}
	if entry.download != nil {
		entry.record.Download = entry.download.Load()
	}
	entry.record.DurationMS = center.now().Sub(entry.record.StartedAt).Milliseconds()
	entry.record.Result = result
	entry.record.Detail = detail
	entry.upload = nil
	entry.download = nil
	entry.completed = true
	entry.dirty = true
	entry.version++
}

// Query 先刷新缓存，再按条件读取数据库或内存存储。
func (center *LogCenter) Query(query ForwardRecordQuery) (ForwardRecordPage, error) {
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	if err := center.flushLocked(); err != nil {
		return ForwardRecordPage{}, err
	}
	return center.store.query(query)
}

// Clear 清空缓存和持久化记录。
func (center *LogCenter) Clear() error {
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	center.mu.Lock()
	center.pending = make(map[uint64]*pendingLogRecord)
	center.mu.Unlock()
	return center.store.clear()
}

// Close 停止定时刷新并把剩余缓存写入存储。
func (center *LogCenter) Close() error {
	center.closeMu.Lock()
	cancel := center.cancel
	done := center.done
	center.started = false
	center.closeMu.Unlock()
	if cancel != nil {
		cancel()
		<-done
	}
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	if err := center.flushLocked(); err != nil {
		center.closeErr = err
	}
	return center.closeErr
}

func (center *LogCenter) flush() error {
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	return center.flushLocked()
}

func (center *LogCenter) flushLocked() error {
	now := center.now()
	center.mu.Lock()
	records := make([]ForwardRecord, 0, len(center.pending))
	versions := make(map[uint64]uint64, len(center.pending))
	for id, entry := range center.pending {
		if !entry.completed && entry.upload != nil && entry.download != nil {
			entry.record.Upload = entry.upload.Load()
			entry.record.Download = entry.download.Load()
			entry.record.DurationMS = now.Sub(entry.record.StartedAt).Milliseconds()
			entry.dirty = true
			entry.version++
		}
		if !entry.dirty {
			continue
		}
		records = append(records, entry.record)
		versions[id] = entry.version
		entry.dirty = false
	}
	center.mu.Unlock()
	if len(records) == 0 {
		return nil
	}

	if err := center.store.upsertBatch(records); err != nil {
		center.mu.Lock()
		for id, version := range versions {
			if entry, exists := center.pending[id]; exists && entry.version == version {
				entry.dirty = true
			}
		}
		center.mu.Unlock()
		return err
	}
	if hook := center.commitHook; hook != nil {
		hook(records)
	}

	center.mu.Lock()
	for id, version := range versions {
		entry, exists := center.pending[id]
		if exists && entry.version == version && entry.completed {
			delete(center.pending, id)
		}
	}
	center.mu.Unlock()
	return nil
}

func (center *LogCenter) pendingCount() int {
	center.mu.Lock()
	defer center.mu.Unlock()
	return len(center.pending)
}

// SetCommitHook 设置记录成功写入后的非阻塞回调。
func (center *LogCenter) SetCommitHook(hook func([]ForwardRecord)) {
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	center.commitHook = hook
}

// RecordsAfterID 按记录 ID 升序读取增量记录。
func (center *LogCenter) RecordsAfterID(afterID uint64, limit int) ([]ForwardRecord, error) {
	center.flushMu.Lock()
	defer center.flushMu.Unlock()
	if err := center.flushLocked(); err != nil {
		return nil, err
	}
	return center.store.recordsAfterID(afterID, limit)
}

// ActiveRuleConnectionCounts 返回当前进行中的流量转发连接数。
func (center *LogCenter) ActiveRuleConnectionCounts() map[string]int64 {
	center.mu.Lock()
	defer center.mu.Unlock()
	counts := make(map[string]int64)
	for _, entry := range center.pending {
		if entry.completed || entry.record.RuleKey == "" || entry.record.Result != RecordResultActive {
			continue
		}
		counts[entry.record.RuleKey]++
	}
	return counts
}

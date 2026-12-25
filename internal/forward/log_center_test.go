package forward

import (
	"io"
	"log/slog"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestLogCenterFlushesActiveRecordsInBackground(t *testing.T) {
	database, err := OpenRecordDatabase(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()
	center, err := newLogCenter(slog.New(slog.NewTextHandler(io.Discard, nil)), newDatabaseRecordStore(database))
	if err != nil {
		t.Fatalf("newLogCenter() error = %v", err)
	}
	center.flushInterval = 20 * time.Millisecond

	counters := make([]atomic.Int64, 10)
	for index := range 10 {
		counters[index].Store(int64(index + 1))
		center.AddActive(ForwardRecord{StartedAt: time.Now(), RuleID: 1, RuleName: "batch", Result: RecordResultActive}, &counters[index], &counters[index])
	}
	center.Start()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		page, queryErr := center.store.query(ForwardRecordQuery{Page: 1, PageSize: 20})
		if queryErr != nil {
			t.Fatalf("store.query() error = %v", queryErr)
		}
		if len(page.Records) == 10 && page.Records[0].Upload >= 1 && page.Records[0].DurationMS > 0 {
			if err := center.Close(); err != nil {
				t.Fatalf("center.Close() error = %v", err)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("日志中心未在后台批量刷新进行中的记录: pending=%d", center.pendingCount())
}

func TestLogCenterQueryFlushesPendingRecordsImmediately(t *testing.T) {
	center, err := newLogCenter(nil, newRecordStore(10))
	if err != nil {
		t.Fatalf("newLogCenter() error = %v", err)
	}
	id := center.AddCompleted(ForwardRecord{StartedAt: time.Now(), RuleName: "immediate", Result: RecordResultBlocked, Detail: "拒绝"})
	page, err := center.Query(ForwardRecordQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("center.Query() error = %v", err)
	}
	if len(page.Records) != 1 || page.Records[0].ID != id || page.Records[0].Result != RecordResultBlocked {
		t.Fatalf("查询前未刷新缓存: %#v", page.Records)
	}
	if center.pendingCount() != 0 {
		t.Fatalf("已落库记录仍留在缓存中: %d", center.pendingCount())
	}
}

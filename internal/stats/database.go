package stats

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	_ "modernc.org/sqlite"
)

const (
	// DatabaseFilename 是统计数据库在数据目录下的固定文件名。
	DatabaseFilename = "stats.db"

	bucketSeconds30     = int64(30)
	bucketSecondsHour   = int64(3600)
	recentWindow        = int64(24 * 3600)
	hourlyRetention     = int64(365 * 24 * 3600)
	ipHourlyRetention   = int64(7 * 24 * 3600)
	pathHourlyRetention = int64(30 * 24 * 3600)
	progressRetention   = int64(90 * 24 * 3600)
)

// Database 封装独立 stats.db 的 SQLite 连接。
type Database struct {
	sqlDB *sql.DB
	path  string
}

// DatabasePath 返回统计数据库在配置数据库同目录下的路径。
func DatabasePath(configDatabasePath string) string {
	return filepath.Join(filepath.Dir(configDatabasePath), DatabaseFilename)
}

// OpenDatabase 打开并初始化独立统计数据库。
func OpenDatabase(path string) (*Database, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("统计数据库路径不能为空")
	}
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return nil, fmt.Errorf("创建统计数据库目录失败: %w", err)
		}
	}
	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("打开统计数据库 %s 失败: %w", path, err)
	}
	// 统计数据库使用单连接串行写入，统计查询同样是轻量范围查询。
	sqlDB.SetMaxOpenConns(1)
	for _, pragma := range []string{
		`PRAGMA busy_timeout = 5000`,
		`PRAGMA journal_mode = WAL`,
		`PRAGMA synchronous = NORMAL`,
	} {
		if _, err := sqlDB.Exec(pragma); err != nil {
			sqlDB.Close()
			return nil, fmt.Errorf("设置统计数据库参数失败: %w", err)
		}
	}
	if err := ensureStatsSchema(sqlDB); err != nil {
		sqlDB.Close()
		return nil, err
	}
	return &Database{sqlDB: sqlDB, path: path}, nil
}

// Close 关闭统计数据库连接。
func (database *Database) Close() error {
	if database == nil || database.sqlDB == nil {
		return nil
	}
	return database.sqlDB.Close()
}

// Path 返回统计数据库文件路径。
func (database *Database) Path() string {
	if database == nil {
		return ""
	}
	return database.path
}

func ensureStatsSchema(sqlDB *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS stat_rule_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			success INTEGER NOT NULL DEFAULT 0,
			client_error INTEGER NOT NULL DEFAULT 0,
			server_error INTEGER NOT NULL DEFAULT 0,
			blocked INTEGER NOT NULL DEFAULT 0,
			not_found INTEGER NOT NULL DEFAULT 0,
			upload INTEGER NOT NULL DEFAULT 0,
			download INTEGER NOT NULL DEFAULT 0,
			duration_sum_ms INTEGER NOT NULL DEFAULT 0,
			duration_max_ms INTEGER NOT NULL DEFAULT 0,
			concurrent_peak INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_rule_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			success INTEGER NOT NULL DEFAULT 0,
			client_error INTEGER NOT NULL DEFAULT 0,
			server_error INTEGER NOT NULL DEFAULT 0,
			blocked INTEGER NOT NULL DEFAULT 0,
			not_found INTEGER NOT NULL DEFAULT 0,
			upload INTEGER NOT NULL DEFAULT 0,
			download INTEGER NOT NULL DEFAULT 0,
			duration_sum_ms INTEGER NOT NULL DEFAULT 0,
			duration_max_ms INTEGER NOT NULL DEFAULT 0,
			concurrent_peak INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_status_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			status_code INTEGER NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, status_code)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_status_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			status_code INTEGER NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, status_code)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_block_reason_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			reason TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, reason)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_block_reason_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			reason TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, reason)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_ip_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			client_ip TEXT NOT NULL,
			ip_hash TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			upload INTEGER NOT NULL DEFAULT 0,
			download INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, client_ip)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_ip_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			client_ip TEXT NOT NULL,
			ip_hash TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			upload INTEGER NOT NULL DEFAULT 0,
			download INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, client_ip)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_uv_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			ip_hash TEXT NOT NULL,
			PRIMARY KEY (rule_key, bucket_start, ip_hash)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_uv_daily (
			rule_key TEXT NOT NULL,
			day TEXT NOT NULL,
			ip_hash TEXT NOT NULL,
			PRIMARY KEY (rule_key, day, ip_hash)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_path_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			path TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, path)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_path_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			path TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, path)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_region_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			region TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, region)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_region_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			region TEXT NOT NULL,
			visits INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, region)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_latency_30s (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			le_ms INTEGER NOT NULL,
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, le_ms)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_latency_hourly (
			rule_key TEXT NOT NULL,
			bucket_start INTEGER NOT NULL,
			le_ms INTEGER NOT NULL,
			count INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY (rule_key, bucket_start, le_ms)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_forward_progress (
			record_id INTEGER PRIMARY KEY,
			upload INTEGER NOT NULL DEFAULT 0,
			download INTEGER NOT NULL DEFAULT 0,
			completed INTEGER NOT NULL DEFAULT 0,
			started_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS stat_seen_records (
			record_id INTEGER PRIMARY KEY,
			processed_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS stat_rule_meta (
			rule_key TEXT PRIMARY KEY,
			kind TEXT NOT NULL,
			site_id INTEGER NOT NULL DEFAULT 0,
			site_name TEXT NOT NULL DEFAULT '',
			rule_id INTEGER NOT NULL DEFAULT 0,
			rule_name TEXT NOT NULL DEFAULT '',
			detail TEXT NOT NULL DEFAULT '',
			updated_at INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS stat_process_15s (
			sampled_at INTEGER PRIMARY KEY,
			cpu_percent REAL NOT NULL DEFAULT 0,
			memory_bytes INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS stat_process_hourly (
			bucket_start INTEGER PRIMARY KEY,
			cpu_avg REAL NOT NULL DEFAULT 0,
			cpu_min REAL NOT NULL DEFAULT 0,
			cpu_max REAL NOT NULL DEFAULT 0,
			cpu_min_at INTEGER NOT NULL DEFAULT 0,
			cpu_max_at INTEGER NOT NULL DEFAULT 0,
			memory_avg REAL NOT NULL DEFAULT 0,
			memory_min INTEGER NOT NULL DEFAULT 0,
			memory_max INTEGER NOT NULL DEFAULT 0,
			memory_min_at INTEGER NOT NULL DEFAULT 0,
			memory_max_at INTEGER NOT NULL DEFAULT 0,
			sample_count INTEGER NOT NULL DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS stat_process_anomaly (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			bucket_start INTEGER NOT NULL,
			started_at INTEGER NOT NULL,
			ended_at INTEGER NOT NULL,
			metric TEXT NOT NULL,
			direction TEXT NOT NULL,
			baseline REAL NOT NULL DEFAULT 0,
			value REAL NOT NULL DEFAULT 0,
			value_at INTEGER NOT NULL DEFAULT 0,
			sample_count INTEGER NOT NULL DEFAULT 0,
			UNIQUE(bucket_start, metric, direction, started_at)
		)`,
		`CREATE TABLE IF NOT EXISTS stat_meta (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := sqlDB.Exec(statement); err != nil {
			return fmt.Errorf("初始化统计数据库结构失败: %w", err)
		}
	}
	indexes := []string{
		`CREATE INDEX IF NOT EXISTS idx_stat_rule_30s_bucket ON stat_rule_30s(bucket_start)`,
		`CREATE INDEX IF NOT EXISTS idx_stat_rule_hourly_bucket ON stat_rule_hourly(bucket_start)`,
		`CREATE INDEX IF NOT EXISTS idx_stat_ip_30s_bucket ON stat_ip_30s(bucket_start)`,
		`CREATE INDEX IF NOT EXISTS idx_stat_ip_hourly_bucket ON stat_ip_hourly(bucket_start)`,
		`CREATE INDEX IF NOT EXISTS idx_stat_uv_daily_day ON stat_uv_daily(day)`,
		`CREATE INDEX IF NOT EXISTS idx_stat_rule_meta_kind ON stat_rule_meta(kind, site_id)`,
		`CREATE INDEX IF NOT EXISTS idx_stat_process_anomaly_bucket ON stat_process_anomaly(bucket_start)`,
	}
	for _, statement := range indexes {
		if _, err := sqlDB.Exec(statement); err != nil {
			return fmt.Errorf("创建统计数据库索引失败: %w", err)
		}
	}
	return nil
}

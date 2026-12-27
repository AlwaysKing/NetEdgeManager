package forward

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const recordDatabaseFilename = "records.db"

// RecordDatabase 封装 records.db 的 SQLite 连接。
type RecordDatabase struct {
	sqlDB *sql.DB
	path  string
}

// RecordDatabasePath 返回配置数据库同目录下的转发记录数据库路径。
func RecordDatabasePath(configDatabasePath string) string {
	return filepath.Join(filepath.Dir(configDatabasePath), recordDatabaseFilename)
}

// OpenRecordDatabase 打开并初始化独立的转发记录数据库。
func OpenRecordDatabase(path string) (*RecordDatabase, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("转发记录数据库路径不能为空")
	}
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return nil, fmt.Errorf("创建转发记录数据库目录失败: %w", err)
		}
	}

	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("打开转发记录数据库 %s 失败: %w", path, err)
	}
	// SQLite 使用单写者模型，记录写入统一通过同一连接串行执行。
	sqlDB.SetMaxOpenConns(1)
	if _, err := sqlDB.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("设置转发记录数据库参数失败: %w", err)
	}
	if err := ensureRecordDatabaseSchema(sqlDB); err != nil {
		sqlDB.Close()
		return nil, err
	}
	return &RecordDatabase{sqlDB: sqlDB, path: path}, nil
}

// Close 关闭转发记录数据库连接。
func (database *RecordDatabase) Close() error {
	if database == nil || database.sqlDB == nil {
		return nil
	}
	return database.sqlDB.Close()
}

// Path 返回转发记录数据库路径。
func (database *RecordDatabase) Path() string {
	if database == nil {
		return ""
	}
	return database.path
}

func ensureRecordDatabaseSchema(sqlDB *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS forward_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			started_at INTEGER NOT NULL,
			kind TEXT NOT NULL DEFAULT 'forward',
			protocol TEXT NOT NULL DEFAULT 'tcp',
			rule_id INTEGER NOT NULL,
			rule_name TEXT NOT NULL,
			rule_key TEXT NOT NULL DEFAULT '',
			site_id INTEGER NOT NULL DEFAULT 0,
			site_name TEXT NOT NULL DEFAULT '',
			status_code INTEGER NOT NULL DEFAULT 0,
			path TEXT NOT NULL DEFAULT '',
			reason TEXT NOT NULL DEFAULT '',
			local_port INTEGER NOT NULL,
			client TEXT NOT NULL,
			target TEXT NOT NULL,
			upload INTEGER NOT NULL DEFAULT 0,
			download INTEGER NOT NULL DEFAULT 0,
			duration_ms INTEGER NOT NULL DEFAULT 0,
			result TEXT NOT NULL,
			detail TEXT NOT NULL DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_records_started_at ON forward_records(started_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_records_result ON forward_records(result)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_records_rule ON forward_records(rule_id, local_port)`,
	}
	for _, statement := range statements {
		if _, err := sqlDB.Exec(statement); err != nil {
			return fmt.Errorf("初始化转发记录数据库结构失败: %w", err)
		}
	}
	return ensureForwardRecordColumns(sqlDB)
}

func ensureForwardRecordColumns(sqlDB *sql.DB) error {
	rows, err := sqlDB.Query(`PRAGMA table_info(forward_records)`)
	if err != nil {
		return fmt.Errorf("检查转发记录表结构失败: %w", err)
	}
	hasKind := false
	hasProtocol := false
	hasRuleKey := false
	hasSiteID := false
	hasSiteName := false
	hasStatusCode := false
	hasPath := false
	hasReason := false
	for rows.Next() {
		var cid int
		var name string
		var columnType string
		var notNull int
		var defaultValue sql.NullString
		var primaryKey int
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			rows.Close()
			return fmt.Errorf("读取转发记录表结构失败: %w", err)
		}
		if name == "kind" {
			hasKind = true
		}
		if name == "protocol" {
			hasProtocol = true
		}
		switch name {
		case "rule_key":
			hasRuleKey = true
		case "site_id":
			hasSiteID = true
		case "site_name":
			hasSiteName = true
		case "status_code":
			hasStatusCode = true
		case "path":
			hasPath = true
		case "reason":
			hasReason = true
		}
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("关闭转发记录表结构查询失败: %w", err)
	}
	if !hasKind {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN kind TEXT NOT NULL DEFAULT 'forward'`); err != nil {
			return fmt.Errorf("补充转发记录类型字段失败: %w", err)
		}
	}
	if !hasProtocol {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN protocol TEXT NOT NULL DEFAULT 'tcp'`); err != nil {
			return fmt.Errorf("补充转发记录协议字段失败: %w", err)
		}
	}
	if !hasRuleKey {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN rule_key TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("补充转发记录规则键字段失败: %w", err)
		}
	}
	if !hasSiteID {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN site_id INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("补充转发记录站点 ID 字段失败: %w", err)
		}
	}
	if !hasSiteName {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN site_name TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("补充转发记录站点名称字段失败: %w", err)
		}
	}
	if !hasStatusCode {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN status_code INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("补充转发记录状态码字段失败: %w", err)
		}
	}
	if !hasPath {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN path TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("补充转发记录路径字段失败: %w", err)
		}
	}
	if !hasReason {
		if _, err := sqlDB.Exec(`ALTER TABLE forward_records ADD COLUMN reason TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("补充转发记录原因字段失败: %w", err)
		}
	}
	if _, err := sqlDB.Exec(`CREATE INDEX IF NOT EXISTS idx_forward_records_kind ON forward_records(kind)`); err != nil {
		return fmt.Errorf("初始化转发记录类型索引失败: %w", err)
	}
	if _, err := sqlDB.Exec(`CREATE INDEX IF NOT EXISTS idx_forward_records_protocol ON forward_records(protocol)`); err != nil {
		return fmt.Errorf("初始化转发记录协议索引失败: %w", err)
	}
	return nil
}

package forward

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

const (
	configDatabaseFilename = "config.db"
	legacyConfigFilename   = "config.json"
	recordRetentionMonths  = 3
	recordRetentionLimit   = 100000
)

// Database 封装 config.db 的 SQLite 连接。
type Database struct {
	sqlDB *sql.DB
	path  string
}

// ConfigInitialization 描述配置数据库的初始化结果。
type ConfigInitialization struct {
	Config       Config
	DatabasePath string
	LegacyPath   string
	BackupPath   string
	Created      bool
	Migrated     bool
}

// AdminSession 描述一条可持久化的管理页面登录会话。
type AdminSession struct {
	TokenHash string
	ClientIP  string
	ExpiresAt time.Time
}

// OpenDatabase 打开并初始化进程内唯一的 config.db 访问入口。
func OpenDatabase(path string) (*Database, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("配置数据库路径不能为空")
	}
	directory := filepath.Dir(path)
	if directory != "." {
		if err := os.MkdirAll(directory, 0o755); err != nil {
			return nil, fmt.Errorf("创建配置数据库目录失败: %w", err)
		}
	}

	sqlDB, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("打开配置数据库 %s 失败: %w", path, err)
	}
	// SQLite 单写者模型，整个进程共用同一连接池串行访问，避免多连接写锁竞争。
	sqlDB.SetMaxOpenConns(1)
	if _, err := sqlDB.Exec(`PRAGMA busy_timeout = 5000`); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("设置配置数据库参数失败: %w", err)
	}
	if err := ensureDatabaseSchema(sqlDB); err != nil {
		sqlDB.Close()
		return nil, err
	}
	return &Database{sqlDB: sqlDB, path: path}, nil
}

// Close 关闭配置数据库连接。
func (database *Database) Close() error {
	if database == nil || database.sqlDB == nil {
		return nil
	}
	return database.sqlDB.Close()
}

// Path 返回数据库文件路径。
func (database *Database) Path() string {
	if database == nil {
		return ""
	}
	return database.path
}

// SQLDB 返回底层数据库连接，供其他内部模块复用同一 SQLite 连接池。
func (database *Database) SQLDB() *sql.DB {
	if database == nil {
		return nil
	}
	return database.sqlDB
}

func ensureDatabaseSchema(sqlDB *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS app_config (
			id INTEGER PRIMARY KEY CHECK (id = 1),
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS forward_records (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			started_at INTEGER NOT NULL,
			kind TEXT NOT NULL DEFAULT 'forward',
			protocol TEXT NOT NULL DEFAULT 'tcp',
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
		)`,
		`CREATE TABLE IF NOT EXISTS admin_sessions (
			token_hash TEXT PRIMARY KEY,
			client_ip TEXT NOT NULL,
			expires_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_records_started_at ON forward_records(started_at DESC, id DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_records_result ON forward_records(result)`,
		`CREATE INDEX IF NOT EXISTS idx_forward_records_rule ON forward_records(rule_id, local_port)`,
		`CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires_at ON admin_sessions(expires_at)`,
	}
	for _, statement := range statements {
		if _, err := sqlDB.Exec(statement); err != nil {
			return fmt.Errorf("初始化配置数据库结构失败: %w", err)
		}
	}
	if err := ensureForwardRecordColumns(sqlDB); err != nil {
		return err
	}
	return nil
}

func ensureForwardRecordColumns(sqlDB *sql.DB) error {
	rows, err := sqlDB.Query(`PRAGMA table_info(forward_records)`)
	if err != nil {
		return fmt.Errorf("检查转发记录表结构失败: %w", err)
	}
	hasKind := false
	hasProtocol := false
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
	if _, err := sqlDB.Exec(`CREATE INDEX IF NOT EXISTS idx_forward_records_kind ON forward_records(kind)`); err != nil {
		return fmt.Errorf("初始化转发记录类型索引失败: %w", err)
	}
	if _, err := sqlDB.Exec(`CREATE INDEX IF NOT EXISTS idx_forward_records_protocol ON forward_records(protocol)`); err != nil {
		return fmt.Errorf("初始化转发记录协议索引失败: %w", err)
	}
	return nil
}

// ResolveConfigPaths 根据 -config 参数解析数据库路径和旧版 JSON 配置路径。
func ResolveConfigPaths(inputPath string) (databasePath string, legacyJSONPath string) {
	trimmed := strings.TrimSpace(inputPath)
	if trimmed == "" {
		trimmed = configDatabaseFilename
	}
	if strings.EqualFold(filepath.Ext(trimmed), ".json") {
		return filepath.Join(filepath.Dir(trimmed), configDatabaseFilename), trimmed
	}
	return trimmed, filepath.Join(filepath.Dir(trimmed), legacyConfigFilename)
}

// InitializeConfig 初始化当前数据库中的配置，并在尚无配置时迁移旧版 config.json。
func (database *Database) InitializeConfig(legacyPath string) (ConfigInitialization, error) {
	config, exists, err := database.loadConfig()
	if err != nil {
		return ConfigInitialization{}, err
	}
	if exists {
		return ConfigInitialization{Config: config, DatabasePath: database.path, LegacyPath: legacyPath}, nil
	}

	if _, statErr := os.Stat(legacyPath); statErr == nil {
		legacyConfig, loadErr := loadConfigJSON(legacyPath)
		if loadErr != nil {
			return ConfigInitialization{}, loadErr
		}
		if saveErr := database.SaveConfig(legacyConfig); saveErr != nil {
			return ConfigInitialization{}, saveErr
		}
		backupPath := nextConfigBackupPath(legacyPath)
		if renameErr := os.Rename(legacyPath, backupPath); renameErr != nil {
			return ConfigInitialization{}, fmt.Errorf("迁移配置成功但备份 config.json 失败: %w", renameErr)
		}
		return ConfigInitialization{Config: legacyConfig, DatabasePath: database.path, LegacyPath: legacyPath, BackupPath: backupPath, Migrated: true}, nil
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return ConfigInitialization{}, fmt.Errorf("检查旧版配置文件失败: %w", statErr)
	}

	config = defaultConfig()
	if err := database.SaveConfig(config); err != nil {
		return ConfigInitialization{}, err
	}
	return ConfigInitialization{Config: config, DatabasePath: database.path, LegacyPath: legacyPath, Created: true}, nil
}

func nextConfigBackupPath(legacyPath string) string {
	candidate := legacyPath + ".bak"
	if _, err := os.Stat(candidate); errors.Is(err, os.ErrNotExist) {
		return candidate
	}
	return fmt.Sprintf("%s.%s.bak", legacyPath, time.Now().Format("20060102-150405.000000"))
}

func defaultConfig() Config {
	return Config{AdminPort: defaultAdminPort, Rules: []Rule{}, ProtectionRules: []ProtectionRule{}}
}

func (database *Database) loadConfig() (Config, bool, error) {
	var content string
	err := database.sqlDB.QueryRow(`SELECT data FROM app_config WHERE id = 1`).Scan(&content)
	if errors.Is(err, sql.ErrNoRows) {
		return Config{}, false, nil
	}
	if err != nil {
		return Config{}, false, fmt.Errorf("读取配置数据库失败: %w", err)
	}
	config, err := decodeConfigContent([]byte(content))
	if err != nil {
		return Config{}, false, fmt.Errorf("解析数据库配置失败: %w", err)
	}
	return config, true, nil
}

// LoadConfig 从共享数据库读取配置。
func (database *Database) LoadConfig() (Config, error) {
	config, exists, err := database.loadConfig()
	if err != nil {
		return Config{}, err
	}
	if !exists {
		return Config{}, fmt.Errorf("配置数据库中不存在配置: %s", database.path)
	}
	return config, nil
}

// SaveConfig 通过共享数据库事务保存配置。
func (database *Database) SaveConfig(config Config) error {
	if err := config.normalizeAndValidate(); err != nil {
		return err
	}
	content, err := json.Marshal(config)
	if err != nil {
		return fmt.Errorf("编码配置: %w", err)
	}
	transaction, err := database.sqlDB.Begin()
	if err != nil {
		return fmt.Errorf("开始配置事务失败: %w", err)
	}
	defer transaction.Rollback()
	_, err = transaction.Exec(
		`INSERT INTO app_config (id, data, updated_at) VALUES (1, ?, ?) ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		string(content),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("写入配置数据库失败: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("提交配置事务失败: %w", err)
	}
	return nil
}

// SaveAdminSession 保存或更新一条持久化登录会话。
func (database *Database) SaveAdminSession(tokenHash string, clientIP string, expiresAt time.Time) error {
	_, err := database.sqlDB.Exec(
		`INSERT INTO admin_sessions (token_hash, client_ip, expires_at) VALUES (?, ?, ?) ON CONFLICT(token_hash) DO UPDATE SET client_ip = excluded.client_ip, expires_at = excluded.expires_at`,
		tokenHash,
		clientIP,
		expiresAt.UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存管理会话失败: %w", err)
	}
	return nil
}

// DeleteAdminSession 删除指定登录会话。
func (database *Database) DeleteAdminSession(tokenHash string) error {
	if _, err := database.sqlDB.Exec(`DELETE FROM admin_sessions WHERE token_hash = ?`, tokenHash); err != nil {
		return fmt.Errorf("删除管理会话失败: %w", err)
	}
	return nil
}

// DeleteOtherAdminSessions 删除除指定会话外的全部持久化会话。
func (database *Database) DeleteOtherAdminSessions(keepTokenHash string) error {
	if keepTokenHash == "" {
		return database.ClearAdminSessions()
	}
	if _, err := database.sqlDB.Exec(`DELETE FROM admin_sessions WHERE token_hash <> ?`, keepTokenHash); err != nil {
		return fmt.Errorf("清理其他管理会话失败: %w", err)
	}
	return nil
}

// ClearAdminSessions 清空全部持久化登录会话。
func (database *Database) ClearAdminSessions() error {
	if _, err := database.sqlDB.Exec(`DELETE FROM admin_sessions`); err != nil {
		return fmt.Errorf("清空持久化登录会话失败: %w", err)
	}
	return nil
}

// PruneAdminSessions 删除已过期的持久化登录会话。
func (database *Database) PruneAdminSessions(now time.Time) error {
	if _, err := database.sqlDB.Exec(`DELETE FROM admin_sessions WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return fmt.Errorf("清理过期管理会话失败: %w", err)
	}
	return nil
}

// ReplaceAdminSessions 使用当前内存会话整体替换持久化会话。
func (database *Database) ReplaceAdminSessions(sessions []AdminSession) error {
	transaction, err := database.sqlDB.Begin()
	if err != nil {
		return fmt.Errorf("开始管理会话事务失败: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`DELETE FROM admin_sessions`); err != nil {
		return fmt.Errorf("清空持久化登录会话失败: %w", err)
	}
	statement, err := transaction.Prepare(`INSERT INTO admin_sessions (token_hash, client_ip, expires_at) VALUES (?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("准备管理会话写入失败: %w", err)
	}
	for _, session := range sessions {
		if _, err := statement.Exec(session.TokenHash, session.ClientIP, session.ExpiresAt.UnixMilli()); err != nil {
			statement.Close()
			return fmt.Errorf("写入管理会话失败: %w", err)
		}
	}
	if err := statement.Close(); err != nil {
		return fmt.Errorf("关闭管理会话写入语句失败: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("提交管理会话事务失败: %w", err)
	}
	return nil
}

// LoadAdminSessions 读取未过期的持久化登录会话。
func (database *Database) LoadAdminSessions(now time.Time) ([]AdminSession, error) {
	transaction, err := database.sqlDB.Begin()
	if err != nil {
		return nil, fmt.Errorf("开始管理会话读取事务失败: %w", err)
	}
	defer transaction.Rollback()
	if _, err := transaction.Exec(`DELETE FROM admin_sessions WHERE expires_at <= ?`, now.UnixMilli()); err != nil {
		return nil, fmt.Errorf("清理过期管理会话失败: %w", err)
	}
	rows, err := transaction.Query(`SELECT token_hash, client_ip, expires_at FROM admin_sessions WHERE expires_at > ?`, now.UnixMilli())
	if err != nil {
		return nil, fmt.Errorf("读取持久化登录会话失败: %w", err)
	}
	sessions := make([]AdminSession, 0)
	for rows.Next() {
		var session AdminSession
		var expiresAt int64
		if err := rows.Scan(&session.TokenHash, &session.ClientIP, &expiresAt); err != nil {
			rows.Close()
			return nil, fmt.Errorf("解析持久化登录会话失败: %w", err)
		}
		session.ExpiresAt = time.UnixMilli(expiresAt)
		sessions = append(sessions, session)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, fmt.Errorf("读取持久化登录会话失败: %w", err)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("关闭持久化登录会话结果集失败: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return nil, fmt.Errorf("提交管理会话读取事务失败: %w", err)
	}
	return sessions, nil
}

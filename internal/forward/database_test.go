package forward

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDatabaseAdminSessionPersistence(t *testing.T) {
	database, err := OpenDatabase(filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	defer database.Close()

	now := time.Now()
	if err := database.SaveAdminSession("hash-a", "192.168.1.10", now.Add(time.Hour)); err != nil {
		t.Fatalf("SaveAdminSession() error = %v", err)
	}
	if err := database.SaveAdminSession("hash-b", "192.168.1.11", now.Add(2*time.Hour)); err != nil {
		t.Fatalf("SaveAdminSession() error = %v", err)
	}
	sessions, err := database.LoadAdminSessions(now)
	if err != nil {
		t.Fatalf("LoadAdminSessions() error = %v", err)
	}
	if len(sessions) != 2 {
		t.Fatalf("持久化会话数 = %d, want 2", len(sessions))
	}

	if err := database.DeleteOtherAdminSessions("hash-a"); err != nil {
		t.Fatalf("DeleteOtherAdminSessions() error = %v", err)
	}
	sessions, err = database.LoadAdminSessions(now)
	if err != nil {
		t.Fatalf("再次 LoadAdminSessions() error = %v", err)
	}
	if len(sessions) != 1 || sessions[0].TokenHash != "hash-a" || sessions[0].ClientIP != "192.168.1.10" {
		t.Fatalf("保留的持久化会话 = %#v", sessions)
	}

	sessions, err = database.LoadAdminSessions(now.Add(3 * time.Hour))
	if err != nil {
		t.Fatalf("过期 LoadAdminSessions() error = %v", err)
	}
	if len(sessions) != 0 {
		t.Fatalf("过期会话未清理: %#v", sessions)
	}
}

func TestOpenDatabaseDropsLegacyForwardRecords(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.db")
	database, err := OpenDatabase(path)
	if err != nil {
		t.Fatalf("OpenDatabase() error = %v", err)
	}
	if _, err := database.SQLDB().Exec(`CREATE TABLE forward_records (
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
	if _, err := database.SQLDB().Exec(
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
	if err := database.SaveAdminSession("keep-session", "192.168.1.10", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("保存管理会话失败: %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("关闭旧配置数据库失败: %v", err)
	}

	reopened, err := OpenDatabase(path)
	if err != nil {
		t.Fatalf("重新打开配置数据库失败: %v", err)
	}
	defer reopened.Close()

	var count int
	if err := reopened.SQLDB().QueryRow(
		`SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'forward_records'`,
	).Scan(&count); err != nil {
		t.Fatalf("检查旧版记录表失败: %v", err)
	}
	if count != 0 {
		t.Fatalf("配置数据库中的旧版记录表未删除")
	}
	sessions, err := reopened.LoadAdminSessions(time.Now())
	if err != nil {
		t.Fatalf("读取管理会话失败: %v", err)
	}
	if len(sessions) != 1 || sessions[0].TokenHash != "keep-session" {
		t.Fatalf("清理旧记录影响了管理会话: %#v", sessions)
	}
}

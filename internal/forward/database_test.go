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

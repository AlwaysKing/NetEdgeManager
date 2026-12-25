package forward

import (
	"path/filepath"
	"testing"
)

func TestRecordDatabasePathFollowsConfigDirectory(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "custom")
	tests := map[string]string{
		"config.db":                           "records.db",
		filepath.Join(directory, "custom.db"): filepath.Join(directory, "records.db"),
	}
	for configPath, expected := range tests {
		if actual := RecordDatabasePath(configPath); actual != expected {
			t.Fatalf("RecordDatabasePath(%q) = %q, want %q", configPath, actual, expected)
		}
	}
}

func TestOpenRecordDatabaseCreatesRecordSchema(t *testing.T) {
	database, err := OpenRecordDatabase(filepath.Join(t.TempDir(), "records.db"))
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	defer database.Close()

	for _, column := range []string{"kind", "protocol"} {
		var count int
		if err := database.sqlDB.QueryRow(
			`SELECT COUNT(*) FROM pragma_table_info('forward_records') WHERE name = ?`,
			column,
		).Scan(&count); err != nil {
			t.Fatalf("检查记录表字段 %s 失败: %v", column, err)
		}
		if count != 1 {
			t.Fatalf("记录表缺少字段 %s", column)
		}
	}
}

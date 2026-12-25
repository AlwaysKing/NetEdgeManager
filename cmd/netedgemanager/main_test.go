package main

import (
	"path/filepath"
	"testing"
)

func TestResolveRuntimePaths(t *testing.T) {
	base := t.TempDir()
	executableDir := filepath.Join(base, "bin")
	executablePath := filepath.Join(executableDir, "netedgemanager")
	dataDir := filepath.Join(base, "data")

	tests := []struct {
		name           string
		dataInput      string
		executablePath string
		want           runtimePaths
	}{
		{
			name:           "默认使用可执行文件所在目录",
			executablePath: executablePath,
			want: runtimePaths{
				dataDirectory:  executableDir,
				configDatabase: filepath.Join(executableDir, configDatabaseFilename),
				legacyConfig:   filepath.Join(executableDir, legacyConfigFilename),
				recordDatabase: filepath.Join(executableDir, recordDatabaseFilename),
				geoIPDatabase:  filepath.Join(executableDir, geoIPDatabaseFilename),
			},
		},
		{
			name:      "显式指定数据目录",
			dataInput: dataDir,
			want: runtimePaths{
				dataDirectory:  dataDir,
				configDatabase: filepath.Join(dataDir, configDatabaseFilename),
				legacyConfig:   filepath.Join(dataDir, legacyConfigFilename),
				recordDatabase: filepath.Join(dataDir, recordDatabaseFilename),
				geoIPDatabase:  filepath.Join(dataDir, geoIPDatabaseFilename),
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			actual, err := resolveRuntimePaths(test.dataInput, test.executablePath)
			if err != nil {
				t.Fatalf("resolveRuntimePaths() error = %v", err)
			}
			if actual != test.want {
				t.Fatalf("resolveRuntimePaths() = %#v, want %#v", actual, test.want)
			}
		})
	}
}

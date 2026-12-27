package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"netedgemanager/internal/admin"
	"netedgemanager/internal/authgate"
	"netedgemanager/internal/certmanager"
	"netedgemanager/internal/ddns"
	"netedgemanager/internal/forward"
	"netedgemanager/internal/geoip"
	"netedgemanager/internal/reverseproxy"
	"netedgemanager/internal/stats"
)

const (
	shutdownTimeout        = 5 * time.Second
	configDatabaseFilename = "config.db"
	legacyConfigFilename   = "config.json"
	recordDatabaseFilename = "records.db"
	geoIPDatabaseFilename  = "geoip.mmdb"
)

type runtimePaths struct {
	dataDirectory  string
	configDatabase string
	legacyConfig   string
	recordDatabase string
	geoIPDatabase  string
}

func resolveRuntimePaths(dataInput, executablePath string) (runtimePaths, error) {
	dataInput = strings.TrimSpace(dataInput)
	var dataDirectory string
	if dataInput != "" {
		absolute, err := filepath.Abs(dataInput)
		if err != nil {
			return runtimePaths{}, fmt.Errorf("解析数据目录 %q 失败: %w", dataInput, err)
		}
		dataDirectory = filepath.Clean(absolute)
	} else {
		executablePath = strings.TrimSpace(executablePath)
		if executablePath == "" {
			return runtimePaths{}, errors.New("无法确定可执行文件所在目录")
		}
		if resolved, err := filepath.EvalSymlinks(executablePath); err == nil {
			executablePath = resolved
		}
		absolute, err := filepath.Abs(filepath.Dir(executablePath))
		if err != nil {
			return runtimePaths{}, fmt.Errorf("解析可执行文件所在目录失败: %w", err)
		}
		dataDirectory = filepath.Clean(absolute)
	}
	return runtimePaths{
		dataDirectory:  dataDirectory,
		configDatabase: filepath.Join(dataDirectory, configDatabaseFilename),
		legacyConfig:   filepath.Join(dataDirectory, legacyConfigFilename),
		recordDatabase: filepath.Join(dataDirectory, recordDatabaseFilename),
		geoIPDatabase:  filepath.Join(dataDirectory, geoIPDatabaseFilename),
	}, nil
}

func main() {
	dataPath := flag.String("data", "", "数据目录路径；未指定时使用可执行文件所在目录")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	executablePath := ""
	if strings.TrimSpace(*dataPath) == "" {
		var err error
		executablePath, err = os.Executable()
		if err != nil {
			logger.Error("获取可执行文件路径失败", "error", err)
			os.Exit(1)
		}
	}
	paths, err := resolveRuntimePaths(*dataPath, executablePath)
	if err != nil {
		logger.Error("解析数据目录失败", "error", err)
		os.Exit(1)
	}
	logger.Info("数据目录已确定", "data_dir", paths.dataDirectory)
	databasePath := paths.configDatabase
	legacyConfigPath := paths.legacyConfig
	database, err := forward.OpenDatabase(databasePath)
	if err != nil {
		logger.Error("打开配置数据库失败", "database", databasePath, "error", err)
		os.Exit(1)
	}
	initialization, err := database.InitializeConfig(legacyConfigPath)
	if err != nil {
		logger.Error("初始化配置数据库失败", "database", databasePath, "error", err)
		_ = database.Close()
		os.Exit(1)
	}
	config := initialization.Config
	if initialization.Migrated {
		logger.Info("已将旧版配置迁移到 config.db", "database", databasePath, "legacy", initialization.LegacyPath, "backup", initialization.BackupPath)
	} else if initialization.Created {
		logger.Info("未找到配置，已在数据库中创建默认配置", "database", databasePath, "admin_port", config.AdminPort)
	}
	if forward.AssignRuleUIDs(config.Rules) {
		if err := database.SaveConfig(config); err != nil {
			logger.Error("持久化流量转发规则标识失败", "error", err)
			_ = database.Close()
			os.Exit(1)
		}
	}

	recordDatabasePath := paths.recordDatabase
	recordDatabase, err := forward.OpenRecordDatabase(recordDatabasePath)
	if err != nil {
		logger.Error("打开转发记录数据库失败", "database", recordDatabasePath, "error", err)
		_ = database.Close()
		os.Exit(1)
	}

	geoPath := paths.geoIPDatabase
	manager := forward.NewManager(logger)
	if err := manager.SetRecordDatabase(recordDatabase); err != nil {
		logger.Error("启用转发记录数据库失败", "database", recordDatabasePath, "error", err)
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	geoDatabase, geoErr := geoip.OpenCityDatabase(geoPath)
	geoNeedsUpdate := true
	if geoErr == nil {
		manager.SetGeoIP(geoDatabase)
		geoNeedsUpdate = geoip.DatabaseNeedsUpdate(geoPath, geoDatabase, time.Now())
		if geoNeedsUpdate {
			logger.Info("GeoIP 城市数据库已加载，将在后台检查更新", "path", geoPath)
		}
	} else if errors.Is(geoErr, os.ErrNotExist) {
		logger.Info("未找到 GeoIP 城市数据库，将在后台自动下载", "path", geoPath)
	} else {
		logger.Warn("现有 GeoIP 城市数据库不可用，将在后台重新下载", "path", geoPath, "error", geoErr)
	}

	statsDatabasePath := stats.DatabasePath(paths.configDatabase)
	statsDatabase, err := stats.OpenDatabase(statsDatabasePath)
	if err != nil {
		logger.Error("打开统计数据库失败", "database", statsDatabasePath, "error", err)
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	statsService := stats.NewService(statsDatabase, logger)
	statsService.SetLocationResolver(manager.ClientLocationLabel)
	statsService.SetRecordSource(func(afterID uint64, limit int) ([]forward.ForwardRecord, error) {
		return forward.LoadRecordsAfterID(recordDatabase, afterID, limit)
	})
	statsService.AddActiveSnapshot(manager.ActiveRuleConnectionCounts)
	if err := statsService.Start(); err != nil {
		logger.Error("启动统计服务失败", "error", err)
		_ = statsDatabase.Close()
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	manager.SetRecordCommitHook(statsService.Enqueue)

	if err := manager.Start(config); err != nil {
		logger.Error("启动端口转发失败", "error", err)
		statsService.Stop()
		_ = statsDatabase.Close()
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	adminServer := admin.NewServer(manager, database, config, logger)
	adminServer.SetDataDirectory(paths.dataDirectory)
	accessAuthManager, err := authgate.NewManager(database.SQLDB(), logger)
	if err != nil {
		logger.Error("启动认证管理失败", "error", err)
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	accessAuthManager.SetProtectionBlacklistProvider(manager)
	adminServer.SetAccessAuthManager(accessAuthManager)

	proxyManager, err := reverseproxy.NewManager(database.SQLDB(), logger, func(port int) string {
		if port == adminServer.ConfiguredAdminPort() {
			return fmt.Sprintf("管理端口 %d", port)
		}
		for _, rule := range manager.Snapshot() {
			if forward.RuleUsesPort(rule, port) {
				return fmt.Sprintf("流量转发“%s”", rule.Name)
			}
		}
		return ""
	})
	if err != nil {
		logger.Error("启动反向代理管理失败", "error", err)
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	statsService.AddActiveSnapshot(proxyManager.ActiveRuleRequestCounts)
	proxyManager.SetAccessAuthProvider(accessAuthManager)
	proxyManager.SetRecordProvider(manager)

	ddnsManager, err := ddns.NewManager(database.SQLDB(), logger)
	if err != nil {
		logger.Error("启动 DDNS 管理失败", "error", err)
		_ = proxyManager.Close(context.Background())
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}

	certificateManager, err := certmanager.NewManager(database.SQLDB(), paths.dataDirectory, logger, func(port int) string {
		if port == adminServer.ConfiguredAdminPort() {
			return fmt.Sprintf("管理端口 %d", port)
		}
		for _, rule := range manager.Snapshot() {
			if forward.RuleUsesPort(rule, port) {
				return fmt.Sprintf("流量转发“%s”", rule.Name)
			}
		}
		if owner := proxyManager.PortOwner(port, 0); owner != "" {
			return owner
		}
		return ""
	}, ddnsManager)
	if err != nil {
		logger.Error("启动证书管理失败", "error", err)
		_ = ddnsManager.Close(context.Background())
		_ = proxyManager.Close(context.Background())
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}

	if err := proxyManager.Start(certificateManager, manager); err != nil {
		logger.Error("启动反向代理失败", "error", err)
		_ = ddnsManager.Close(context.Background())
		_ = proxyManager.Close(context.Background())
		_ = certificateManager.Close()
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}

	if err := ddnsManager.Start(); err != nil {
		logger.Error("启动 DDNS 后台任务失败", "error", err)
		_ = proxyManager.Close(context.Background())
		_ = certificateManager.Close()
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}

	adminServer.SetCertificateManager(certificateManager)
	adminServer.SetReverseProxyManager(proxyManager)
	adminServer.SetDDNSManager(ddnsManager)
	adminServer.SetStatsService(statsService)
	if err := adminServer.Start(); err != nil {
		logger.Error("启动管理页面失败", "error", err)
		_ = ddnsManager.Close(context.Background())
		_ = proxyManager.Close(context.Background())
		_ = certificateManager.Close()
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	logger.Info("管理页面已启动", "listen", fmt.Sprintf("0.0.0.0:%d", config.AdminPort), "rules", len(config.Rules), "certificates", len(certificateManager.List()), "reverse_proxies", len(proxyManager.List()), "ddns_providers", len(ddnsManager.ListProviders()))

	geoIPCtx, cancelGeoIP := context.WithCancel(context.Background())
	var geoIPSyncDone <-chan struct{}
	if geoNeedsUpdate {
		geoIPSyncDone = adminServer.StartGeoIPBackgroundSync(geoIPCtx)
	}

	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	<-signals
	signal.Stop(signals)

	logger.Info("收到退出信号，正在关闭")
	cancelGeoIP()
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	adminErr := adminServer.Close(shutdownContext)
	if geoIPSyncDone != nil {
		select {
		case <-geoIPSyncDone:
		case <-shutdownContext.Done():
		}
	}
	cancel()
	proxyErr := proxyManager.Close(shutdownContext)
	certificateErr := certificateManager.Close()
	ddnsErr := ddnsManager.Close(shutdownContext)
	managerErr := manager.Close()
	statsService.Stop()
	statsDatabaseErr := statsDatabase.Close()
	recordDatabaseErr := recordDatabase.Close()
	databaseErr := database.Close()
	if err := errors.Join(adminErr, proxyErr, certificateErr, ddnsErr, managerErr, statsDatabaseErr, recordDatabaseErr, databaseErr); err != nil {
		logger.Error("关闭失败", "error", err)
		os.Exit(1)
	}
}

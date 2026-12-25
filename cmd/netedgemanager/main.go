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
	"syscall"
	"time"

	"netedgemanager/internal/admin"
	"netedgemanager/internal/authgate"
	"netedgemanager/internal/certmanager"
	"netedgemanager/internal/ddns"
	"netedgemanager/internal/forward"
	"netedgemanager/internal/geoip"
	"netedgemanager/internal/reverseproxy"
)

const shutdownTimeout = 5 * time.Second

func main() {
	configPath := flag.String("config", "config.db", "SQLite 配置数据库路径（兼容旧版 config.json 路径）")
	flag.Parse()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	databasePath, legacyConfigPath := forward.ResolveConfigPaths(*configPath)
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

	recordDatabasePath := forward.RecordDatabasePath(databasePath)
	recordDatabase, err := forward.OpenRecordDatabase(recordDatabasePath)
	if err != nil {
		logger.Error("打开转发记录数据库失败", "database", recordDatabasePath, "error", err)
		_ = database.Close()
		os.Exit(1)
	}

	geoPath := filepath.Join(filepath.Dir(databasePath), "geoip.mmdb")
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
	if err := manager.Start(config); err != nil {
		logger.Error("启动端口转发失败", "error", err)
		_ = manager.Close()
		_ = recordDatabase.Close()
		_ = database.Close()
		os.Exit(1)
	}
	adminServer := admin.NewServer(manager, database, config, logger)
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

	certificateManager, err := certmanager.NewManager(database.SQLDB(), filepath.Dir(databasePath), logger, func(port int) string {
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
	recordDatabaseErr := recordDatabase.Close()
	databaseErr := database.Close()
	if err := errors.Join(adminErr, proxyErr, certificateErr, ddnsErr, managerErr, recordDatabaseErr, databaseErr); err != nil {
		logger.Error("关闭失败", "error", err)
		os.Exit(1)
	}
}

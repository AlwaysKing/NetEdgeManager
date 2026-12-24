package admin

import (
	"context"
	"fmt"
	"net/http"
	"time"
)

const geoIPUpdateTimeout = 5 * time.Minute

// StartGeoIPBackgroundSync 在后台补齐缺失或过期的 GeoIP 数据库。
func (server *Server) StartGeoIPBackgroundSync(ctx context.Context) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !server.geoIPUpdateMu.TryLock() {
			return
		}
		defer server.geoIPUpdateMu.Unlock()

		database, err := server.geoIPEnsurer(ctx, server.geoIPPath())
		if err != nil {
			if ctx.Err() == nil {
				server.logger.Warn("后台同步 GeoIP 城市数据库失败，地区条件将在数据可用前拒绝访问", "error", err)
			}
			return
		}
		if database == nil {
			return
		}
		if ctx.Err() != nil {
			_ = database.Close()
			return
		}
		server.manager.SetGeoIP(database)
		server.logger.Info(
			"GeoIP 城市数据库已在后台就绪",
			"database_type", database.DatabaseType(),
			"build_time", database.BuildTime(),
		)
	}()
	return done
}

func (server *Server) handleGeoIPUpdate(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.geoIPUpdateMu.TryLock() {
		writeError(writer, http.StatusConflict, "GeoIP 数据正在更新，请稍候")
		return
	}
	defer server.geoIPUpdateMu.Unlock()

	controller := http.NewResponseController(writer)
	_ = controller.SetWriteDeadline(time.Now().Add(geoIPUpdateTimeout))

	database, err := server.geoIPUpdater(request.Context(), server.geoIPPath())
	if err != nil {
		writeError(writer, http.StatusBadGateway, fmt.Sprintf("更新 GeoIP 数据失败: %v", err))
		return
	}
	if database != nil {
		server.manager.SetGeoIP(database)
	}
	writeJSON(writer, http.StatusOK, server.settingsSnapshot())
}

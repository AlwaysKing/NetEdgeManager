package admin

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netedgemanager/internal/forward"
)

func (server *Server) requireStatsService(writer http.ResponseWriter) bool {
	if server.statsService == nil {
		writeError(writer, http.StatusServiceUnavailable, "统计服务尚未初始化")
		return false
	}
	return true
}

func (server *Server) handleStatsSummary(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.requireStatsService(writer) {
		return
	}
	from, to, err := parseStatsTimeRange(request, 24*time.Hour)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	summary, err := server.statsService.Summary(from, to)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取统计总览失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, summary)
}

func (server *Server) handleStatsRules(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.requireStatsService(writer) {
		return
	}
	kind, siteID, err := parseStatsKindAndSite(request)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	from, to, err := parseStatsTimeRange(request, 24*time.Hour)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	items, err := server.statsService.RuleAggregates(kind, siteID, from, to)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取规则统计失败: %v", err))
		return
	}
	series, err := server.statsService.KindSeries(kind, siteID, from, to)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取模块统计趋势失败: %v", err))
		return
	}
	response := map[string]any{"from": from.Unix(), "to": to.Unix(), "rules": items, "series": series}
	if kind == forward.RecordKindReverseProxy && siteID == 0 {
		siteSeries, err := server.statsService.SiteSeries(kind, from, to)
		if err != nil {
			writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取站点统计趋势失败: %v", err))
			return
		}
		response["site_series"] = siteSeries
	}
	if siteID > 0 {
		ruleSeries, err := server.statsService.RuleSeries(kind, siteID, from, to)
		if err != nil {
			writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取子规则统计趋势失败: %v", err))
			return
		}
		response["rule_series"] = ruleSeries
	}
	writeJSON(writer, http.StatusOK, response)
}

func (server *Server) handleStatsRecent30s(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.requireStatsService(writer) {
		return
	}
	kind, siteID, err := parseStatsKindAndSite(request)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	recent, err := server.statsService.Recent30s(kind, siteID, time.Now())
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取近 30 秒统计失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, recent)
}

func (server *Server) handleStatsRecentActivity(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.requireStatsService(writer) {
		return
	}
	kind, siteID, err := parseStatsKindAndSite(request)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	activity, err := server.statsService.RecentActivity(kind, siteID, time.Now())
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取近期访问量失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, activity)
}

func (server *Server) handleStatsProcess(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.requireStatsService(writer) {
		return
	}
	from, to, err := parseStatsTimeRange(request, 24*time.Hour)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	metrics, err := server.statsService.ProcessMetrics(from, to)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取进程资源统计失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, metrics)
}

func (server *Server) handleStatsRule(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if !server.requireStatsService(writer) {
		return
	}
	ruleKey := strings.TrimSpace(request.URL.Query().Get("rule_key"))
	if ruleKey == "" {
		writeError(writer, http.StatusBadRequest, "规则统计键不能为空")
		return
	}
	from, to, err := parseStatsTimeRange(request, 24*time.Hour)
	if err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	granularity := strings.TrimSpace(request.URL.Query().Get("granularity"))
	detail, err := server.statsService.RuleDetail(ruleKey, from, to, granularity)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, fmt.Sprintf("读取规则统计详情失败: %v", err))
		return
	}
	writeJSON(writer, http.StatusOK, detail)
}

func parseStatsKindAndSite(request *http.Request) (string, int, error) {
	kind := strings.TrimSpace(request.URL.Query().Get("kind"))
	if kind == "" {
		kind = forward.RecordKindForward
	}
	if kind != forward.RecordKindForward && kind != forward.RecordKindReverseProxy {
		return "", 0, fmt.Errorf("统计类型无效")
	}
	siteID := 0
	if raw := strings.TrimSpace(request.URL.Query().Get("site_id")); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			return "", 0, fmt.Errorf("站点 ID 无效")
		}
		siteID = parsed
	}
	return kind, siteID, nil
}

func parseStatsTimeRange(request *http.Request, fallback time.Duration) (time.Time, time.Time, error) {
	now := time.Now()
	fromRaw := strings.TrimSpace(request.URL.Query().Get("from"))
	toRaw := strings.TrimSpace(request.URL.Query().Get("to"))
	if fromRaw != "" || toRaw != "" {
		to := now
		from := now.Add(-fallback)
		var err error
		if toRaw != "" {
			to, err = parseStatsTimestamp(toRaw)
			if err != nil {
				return time.Time{}, time.Time{}, fmt.Errorf("结束时间无效: %w", err)
			}
		}
		if fromRaw != "" {
			from, err = parseStatsTimestamp(fromRaw)
			if err != nil {
				return time.Time{}, time.Time{}, fmt.Errorf("开始时间无效: %w", err)
			}
		}
		if from.After(to) {
			return time.Time{}, time.Time{}, fmt.Errorf("开始时间不能晚于结束时间")
		}
		return from, to, nil
	}

	rangeKey := strings.ToLower(strings.TrimSpace(request.URL.Query().Get("range")))
	if rangeKey == "" {
		rangeKey = "24h"
	}
	var duration time.Duration
	switch rangeKey {
	case "30s":
		duration = 30 * time.Second
	case "1h":
		duration = time.Hour
	case "24h", "1d":
		duration = 24 * time.Hour
	case "7d":
		duration = 7 * 24 * time.Hour
	case "30d":
		duration = 30 * 24 * time.Hour
	case "90d":
		duration = 90 * 24 * time.Hour
	case "1y", "365d":
		duration = 365 * 24 * time.Hour
	default:
		return time.Time{}, time.Time{}, fmt.Errorf("不支持的时间范围: %s", rangeKey)
	}
	return now.Add(-duration), now, nil
}

func parseStatsTimestamp(raw string) (time.Time, error) {
	if value, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64); err == nil {
		if value > 1_000_000_000_000 {
			return time.UnixMilli(value).Local(), nil
		}
		return time.Unix(value, 0).Local(), nil
	}
	parsed, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return time.Time{}, fmt.Errorf("应为 Unix 时间戳或 RFC3339 时间")
	}
	return parsed.Local(), nil
}

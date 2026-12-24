package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"netedgemanager/internal/forward"
)

func (server *Server) handleBlacklist(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.manager.Blacklist())
	case http.MethodPost:
		server.addBlacklistEntry(writer, request)
	case http.MethodDelete:
		server.removeBlacklistEntry(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) addBlacklistEntry(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var payload struct {
		IP              string `json:"ip"`
		DurationSeconds int    `json:"duration_seconds"`
	}
	if err := decoder.Decode(&payload); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析黑名单添加请求失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	ip := normalizeBlacklistIP(payload.IP)
	if ip == nil {
		writeError(writer, http.StatusBadRequest, "IP 地址无效")
		return
	}
	if payload.DurationSeconds < 0 || payload.DurationSeconds > forward.MaxBlacklistDurationSeconds {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("封禁时长必须在 0 到 %d 秒之间，0 表示永久", forward.MaxBlacklistDurationSeconds))
		return
	}
	entry, added := server.manager.AddManualBlacklistEntry(ip.String(), payload.DurationSeconds)
	if !added {
		writeError(writer, http.StatusConflict, "黑名单条目数量已达上限")
		return
	}
	writeJSON(writer, http.StatusCreated, entry)
}

func (server *Server) removeBlacklistEntry(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var payload struct {
		RuleID int    `json:"rule_id"`
		IP     string `json:"ip"`
	}
	if err := decoder.Decode(&payload); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析黑名单解除请求失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	ip := normalizeBlacklistIP(payload.IP)
	if (payload.RuleID != forward.ManualBlacklistSourceID && payload.RuleID < 1) || ip == nil {
		writeError(writer, http.StatusBadRequest, "黑名单条目无效")
		return
	}
	if !server.manager.RemoveBlacklistEntry(payload.RuleID, ip.String()) {
		writeError(writer, http.StatusNotFound, "黑名单条目不存在或已解除")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func normalizeBlacklistIP(value string) net.IP {
	ip := net.ParseIP(strings.TrimSpace(value))
	if ip == nil {
		return nil
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4
	}
	return ip
}

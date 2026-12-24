package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"netedgemanager/internal/forward"
	"netedgemanager/internal/reverseproxy"
)

func (server *Server) handleReverseProxies(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.proxyManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "反向代理尚未初始化")
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.proxyManager.List())
	case http.MethodPost:
		server.createReverseProxy(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleReverseProxy(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.proxyManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "反向代理尚未初始化")
		return
	}

	path := strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/reverse-proxies/"), "/")
	parts := strings.Split(path, "/")
	if path == "" || len(parts) > 3 {
		writeError(writer, http.StatusBadRequest, "反向代理站点地址无效")
		return
	}
	siteID, err := strconv.Atoi(parts[0])
	if err != nil || siteID < 1 {
		writeError(writer, http.StatusBadRequest, "反向代理站点 ID 无效")
		return
	}

	if len(parts) == 1 {
		if request.Method != http.MethodPatch && request.Method != http.MethodDelete {
			writer.Header().Set("Allow", http.MethodPatch+", "+http.MethodDelete)
			writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
			return
		}
		if request.Method == http.MethodPatch {
			server.updateReverseProxy(writer, request, siteID)
			return
		}
		server.opsMu.Lock()
		err := server.proxyManager.Delete(siteID)
		if err == nil {
			server.reconcileReverseProxyDDNSSync()
		}
		server.opsMu.Unlock()
		if err != nil {
			writeReverseProxyError(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
		return
	}

	if parts[1] != "rules" {
		writeError(writer, http.StatusBadRequest, "反向代理规则地址无效")
		return
	}
	if len(parts) == 2 {
		if request.Method != http.MethodGet && request.Method != http.MethodPost {
			writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
			writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
			return
		}
		if request.Method == http.MethodGet {
			views, err := server.proxyManager.ListRules(siteID)
			if err != nil {
				writeReverseProxyError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, views)
			return
		}
		server.createReverseProxyRule(writer, request, siteID)
		return
	}

	ruleID, err := strconv.Atoi(parts[2])
	if err != nil || ruleID < 1 {
		writeError(writer, http.StatusBadRequest, "反向代理子域名规则 ID 无效")
		return
	}
	if request.Method != http.MethodPatch && request.Method != http.MethodDelete {
		writer.Header().Set("Allow", http.MethodPatch+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if request.Method == http.MethodPatch {
		server.updateReverseProxyRule(writer, request, siteID, ruleID)
		return
	}
	server.opsMu.Lock()
	err = server.proxyManager.DeleteRule(siteID, ruleID)
	if err == nil {
		server.reconcileReverseProxyDDNSSync()
	}
	server.opsMu.Unlock()
	if err != nil {
		writeReverseProxyError(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (server *Server) createReverseProxy(writer http.ResponseWriter, request *http.Request) {
	var input reverseproxy.SiteInput
	if !decodeJSONBody(writer, request, "反向代理站点", &input) {
		return
	}
	server.opsMu.Lock()
	defer server.opsMu.Unlock()
	if conflict := server.reverseProxyAdminPortConflict(input.Listeners); conflict != "" {
		writeError(writer, http.StatusConflict, conflict)
		return
	}
	if err := server.validateReverseProxyProtectionRuleIDs(input.ProtectionRuleIDs); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	view, err := server.proxyManager.Create(input)
	if err != nil {
		writeReverseProxyError(writer, err)
		return
	}
	writeJSON(writer, http.StatusCreated, view)
}

func (server *Server) updateReverseProxy(writer http.ResponseWriter, request *http.Request, id int) {
	var patch reverseproxy.SitePatch
	if !decodeJSONBody(writer, request, "反向代理站点修改", &patch) {
		return
	}
	if patch.Empty() {
		writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
		return
	}
	server.opsMu.Lock()
	defer server.opsMu.Unlock()
	if patch.Listeners != nil {
		if conflict := server.reverseProxyAdminPortConflict(*patch.Listeners); conflict != "" {
			writeError(writer, http.StatusConflict, conflict)
			return
		}
	}
	if patch.ProtectionRuleIDs != nil {
		if err := server.validateReverseProxyProtectionRuleIDs(*patch.ProtectionRuleIDs); err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
	}
	view, err := server.proxyManager.Update(id, patch)
	if err != nil {
		writeReverseProxyError(writer, err)
		return
	}
	server.reconcileReverseProxyDDNSSync()
	writeJSON(writer, http.StatusOK, view)
}

func (server *Server) createReverseProxyRule(writer http.ResponseWriter, request *http.Request, siteID int) {
	var input reverseproxy.RuleInput
	if !decodeJSONBody(writer, request, "反向代理子域名规则", &input) {
		return
	}
	server.opsMu.Lock()
	defer server.opsMu.Unlock()
	if err := server.validateReverseProxyProtectionRuleIDs(input.ProtectionRuleIDs); err != nil {
		writeError(writer, http.StatusBadRequest, err.Error())
		return
	}
	view, err := server.proxyManager.CreateRule(siteID, input)
	if err != nil {
		writeReverseProxyError(writer, err)
		return
	}
	view.DNSSyncWarning = strings.Join(server.reconcileReverseProxyDDNSSync(), "；")
	writeJSON(writer, http.StatusCreated, view)
}

func (server *Server) updateReverseProxyRule(
	writer http.ResponseWriter,
	request *http.Request,
	siteID int,
	ruleID int,
) {
	var patch reverseproxy.RulePatch
	if !decodeJSONBody(writer, request, "反向代理子域名规则修改", &patch) {
		return
	}
	if patch.Empty() {
		writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
		return
	}
	server.opsMu.Lock()
	defer server.opsMu.Unlock()
	if patch.ProtectionRuleIDs != nil {
		if err := server.validateReverseProxyProtectionRuleIDs(*patch.ProtectionRuleIDs); err != nil {
			writeError(writer, http.StatusBadRequest, err.Error())
			return
		}
	}
	view, err := server.proxyManager.UpdateRule(siteID, ruleID, patch)
	if err != nil {
		writeReverseProxyError(writer, err)
		return
	}
	view.DNSSyncWarning = strings.Join(server.reconcileReverseProxyDDNSSync(), "；")
	writeJSON(writer, http.StatusOK, view)
}

func decodeJSONBody(writer http.ResponseWriter, request *http.Request, label string, target any) bool {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析%s失败: %v", label, err))
		return false
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return false
	}
	return true
}

func (server *Server) validateReverseProxyProtectionRuleIDs(ids []int) error {
	if server.manager == nil {
		return nil
	}
	return server.manager.ValidateReverseProxyProtectionRuleIDs(ids)
}

func writeReverseProxyError(writer http.ResponseWriter, err error) {
	var validation *reverseproxy.ValidationError
	var conflict *reverseproxy.PortConflictError
	switch {
	case errors.As(err, &validation):
		writeError(writer, http.StatusBadRequest, err.Error())
	case errors.As(err, &conflict):
		writeError(writer, http.StatusConflict, err.Error())
	case errors.Is(err, reverseproxy.ErrNotFound), errors.Is(err, reverseproxy.ErrRuleNotFound):
		writeError(writer, http.StatusNotFound, err.Error())
	default:
		writeError(writer, http.StatusInternalServerError, err.Error())
	}
}

func (server *Server) reverseProxyConflictForRule(rule forward.Rule) string {
	if server.proxyManager == nil {
		return ""
	}
	for _, port := range forwardedRulePorts(rule) {
		if owner := server.proxyManager.PortOwner(port, 0); owner != "" {
			return fmt.Sprintf("本地端口 %d 已被%s占用", port, owner)
		}
	}
	return ""
}

func (server *Server) reverseProxyAdminPortConflict(listeners []reverseproxy.Listener) string {
	adminPort := server.configuredAdminPort()
	for _, listener := range listeners {
		if listener.Port == adminPort {
			return fmt.Sprintf("监听端口 %d 已被管理端口占用", listener.Port)
		}
	}
	return ""
}

func forwardedRulePorts(rule forward.Rule) []int {
	if len(rule.Mappings) == 0 {
		if rule.LocalPort > 0 {
			return []int{rule.LocalPort}
		}
		return nil
	}
	ports := make([]int, 0)
	for _, mapping := range rule.Mappings {
		if strings.EqualFold(strings.TrimSpace(mapping.Protocol), "udp") {
			continue
		}
		end := mapping.LocalPortEnd
		if end == 0 {
			end = mapping.LocalPort
		}
		for port := mapping.LocalPort; port <= end; port++ {
			ports = append(ports, port)
		}
	}
	return ports
}

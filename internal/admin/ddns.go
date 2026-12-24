package admin

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"netedgemanager/internal/ddns"
)

func (server *Server) handleDDNSProviderTypes(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if server.ddnsManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "DDNS 尚未初始化")
		return
	}
	writeJSON(writer, http.StatusOK, server.ddnsManager.ProviderTypes())
}

func (server *Server) handleDDNSProviders(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.ddnsManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "DDNS 尚未初始化")
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.ddnsManager.ListProviders())
	case http.MethodPost:
		var input ddns.ProviderInput
		if !decodeJSONBody(writer, request, "DDNS 供应商", &input) {
			return
		}
		view, err := server.ddnsManager.CreateProvider(input)
		if err != nil {
			writeDDNSError(writer, err)
			return
		}
		writeJSON(writer, http.StatusCreated, view)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleDDNSProvider(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.ddnsManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "DDNS 尚未初始化")
		return
	}
	path := strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/ddns/providers/"), "/")
	parts := strings.Split(path, "/")
	if path == "" || len(parts) > 2 {
		writeError(writer, http.StatusBadRequest, "DDNS 供应商地址无效")
		return
	}
	providerID, err := strconv.Atoi(parts[0])
	if err != nil || providerID < 1 {
		writeError(writer, http.StatusBadRequest, "DDNS 供应商 ID 无效")
		return
	}

	if len(parts) == 2 {
		if parts[1] != "sync" {
			writeError(writer, http.StatusBadRequest, "DDNS 供应商操作无效")
			return
		}
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", http.MethodPost)
			writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
			return
		}
		view, err := server.ddnsManager.SyncDomains(providerID)
		if err != nil {
			writeDDNSError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, view)
		return
	}

	if request.Method != http.MethodPatch && request.Method != http.MethodDelete {
		writer.Header().Set("Allow", http.MethodPatch+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if request.Method == http.MethodPatch {
		var patch ddns.ProviderPatch
		if !decodeJSONBody(writer, request, "DDNS 供应商修改", &patch) {
			return
		}
		if patch.Empty() {
			writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
			return
		}
		view, err := server.ddnsManager.UpdateProvider(providerID, patch)
		if err != nil {
			writeDDNSError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, view)
		return
	}
	if err := server.ddnsManager.DeleteProvider(providerID); err != nil {
		writeDDNSError(writer, err)
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

func (server *Server) handleDDNSDomain(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.ddnsManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "DDNS 尚未初始化")
		return
	}
	path := strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/ddns/domains/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] != "records" || len(parts) > 4 {
		writeError(writer, http.StatusBadRequest, "DDNS 域名地址无效")
		return
	}
	domainID, err := strconv.Atoi(parts[0])
	if err != nil || domainID < 1 {
		writeError(writer, http.StatusBadRequest, "DDNS 域名 ID 无效")
		return
	}

	if len(parts) == 2 {
		switch request.Method {
		case http.MethodGet:
			records, err := server.ddnsManager.ListRecords(domainID)
			if err != nil {
				writeDDNSError(writer, err)
				return
			}
			writeJSON(writer, http.StatusOK, records)
		case http.MethodPost:
			var input ddns.RecordInput
			if !decodeJSONBody(writer, request, "DDNS 解析记录", &input) {
				return
			}
			record, err := server.ddnsManager.CreateRecord(domainID, input)
			if err != nil {
				writeDDNSError(writer, err)
				return
			}
			writeJSON(writer, http.StatusCreated, record)
		default:
			writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
			writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		}
		return
	}

	recordID := parts[2]
	if recordID == "" {
		writeError(writer, http.StatusBadRequest, "DDNS 记录 ID 无效")
		return
	}
	if len(parts) == 4 {
		if parts[3] != "sync" {
			writeError(writer, http.StatusBadRequest, "DDNS 记录操作无效")
			return
		}
		if request.Method != http.MethodPost {
			writer.Header().Set("Allow", http.MethodPost)
			writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
			return
		}
		record, err := server.ddnsManager.SyncRecord(domainID, recordID)
		if err != nil {
			writeDDNSError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, record)
		return
	}

	switch request.Method {
	case http.MethodPut:
		var input ddns.RecordInput
		if !decodeJSONBody(writer, request, "DDNS 解析记录", &input) {
			return
		}
		record, err := server.ddnsManager.UpdateRecord(domainID, recordID, input)
		if err != nil {
			writeDDNSError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, record)
	case http.MethodDelete:
		if err := server.ddnsManager.DeleteRecord(domainID, recordID); err != nil {
			writeDDNSError(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.Header().Set("Allow", http.MethodPut+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleDDNSPublicIP(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if server.ddnsManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "DDNS 尚未初始化")
		return
	}
	writeJSON(writer, http.StatusOK, server.ddnsManager.PublicIP(request.Context()))
}

func writeDDNSError(writer http.ResponseWriter, err error) {
	var validation *ddns.ValidationError
	switch {
	case errors.As(err, &validation):
		writeError(writer, http.StatusBadRequest, err.Error())
	case errors.Is(err, ddns.ErrProviderNotFound),
		errors.Is(err, ddns.ErrDomainNotFound),
		errors.Is(err, ddns.ErrRecordNotFound):
		writeError(writer, http.StatusNotFound, err.Error())
	default:
		writeError(writer, http.StatusInternalServerError, err.Error())
	}
}

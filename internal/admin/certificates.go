package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"

	"netedgemanager/internal/certmanager"
)

func (server *Server) handleCertificates(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.certManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "证书管理尚未初始化")
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.certManager.List())
	case http.MethodPost:
		server.createCertificate(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleCertificateDNSProviders(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if request.Method != http.MethodGet {
		writer.Header().Set("Allow", http.MethodGet)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	if server.certManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "证书管理尚未初始化")
		return
	}
	writeJSON(writer, http.StatusOK, server.certManager.DNSProviders())
}

func (server *Server) handleCertificateEmail(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.certManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "证书管理尚未初始化")
		return
	}
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, map[string]string{"email": server.certManager.DefaultEmail()})
	case http.MethodPost:
		var input struct {
			Email string `json:"email"`
		}
		if !decodeJSONBody(writer, request, "证书邮箱", &input) {
			return
		}
		if err := server.certManager.SetDefaultEmail(input.Email); err != nil {
			writeCertificateError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, map[string]string{"email": strings.TrimSpace(input.Email)})
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleCertificate(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if server.certManager == nil {
		writeError(writer, http.StatusServiceUnavailable, "证书管理尚未初始化")
		return
	}

	path := strings.Trim(strings.TrimPrefix(request.URL.Path, "/api/certificates/"), "/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(writer, http.StatusBadRequest, "证书地址无效")
		return
	}
	id, err := strconv.Atoi(parts[0])
	if err != nil || id < 1 {
		writeError(writer, http.StatusBadRequest, "证书 ID 无效")
		return
	}

	if len(parts) == 2 {
		switch parts[1] {
		case "issue":
			if request.Method != http.MethodPost {
				writer.Header().Set("Allow", http.MethodPost)
				writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
				return
			}
			view, err := server.certManager.Issue(id)
			if err != nil {
				writeCertificateError(writer, err)
				return
			}
			writeJSON(writer, http.StatusAccepted, view)
			return
		case "download":
			if request.Method != http.MethodGet {
				writer.Header().Set("Allow", http.MethodGet)
				writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
				return
			}
			filename, content, err := server.certManager.Download(id)
			if err != nil {
				writeCertificateError(writer, err)
				return
			}
			disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
			if disposition == "" {
				disposition = fmt.Sprintf("attachment; filename=%q", filename)
			}
			writer.Header().Set("Content-Type", "application/zip")
			writer.Header().Set("Content-Disposition", disposition)
			writer.Header().Set("Content-Length", strconv.Itoa(len(content)))
			writer.WriteHeader(http.StatusOK)
			_, _ = writer.Write(content)
			return
		default:
			writeError(writer, http.StatusNotFound, "证书操作不存在")
			return
		}
	}
	if len(parts) != 1 {
		writeError(writer, http.StatusBadRequest, "证书地址无效")
		return
	}

	switch request.Method {
	case http.MethodPatch:
		server.updateCertificate(writer, request, id)
	case http.MethodDelete:
		if server.proxyManager != nil {
			if siteName, used := server.proxyManager.CertificateInUse(id); used {
				writeError(writer, http.StatusConflict, fmt.Sprintf("证书正被反向代理站点“%s”使用，不能删除", siteName))
				return
			}
		}
		if err := server.certManager.Delete(id); err != nil {
			writeCertificateError(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.Header().Set("Allow", http.MethodPatch+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) createCertificate(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var input certmanager.CertificateInput
	if err := decoder.Decode(&input); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析证书配置失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	view, err := server.certManager.Create(input)
	if err != nil {
		writeCertificateError(writer, err)
		return
	}
	writeJSON(writer, http.StatusCreated, view)
}

func (server *Server) updateCertificate(writer http.ResponseWriter, request *http.Request, id int) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()

	var patch certmanager.CertificatePatch
	if err := decoder.Decode(&patch); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析证书修改失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	if patch.Empty() {
		writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
		return
	}
	view, err := server.certManager.Update(id, patch)
	if err != nil {
		writeCertificateError(writer, err)
		return
	}
	writeJSON(writer, http.StatusOK, view)
}

func writeCertificateError(writer http.ResponseWriter, err error) {
	var validation *certmanager.ValidationError
	switch {
	case errors.As(err, &validation):
		writeError(writer, http.StatusBadRequest, err.Error())
	case errors.Is(err, certmanager.ErrNotFound):
		writeError(writer, http.StatusNotFound, err.Error())
	case errors.Is(err, certmanager.ErrAlreadyRunning):
		writeError(writer, http.StatusConflict, err.Error())
	default:
		writeError(writer, http.StatusInternalServerError, err.Error())
	}
}

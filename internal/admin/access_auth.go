package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"netedgemanager/internal/authgate"
)

type accessAuthSnapshot struct {
	authgate.Settings
	Users []authgate.UserView `json:"users"`
}

func (server *Server) accessAuthSnapshot() accessAuthSnapshot {
	return accessAuthSnapshot{
		Settings: server.accessAuthManager.Settings(),
		Users:    server.accessAuthManager.ListUsers(),
	}
}

func (server *Server) handleAccessAuth(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	if !server.requireAccessAuthManager(writer) {
		return
	}

	if request.Method == http.MethodGet {
		writeJSON(writer, http.StatusOK, server.accessAuthSnapshot())
		return
	}
	writer.Header().Set("Allow", http.MethodGet)
	writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
}

func (server *Server) handleAccessAuthUsers(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAccessAuthManager(writer) {
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var input authgate.UserInput
	if !decodeAccessAuthJSON(writer, request, "新增认证用户", &input) {
		return
	}
	user, err := server.accessAuthManager.CreateUser(input)
	if err != nil {
		writeAccessAuthError(writer, err)
		return
	}
	writeJSON(writer, http.StatusCreated, user)
}

func (server *Server) handleAccessAuthUser(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAccessAuthManager(writer) {
		return
	}
	idText := strings.TrimPrefix(request.URL.Path, "/api/access-auth/users/")
	id, err := strconv.Atoi(idText)
	if err != nil || id < 1 || strings.Contains(idText, "/") {
		writeError(writer, http.StatusBadRequest, "认证用户 ID 无效")
		return
	}
	switch request.Method {
	case http.MethodPatch:
		var patch authgate.UserPatch
		if !decodeAccessAuthJSON(writer, request, "修改认证用户", &patch) {
			return
		}
		if patch.Empty() {
			writeError(writer, http.StatusBadRequest, "至少需要提供一个要修改的字段")
			return
		}
		user, err := server.accessAuthManager.UpdateUser(id, patch)
		if err != nil {
			writeAccessAuthError(writer, err)
			return
		}
		writeJSON(writer, http.StatusOK, user)
	case http.MethodDelete:
		if err := server.accessAuthManager.DeleteUser(id); err != nil {
			writeAccessAuthError(writer, err)
			return
		}
		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.Header().Set("Allow", http.MethodPatch+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) handleAccessAuthBarkTest(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAccessAuthManager(writer) {
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	var input struct {
		BarkURL string `json:"bark_url"`
	}
	if !decodeAccessAuthJSON(writer, request, "Bark 测试", &input) {
		return
	}
	if err := server.accessAuthManager.TestBark(input.BarkURL); err != nil {
		var validation *authgate.ValidationError
		if errors.As(err, &validation) {
			writeError(writer, http.StatusBadRequest, err.Error())
		} else {
			writeError(writer, http.StatusBadGateway, "Bark 测试通知发送失败: "+err.Error())
		}
		return
	}
	writeJSON(writer, http.StatusOK, map[string]bool{"sent": true})
}

func (server *Server) handleAccessAuthTestLink(writer http.ResponseWriter, request *http.Request) {
	if !server.requireAccessAuthManager(writer) {
		return
	}
	if request.Method != http.MethodPost {
		writer.Header().Set("Allow", http.MethodPost)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
		return
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	returnURL := scheme + "://" + request.Host + "/#accessauth"
	id, err := server.accessAuthManager.CreateTestChallenge(returnURL)
	if err != nil {
		writeError(writer, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(writer, http.StatusOK, map[string]string{
		"path": "/access-auth-test/" + id,
	})
}

func (server *Server) handleAccessAuthTestPage(writer http.ResponseWriter, request *http.Request) {
	if server.accessAuthManager == nil {
		http.NotFound(writer, request)
		return
	}
	id := strings.TrimPrefix(request.URL.Path, "/access-auth-test/")
	if id == "" || strings.Contains(id, "/") {
		http.NotFound(writer, request)
		return
	}
	if !server.accessAuthManager.ServeTestChallenge(writer, request, id) {
		http.NotFound(writer, request)
	}
}

func (server *Server) requireAccessAuthManager(writer http.ResponseWriter) bool {
	if server.accessAuthManager != nil {
		return true
	}
	writeError(writer, http.StatusServiceUnavailable, "认证管理尚未初始化")
	return false
}

func decodeAccessAuthJSON(writer http.ResponseWriter, request *http.Request, label string, target any) bool {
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

func writeAccessAuthError(writer http.ResponseWriter, err error) {
	var validation *authgate.ValidationError
	switch {
	case errors.As(err, &validation):
		writeError(writer, http.StatusBadRequest, err.Error())
	case errors.Is(err, authgate.ErrUserNotFound):
		writeError(writer, http.StatusNotFound, err.Error())
	default:
		writeError(writer, http.StatusInternalServerError, err.Error())
	}
}

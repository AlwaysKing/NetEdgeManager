package reverseproxy

import (
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpguts"
)

type headerPhase int

const (
	headerPhaseRequest headerPhase = iota
	headerPhaseResponse
)

type reverseProxyResponseStateKey struct{}

type reverseProxyUpstreamSnapshot struct {
	address      string
	status       int
	responseTime time.Duration
	hasResponse  bool
	headers      http.Header
}

type reverseProxyResponseState struct {
	startedAt time.Time
	request   *http.Request

	mu                     sync.Mutex
	upstreamStartedAt      time.Time
	upstream               reverseProxyUpstreamSnapshot
	responseHeadersApplied bool
}

func newReverseProxyResponseState(startedAt time.Time, request *http.Request) *reverseProxyResponseState {
	return &reverseProxyResponseState{startedAt: startedAt, request: request}
}

func (state *reverseProxyResponseState) markUpstreamStart() {
	if state == nil {
		return
	}
	state.mu.Lock()
	if state.upstreamStartedAt.IsZero() {
		state.upstreamStartedAt = time.Now()
	}
	state.mu.Unlock()
}

func (state *reverseProxyResponseState) recordUpstream(address string, response *http.Response) {
	if state == nil || response == nil {
		return
	}
	state.mu.Lock()
	state.upstream = reverseProxyUpstreamSnapshot{
		address:      address,
		status:       response.StatusCode,
		responseTime: state.upstreamResponseTimeLocked(),
		hasResponse:  true,
		headers:      response.Header.Clone(),
	}
	state.mu.Unlock()
}

func (state *reverseProxyResponseState) recordUpstreamError(address string) {
	if state == nil {
		return
	}
	state.mu.Lock()
	if state.upstream.status > 0 {
		state.upstream.address = address
		state.upstream.responseTime = state.upstreamResponseTimeLocked()
	} else {
		state.upstream = reverseProxyUpstreamSnapshot{
			address:      address,
			responseTime: state.upstreamResponseTimeLocked(),
			hasResponse:  true,
		}
	}
	state.mu.Unlock()
}

func (state *reverseProxyResponseState) upstreamResponseTimeLocked() time.Duration {
	if state.upstreamStartedAt.IsZero() {
		return 0
	}
	return time.Since(state.upstreamStartedAt)
}

func (state *reverseProxyResponseState) snapshot() reverseProxyUpstreamSnapshot {
	if state == nil {
		return reverseProxyUpstreamSnapshot{}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	upstream := state.upstream
	upstream.headers = state.upstream.headers.Clone()
	return upstream
}

func (state *reverseProxyResponseState) claimResponseHeaderApplication() bool {
	if state == nil {
		return false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	if state.responseHeadersApplied {
		return false
	}
	state.responseHeadersApplied = true
	return true
}

func (state *reverseProxyResponseState) releaseResponseHeaderApplication() {
	if state == nil {
		return
	}
	state.mu.Lock()
	state.responseHeadersApplied = false
	state.mu.Unlock()
}

func responseStateFromRequest(request *http.Request) *reverseProxyResponseState {
	if request == nil {
		return nil
	}
	state, _ := request.Context().Value(reverseProxyResponseStateKey{}).(*reverseProxyResponseState)
	return state
}

type customResponseHeaderWriter struct {
	http.ResponseWriter
	request     *http.Request
	headers     []CustomHeader
	state       *reverseProxyResponseState
	logger      *slog.Logger
	wroteHeader bool
}

func newCustomResponseHeaderWriter(
	writer http.ResponseWriter,
	request *http.Request,
	headers []CustomHeader,
	state *reverseProxyResponseState,
	logger *slog.Logger,
) *customResponseHeaderWriter {
	return &customResponseHeaderWriter{
		ResponseWriter: writer,
		request:        request,
		headers:        headers,
		state:          state,
		logger:         logger,
	}
}

func (writer *customResponseHeaderWriter) WriteHeader(statusCode int) {
	if statusCode >= 100 && statusCode < 200 && statusCode != http.StatusSwitchingProtocols {
		writer.ResponseWriter.WriteHeader(statusCode)
		return
	}
	if writer.wroteHeader {
		return
	}
	writer.apply(statusCode)
	writer.wroteHeader = true
	writer.ResponseWriter.WriteHeader(statusCode)
}

func (writer *customResponseHeaderWriter) Write(data []byte) (int, error) {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	return writer.ResponseWriter.Write(data)
}

func (writer *customResponseHeaderWriter) Flush() {
	if !writer.wroteHeader {
		writer.WriteHeader(http.StatusOK)
	}
	if flusher, ok := writer.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (writer *customResponseHeaderWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

func (writer *customResponseHeaderWriter) apply(statusCode int) {
	if !writer.state.claimResponseHeaderApplication() {
		return
	}
	upstream := writer.state.snapshot()
	context := headerVariableContext{
		request:    writer.request,
		phase:      headerPhaseResponse,
		statusCode: statusCode,
		upstream:   upstream,
		startedAt:  writer.state.startedAt,
	}
	applyCustomResponseHeaders(writer.Header(), context, writer.headers, writer.logger)
}

func applyCustomResponseHeaders(destination http.Header, context headerVariableContext, headers []CustomHeader, logger *slog.Logger) {
	if destination == nil {
		return
	}
	context.phase = headerPhaseResponse
	context.responseHeaders = destination.Clone()
	for _, header := range headers {
		value, err := expandHeaderValue(header.Value, context)
		if err != nil {
			if logger != nil {
				logger.Warn("反向代理自定义响应头展开失败", "header", header.Name, "error", err)
			}
			continue
		}
		destination.Set(header.Name, value)
		context.responseHeaders.Set(header.Name, value)
	}
}

type headerVariableContext struct {
	request         *http.Request
	phase           headerPhase
	statusCode      int
	responseHeaders http.Header
	upstream        reverseProxyUpstreamSnapshot
	startedAt       time.Time
}

func normalizeCustomHeaders(headers []CustomHeader, phase headerPhase) ([]CustomHeader, error) {
	if len(headers) == 0 {
		return []CustomHeader{}, nil
	}
	label := headerPhaseLabel(phase)
	normalized := make([]CustomHeader, 0, len(headers))
	seen := make(map[string]string, len(headers))
	for index, header := range headers {
		name := strings.TrimSpace(header.Name)
		value := strings.TrimSpace(header.Value)
		if name == "" {
			return nil, validationError(fmt.Sprintf("%s第 %d 项缺少名称", label, index+1))
		}
		if !httpguts.ValidHeaderFieldName(name) {
			return nil, validationError(fmt.Sprintf("%s %q 名称格式不正确", label, name))
		}
		canonicalName := http.CanonicalHeaderKey(name)
		if err := validateCustomHeaderName(canonicalName, phase); err != nil {
			return nil, err
		}
		lowerName := strings.ToLower(canonicalName)
		if previous, duplicate := seen[lowerName]; duplicate {
			return nil, validationError(fmt.Sprintf("%s %s 重复", label, previous))
		}
		if !httpguts.ValidHeaderFieldValue(value) {
			return nil, validationError(fmt.Sprintf("%s %s 的值包含非法字符", label, canonicalName))
		}
		if err := validateHeaderValueTemplate(value, phase); err != nil {
			return nil, validationError(fmt.Sprintf("%s %s 的值配置错误: %v", label, canonicalName, err))
		}
		seen[lowerName] = canonicalName
		normalized = append(normalized, CustomHeader{Name: canonicalName, Value: value})
	}
	return normalized, nil
}

func headerPhaseLabel(phase headerPhase) string {
	if phase == headerPhaseResponse {
		return "自定义响应头"
	}
	return "自定义请求头"
}

func validateCustomHeaderName(name string, phase headerPhase) error {
	label := headerPhaseLabel(phase)
	if phase == headerPhaseRequest && name == "Host" {
		return validationError("自定义请求头 Host 请使用“HOST重写”设置")
	}
	if _, forbidden := forbiddenCustomHeaderNames[name]; forbidden {
		return validationError(fmt.Sprintf("%s不允许设置受保护的 Header %s", label, name))
	}
	return nil
}

var forbiddenCustomHeaderNames = map[string]struct{}{
	"Connection":          {},
	"Content-Length":      {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

func validateHeaderValueTemplate(template string, phase headerPhase) error {
	_, err := transformHeaderValue(template, func(name string) (string, error) {
		if !supportedHeaderVariable(name, phase) {
			return "", unsupportedHeaderVariableError(name, phase)
		}
		return "", nil
	})
	return err
}

func expandHeaderValue(template string, context headerVariableContext) (string, error) {
	value, err := transformHeaderValue(template, func(name string) (string, error) {
		if !supportedHeaderVariable(name, context.phase) {
			return "", unsupportedHeaderVariableError(name, context.phase)
		}
		return resolveHeaderVariable(name, context), nil
	})
	if err != nil {
		return "", err
	}
	if !httpguts.ValidHeaderFieldValue(value) {
		return "", fmt.Errorf("变量展开后包含非法 Header 字符")
	}
	return value, nil
}

func transformHeaderValue(template string, resolve func(string) (string, error)) (string, error) {
	var result strings.Builder
	for index := 0; index < len(template); {
		if template[index] == '\\' && index+1 < len(template) && template[index+1] == '$' {
			result.WriteByte('$')
			index += 2
			continue
		}
		if template[index] != '$' {
			result.WriteByte(template[index])
			index++
			continue
		}
		name, next, err := parseHeaderVariable(template, index)
		if err != nil {
			return "", err
		}
		value, err := resolve(name)
		if err != nil {
			return "", err
		}
		result.WriteString(value)
		index = next
	}
	return result.String(), nil
}

func parseHeaderVariable(template string, start int) (string, int, error) {
	if start+1 >= len(template) {
		return "", 0, fmt.Errorf("变量 $ 后缺少名称")
	}
	if template[start+1] == '{' {
		closeOffset := strings.IndexByte(template[start+2:], '}')
		if closeOffset < 0 {
			return "", 0, fmt.Errorf("变量 ${ 缺少右花括号")
		}
		end := start + 2 + closeOffset
		name := template[start+2 : end]
		if !validHeaderVariableName(name) {
			return "", 0, fmt.Errorf("变量名 %q 格式不正确", name)
		}
		return name, end + 1, nil
	}
	end := start + 1
	for end < len(template) && isHeaderVariableNameByte(template[end]) {
		end++
	}
	if end == start+1 {
		return "", 0, fmt.Errorf("变量 $ 后缺少名称")
	}
	return template[start+1 : end], end, nil
}

func validHeaderVariableName(name string) bool {
	if name == "" {
		return false
	}
	for index := 0; index < len(name); index++ {
		if !isHeaderVariableNameByte(name[index]) {
			return false
		}
	}
	return true
}

func isHeaderVariableNameByte(character byte) bool {
	return character >= 'a' && character <= 'z' ||
		character >= 'A' && character <= 'Z' ||
		character >= '0' && character <= '9' ||
		character == '_'
}

func supportedHeaderVariable(name string, phase headerPhase) bool {
	switch name {
	case "host", "http_host", "scheme", "request_method", "request_uri", "uri",
		"args", "query_string", "is_args", "remote_addr", "remote_port",
		"server_addr", "server_port", "content_type", "content_length",
		"proxy_add_x_forwarded_for":
		return true
	}
	if strings.HasPrefix(name, "http_") {
		return validDynamicHeaderVariable(name[5:])
	}
	if strings.HasPrefix(name, "arg_") {
		return len(name) > len("arg_")
	}
	if strings.HasPrefix(name, "cookie_") {
		return len(name) > len("cookie_")
	}
	if phase != headerPhaseResponse {
		return false
	}
	switch name {
	case "status", "request_time", "upstream_addr", "upstream_status", "upstream_response_time":
		return true
	}
	if strings.HasPrefix(name, "upstream_http_") {
		return validDynamicHeaderVariable(name[len("upstream_http_"):])
	}
	if strings.HasPrefix(name, "sent_http_") {
		return validDynamicHeaderVariable(name[len("sent_http_"):])
	}
	return false
}

func validDynamicHeaderVariable(suffix string) bool {
	if suffix == "" {
		return false
	}
	return httpguts.ValidHeaderFieldName(strings.ReplaceAll(suffix, "_", "-"))
}

func unsupportedHeaderVariableError(name string, phase headerPhase) error {
	if phase == headerPhaseRequest && responseOnlyHeaderVariable(name) {
		return fmt.Errorf("变量 $%s 只能在自定义响应头中使用", name)
	}
	return fmt.Errorf("不支持变量 $%s", name)
}

func responseOnlyHeaderVariable(name string) bool {
	switch name {
	case "status", "request_time", "upstream_addr", "upstream_status", "upstream_response_time":
		return true
	}
	return strings.HasPrefix(name, "upstream_http_") || strings.HasPrefix(name, "sent_http_")
}

func resolveHeaderVariable(name string, context headerVariableContext) string {
	request := context.request
	switch name {
	case "host":
		if request == nil {
			return ""
		}
		return requestHost(request.Host)
	case "http_host":
		if request == nil {
			return ""
		}
		return request.Host
	case "scheme":
		if request == nil {
			return ""
		}
		if request.TLS != nil || strings.EqualFold(request.URL.Scheme, ProtocolHTTPS) {
			return ProtocolHTTPS
		}
		return ProtocolHTTP
	case "request_method":
		if request == nil {
			return ""
		}
		return request.Method
	case "request_uri":
		if request == nil {
			return ""
		}
		if request.RequestURI != "" {
			return request.RequestURI
		}
		return request.URL.RequestURI()
	case "uri":
		if request == nil {
			return ""
		}
		return request.URL.Path
	case "args", "query_string":
		if request == nil {
			return ""
		}
		return request.URL.RawQuery
	case "is_args":
		if request == nil || request.URL.RawQuery == "" {
			return ""
		}
		return "?"
	case "remote_addr":
		host, _, _ := splitRequestAddress(request)
		return host
	case "remote_port":
		_, port, _ := splitRequestAddress(request)
		return port
	case "server_addr":
		host, _, _ := requestLocalAddress(request)
		return host
	case "server_port":
		_, port, _ := requestLocalAddress(request)
		return port
	case "content_type":
		if request == nil {
			return ""
		}
		return request.Header.Get("Content-Type")
	case "content_length":
		if request == nil {
			return ""
		}
		if value := request.Header.Get("Content-Length"); value != "" {
			return value
		}
		if request.ContentLength > 0 {
			return strconv.FormatInt(request.ContentLength, 10)
		}
		return ""
	case "proxy_add_x_forwarded_for":
		if request == nil {
			return ""
		}
		clientIP, _, _ := splitRequestAddress(request)
		existing := strings.Join(request.Header.Values("X-Forwarded-For"), ", ")
		if existing != "" && clientIP != "" {
			return existing + ", " + clientIP
		}
		if existing != "" {
			return existing
		}
		return clientIP
	case "status":
		if context.statusCode <= 0 {
			return ""
		}
		return strconv.Itoa(context.statusCode)
	case "request_time":
		if context.startedAt.IsZero() {
			return ""
		}
		return formatNginxDuration(time.Since(context.startedAt))
	case "upstream_addr":
		return context.upstream.address
	case "upstream_status":
		if context.upstream.status <= 0 {
			return ""
		}
		return strconv.Itoa(context.upstream.status)
	case "upstream_response_time":
		if !context.upstream.hasResponse {
			return ""
		}
		return formatNginxDuration(context.upstream.responseTime)
	}
	if strings.HasPrefix(name, "http_") {
		if request == nil {
			return ""
		}
		return headerValuesValue(request.Header, name[5:])
	}
	if strings.HasPrefix(name, "arg_") {
		if request == nil {
			return ""
		}
		return queryArgumentValue(request, name[4:])
	}
	if strings.HasPrefix(name, "cookie_") {
		if request == nil {
			return ""
		}
		cookie, err := request.Cookie(name[7:])
		if err != nil {
			return ""
		}
		return cookie.Value
	}
	if strings.HasPrefix(name, "upstream_http_") {
		return headerValuesValue(context.upstream.headers, name[len("upstream_http_"):])
	}
	if strings.HasPrefix(name, "sent_http_") {
		return headerValuesValue(context.responseHeaders, name[len("sent_http_"):])
	}
	return ""
}

func requestLocalAddress(request *http.Request) (string, string, bool) {
	if request == nil {
		return "", "", false
	}
	localAddr, _ := request.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if localAddr == nil {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(localAddr.String())
	if err != nil {
		return strings.Trim(localAddr.String(), "[]"), "", true
	}
	return host, port, true
}

func splitRequestAddress(request *http.Request) (string, string, bool) {
	if request == nil {
		return "", "", false
	}
	raw := strings.TrimSpace(request.RemoteAddr)
	if raw == "" {
		return "", "", false
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return strings.Trim(raw, "[]"), "", true
	}
	return host, port, true
}

func headerValuesValue(headers http.Header, variableSuffix string) string {
	if headers == nil || variableSuffix == "" {
		return ""
	}
	headerName := strings.ReplaceAll(variableSuffix, "_", "-")
	return strings.Join(headers.Values(headerName), ", ")
}

func queryArgumentValue(request *http.Request, name string) string {
	if request == nil || request.URL == nil || name == "" {
		return ""
	}
	values := request.URL.Query()
	if entries, exists := values[name]; exists && len(entries) > 0 {
		return entries[0]
	}
	for key, entries := range values {
		if strings.EqualFold(key, name) && len(entries) > 0 {
			return entries[0]
		}
	}
	return ""
}

func formatNginxDuration(duration time.Duration) string {
	if duration < 0 {
		duration = 0
	}
	return strconv.FormatFloat(duration.Seconds(), 'f', 3, 64)
}

package reverseproxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netedgemanager/internal/forward"
)

type reverseProxyRecordContextKey struct{}

type reverseProxyRequestRecord struct {
	manager  *Manager
	record   forward.ForwardRecord
	upload   atomic.Int64
	download atomic.Int64
	status   int

	mu            sync.Mutex
	upstreamError error
}

func newReverseProxyRequestRecord(manager *Manager, runtime *portRuntime, request *http.Request, host string) *reverseProxyRequestRecord {
	return &reverseProxyRequestRecord{
		manager: manager,
		record: forward.ForwardRecord{
			StartedAt: time.Now(),
			Kind:      forward.RecordKindReverseProxy,
			LocalPort: runtime.port,
			Client:    request.RemoteAddr,
			Path:      request.URL.Path,
			Detail:    strings.TrimSpace(request.Method + " " + host),
		},
	}
}

func (record *reverseProxyRequestRecord) wrapWriter(writer http.ResponseWriter) http.ResponseWriter {
	return &recordingResponseWriter{ResponseWriter: writer, record: record}
}

func (record *reverseProxyRequestRecord) wrapRequest(request *http.Request) *http.Request {
	if request.Body != nil {
		request.Body = &countingReadCloser{reader: request.Body, counter: &record.upload}
	}
	return request.WithContext(context.WithValue(request.Context(), reverseProxyRecordContextKey{}, record))
}

func (record *reverseProxyRequestRecord) setUpstreamError(err error) {
	if record == nil || err == nil {
		return
	}
	record.mu.Lock()
	if record.upstreamError == nil {
		record.upstreamError = err
	}
	record.mu.Unlock()
}

func (record *reverseProxyRequestRecord) upstreamErr() error {
	record.mu.Lock()
	defer record.mu.Unlock()
	return record.upstreamError
}

func (record *reverseProxyRequestRecord) finish(result string, detail string) {
	if record == nil || record.manager == nil {
		return
	}
	record.manager.mu.RLock()
	provider := record.manager.recordProvider
	record.manager.mu.RUnlock()
	if provider == nil {
		return
	}
	final := record.record
	final.Upload = record.upload.Load()
	final.Download = record.download.Load()
	final.DurationMS = time.Since(final.StartedAt).Milliseconds()
	final.Result = result
	final.StatusCode = record.status
	final.Reason = strings.TrimSpace(detail)
	parts := make([]string, 0, 3)
	if final.Detail != "" {
		parts = append(parts, final.Detail)
	}
	if record.status != 0 {
		parts = append(parts, fmt.Sprintf("HTTP %d", record.status))
	}
	if detail != "" {
		parts = append(parts, detail)
	}
	final.Detail = strings.Join(parts, " | ")
	provider.AddRecord(final)
}

func reverseProxyRecordRuleName(site Site, rule ProxyRule) string {
	name := strings.TrimSpace(site.Name)
	if name == "" {
		name = fmt.Sprintf("站点 #%d", site.ID)
	}
	return name + " / " + ruleDisplaySubdomain(rule.Subdomain)
}

func reverseProxyRecordFallbackName(site Site) string {
	name := strings.TrimSpace(site.Name)
	if name == "" {
		name = fmt.Sprintf("站点 #%d", site.ID)
	}
	return name + " / 未匹配规则"
}

type recordingResponseWriter struct {
	http.ResponseWriter
	record *reverseProxyRequestRecord
}

func (writer *recordingResponseWriter) WriteHeader(statusCode int) {
	writer.record.status = statusCode
	writer.ResponseWriter.WriteHeader(statusCode)
}

func (writer *recordingResponseWriter) Write(data []byte) (int, error) {
	if writer.record.status == 0 {
		writer.record.status = http.StatusOK
	}
	written, err := writer.ResponseWriter.Write(data)
	writer.record.download.Add(int64(written))
	return written, err
}

func (writer *recordingResponseWriter) Flush() {
	if writer.record.status == 0 {
		writer.record.status = http.StatusOK
	}
	if flusher, ok := writer.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (writer *recordingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hijacker, ok := writer.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, http.ErrNotSupported
	}
	return hijacker.Hijack()
}

func (writer *recordingResponseWriter) Push(target string, options *http.PushOptions) error {
	pusher, ok := writer.ResponseWriter.(http.Pusher)
	if !ok {
		return http.ErrNotSupported
	}
	return pusher.Push(target, options)
}

func (writer *recordingResponseWriter) Unwrap() http.ResponseWriter {
	return writer.ResponseWriter
}

type countingReadCloser struct {
	reader  io.ReadCloser
	counter *atomic.Int64
}

func (reader *countingReadCloser) Read(data []byte) (int, error) {
	read, err := reader.reader.Read(data)
	reader.counter.Add(int64(read))
	return read, err
}

func (reader *countingReadCloser) Close() error {
	return reader.reader.Close()
}

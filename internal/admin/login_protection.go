package admin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"netedgemanager/internal/forward"
)

// AdminLoginBanView 描述管理面板的一条登录封禁。
type AdminLoginBanView struct {
	IP               string     `json:"ip"`
	BlockedAt        time.Time  `json:"blocked_at"`
	DurationSeconds  int        `json:"duration_seconds"`
	Permanent        bool       `json:"permanent"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RemainingSeconds int64      `json:"remaining_seconds"`
}

type adminLoginBan struct {
	blockedAt       time.Time
	durationSeconds int
	expiresAt       time.Time
}

type adminLoginGuard struct {
	mu          sync.Mutex
	now         func() time.Time
	lastCleanup time.Time
	failures    map[string][]time.Time
	bans        map[string]adminLoginBan
}

func (guard *adminLoginGuard) nowTime() time.Time {
	if guard.now != nil {
		return guard.now()
	}
	return time.Now()
}

func normalizeAdminLoginIP(value string) string {
	value = strings.TrimSpace(value)
	ip := net.ParseIP(value)
	if ip == nil {
		return value
	}
	if ipv4 := ip.To4(); ipv4 != nil {
		return ipv4.String()
	}
	return ip.String()
}

func (guard *adminLoginGuard) blocked(ip string, config forward.AdminLoginProtectionConfig) bool {
	ip = normalizeAdminLoginIP(ip)
	if !config.Enabled || ip == "" {
		return false
	}
	now := guard.nowTime()
	guard.mu.Lock()
	defer guard.mu.Unlock()
	guard.pruneBanLocked(ip, now)
	if _, exists := guard.bans[ip]; exists {
		return true
	}
	hits := guard.pruneFailuresLocked(ip, now, config.WindowSeconds)
	return len(hits) >= config.MaxFailures
}

func (guard *adminLoginGuard) recordFailure(ip string, config forward.AdminLoginProtectionConfig) {
	ip = normalizeAdminLoginIP(ip)
	if !config.Enabled || ip == "" {
		return
	}
	now := guard.nowTime()
	guard.mu.Lock()
	defer guard.mu.Unlock()
	guard.cleanupLocked(now, config.WindowSeconds)
	if guard.failures == nil {
		guard.failures = make(map[string][]time.Time)
	}
	hits := guard.pruneFailuresLocked(ip, now, config.WindowSeconds)
	hits = append(hits, now)
	if len(hits) > config.MaxFailures {
		hits = append(hits[:0], hits[len(hits)-config.MaxFailures:]...)
	}
	if len(hits) < config.MaxFailures || !config.AutoBan.Enabled {
		guard.failures[ip] = hits
		return
	}
	if guard.bans == nil {
		guard.bans = make(map[string]adminLoginBan)
	}
	ban := adminLoginBan{
		blockedAt:       now,
		durationSeconds: config.AutoBan.DurationSeconds,
	}
	if ban.durationSeconds > 0 {
		ban.expiresAt = now.Add(time.Duration(ban.durationSeconds) * time.Second)
	}
	guard.bans[ip] = ban
	delete(guard.failures, ip)
}

func (guard *adminLoginGuard) resetFailures(ip string) {
	ip = normalizeAdminLoginIP(ip)
	guard.mu.Lock()
	delete(guard.failures, ip)
	guard.mu.Unlock()
}

func (guard *adminLoginGuard) snapshot() []AdminLoginBanView {
	now := guard.nowTime()
	guard.mu.Lock()
	defer guard.mu.Unlock()
	entries := make([]AdminLoginBanView, 0, len(guard.bans))
	for ip, ban := range guard.bans {
		if guard.pruneBanLocked(ip, now) {
			continue
		}
		entry := AdminLoginBanView{
			IP:              ip,
			BlockedAt:       ban.blockedAt,
			DurationSeconds: ban.durationSeconds,
			Permanent:       ban.expiresAt.IsZero(),
		}
		if !ban.expiresAt.IsZero() {
			expiresAt := ban.expiresAt
			entry.ExpiresAt = &expiresAt
			remaining := expiresAt.Sub(now)
			if remaining > 0 {
				entry.RemainingSeconds = int64((remaining + time.Second - 1) / time.Second)
			}
		}
		entries = append(entries, entry)
	}
	sort.Slice(entries, func(left, right int) bool {
		if !entries[left].BlockedAt.Equal(entries[right].BlockedAt) {
			return entries[left].BlockedAt.After(entries[right].BlockedAt)
		}
		return entries[left].IP < entries[right].IP
	})
	return entries
}

func (guard *adminLoginGuard) unban(ip string) bool {
	ip = normalizeAdminLoginIP(ip)
	guard.mu.Lock()
	defer guard.mu.Unlock()
	if _, exists := guard.bans[ip]; !exists {
		return false
	}
	delete(guard.bans, ip)
	return true
}

func (guard *adminLoginGuard) reset() {
	guard.mu.Lock()
	guard.lastCleanup = time.Time{}
	guard.failures = nil
	guard.bans = nil
	guard.mu.Unlock()
}

func (guard *adminLoginGuard) cleanupLocked(now time.Time, windowSeconds int) {
	if !guard.lastCleanup.IsZero() && now.Sub(guard.lastCleanup) < time.Minute {
		return
	}
	for ip := range guard.failures {
		guard.pruneFailuresLocked(ip, now, windowSeconds)
	}
	for ip := range guard.bans {
		guard.pruneBanLocked(ip, now)
	}
	guard.lastCleanup = now
}

func (guard *adminLoginGuard) pruneFailuresLocked(ip string, now time.Time, windowSeconds int) []time.Time {
	if guard.failures == nil {
		return nil
	}
	cutoff := now.Add(-time.Duration(windowSeconds) * time.Second)
	hits := guard.failures[ip]
	pruned := 0
	for pruned < len(hits) && !hits[pruned].After(cutoff) {
		pruned++
	}
	if pruned > 0 {
		hits = append(hits[:0], hits[pruned:]...)
	}
	if len(hits) == 0 {
		delete(guard.failures, ip)
		return nil
	}
	guard.failures[ip] = hits
	return hits
}

func (guard *adminLoginGuard) pruneBanLocked(ip string, now time.Time) bool {
	ban, exists := guard.bans[ip]
	if !exists {
		return false
	}
	if !ban.expiresAt.IsZero() && !now.Before(ban.expiresAt) {
		delete(guard.bans, ip)
		return true
	}
	return false
}

func (server *Server) handleAdminLoginBans(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Cache-Control", "no-store")
	switch request.Method {
	case http.MethodGet:
		writeJSON(writer, http.StatusOK, server.loginGuard.snapshot())
	case http.MethodDelete:
		server.unbanAdminLoginIP(writer, request)
	default:
		writer.Header().Set("Allow", http.MethodGet+", "+http.MethodDelete)
		writeError(writer, http.StatusMethodNotAllowed, "不支持的请求方法")
	}
}

func (server *Server) unbanAdminLoginIP(writer http.ResponseWriter, request *http.Request) {
	request.Body = http.MaxBytesReader(writer, request.Body, maxRequestBodySize)
	decoder := json.NewDecoder(request.Body)
	decoder.DisallowUnknownFields()
	var payload struct {
		IP string `json:"ip"`
	}
	if err := decoder.Decode(&payload); err != nil {
		writeError(writer, http.StatusBadRequest, fmt.Sprintf("解析登录封禁解除请求失败: %v", err))
		return
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		writeError(writer, http.StatusBadRequest, "请求只能包含一个 JSON 对象")
		return
	}
	normalizedIP := normalizeAdminLoginIP(payload.IP)
	if net.ParseIP(normalizedIP) == nil {
		writeError(writer, http.StatusBadRequest, "IP 地址无效")
		return
	}
	if !server.loginGuard.unban(normalizedIP) {
		writeError(writer, http.StatusNotFound, "登录封禁条目不存在或已解除")
		return
	}
	writer.WriteHeader(http.StatusNoContent)
}

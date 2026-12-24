package forward

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

const (
	// BuiltinBlacklistRuleID 是内置“黑名单”防护规则的固定 ID。
	BuiltinBlacklistRuleID = 0
	// ManualBlacklistSourceID 表示手动添加的黑名单条目。
	ManualBlacklistSourceID = -1
	// MaxBlacklistDurationSeconds 是单次黑名单允许配置的最长临时时长。
	MaxBlacklistDurationSeconds = 30 * 24 * 60 * 60
	maxDynamicBlacklistEntries  = 5000
)

// BlacklistEntry 描述管理页面展示的一条动态黑名单。
type BlacklistEntry struct {
	IP               string     `json:"ip"`
	RuleID           int        `json:"rule_id"`
	RuleName         string     `json:"rule_name"`
	Manual           bool       `json:"manual"`
	BlockedAt        time.Time  `json:"blocked_at"`
	DurationSeconds  int        `json:"duration_seconds"`
	Permanent        bool       `json:"permanent"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	RemainingSeconds int64      `json:"remaining_seconds"`
}

type blacklistKey struct {
	ruleID int
	client string
}

type blacklistRecord struct {
	IP              string
	RuleID          int
	RuleName        string
	BlockedAt       time.Time
	DurationSeconds int
	ExpiresAt       time.Time
}

type dynamicBlacklistStore struct {
	mu      sync.Mutex
	entries map[blacklistKey]blacklistRecord
}

func newDynamicBlacklistStore() *dynamicBlacklistStore {
	return &dynamicBlacklistStore{entries: make(map[blacklistKey]blacklistRecord)}
}

func (store *dynamicBlacklistStore) add(ruleID int, ruleName, clientIP string, durationSeconds int, now time.Time) (blacklistRecord, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked(now)

	key := blacklistKey{ruleID: ruleID, client: clientIP}
	if existing, exists := store.entries[key]; exists {
		return existing, true
	}
	if len(store.entries) >= maxDynamicBlacklistEntries {
		return blacklistRecord{}, false
	}

	record := blacklistRecord{
		IP:              clientIP,
		RuleID:          ruleID,
		RuleName:        ruleName,
		BlockedAt:       now,
		DurationSeconds: durationSeconds,
	}
	if durationSeconds > 0 {
		record.ExpiresAt = now.Add(time.Duration(durationSeconds) * time.Second)
	}
	store.entries[key] = record
	return record, true
}

func (store *dynamicBlacklistStore) upsert(ruleID int, ruleName, clientIP string, durationSeconds int, now time.Time) (blacklistRecord, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked(now)

	key := blacklistKey{ruleID: ruleID, client: clientIP}
	if _, exists := store.entries[key]; !exists && len(store.entries) >= maxDynamicBlacklistEntries {
		return blacklistRecord{}, false
	}
	record := blacklistRecord{
		IP:              clientIP,
		RuleID:          ruleID,
		RuleName:        ruleName,
		BlockedAt:       now,
		DurationSeconds: durationSeconds,
	}
	if durationSeconds > 0 {
		record.ExpiresAt = now.Add(time.Duration(durationSeconds) * time.Second)
	}
	store.entries[key] = record
	return record, true
}

func (store *dynamicBlacklistStore) active(ruleID int, clientIP string, now time.Time) (blacklistRecord, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	key := blacklistKey{ruleID: ruleID, client: clientIP}
	record, exists := store.entries[key]
	if !exists {
		return blacklistRecord{}, false
	}
	if !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt) {
		delete(store.entries, key)
		return blacklistRecord{}, false
	}
	return record, true
}

func (store *dynamicBlacklistStore) activeForClient(clientIP string, now time.Time) (blacklistRecord, bool) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked(now)
	var selected blacklistRecord
	found := false
	for _, record := range store.entries {
		if record.IP != clientIP {
			continue
		}
		if !found || record.BlockedAt.After(selected.BlockedAt) {
			selected = record
			found = true
		}
	}
	return selected, found
}

func (store *dynamicBlacklistStore) remove(ruleID int, clientIP string) bool {
	store.mu.Lock()
	defer store.mu.Unlock()
	key := blacklistKey{ruleID: ruleID, client: clientIP}
	if _, exists := store.entries[key]; !exists {
		return false
	}
	delete(store.entries, key)
	return true
}

func (store *dynamicBlacklistStore) clearRule(ruleID int) {
	store.mu.Lock()
	defer store.mu.Unlock()
	for key := range store.entries {
		if key.ruleID == ruleID {
			delete(store.entries, key)
		}
	}
}

func (store *dynamicBlacklistStore) clear(now time.Time) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked(now)
}

func (store *dynamicBlacklistStore) snapshot(now time.Time) []BlacklistEntry {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.pruneLocked(now)
	entries := make([]BlacklistEntry, 0, len(store.entries))
	for _, record := range store.entries {
		entries = append(entries, record.snapshot(now))
	}
	sort.Slice(entries, func(left, right int) bool {
		if !entries[left].BlockedAt.Equal(entries[right].BlockedAt) {
			return entries[left].BlockedAt.After(entries[right].BlockedAt)
		}
		if entries[left].RuleID != entries[right].RuleID {
			return entries[left].RuleID < entries[right].RuleID
		}
		return entries[left].IP < entries[right].IP
	})
	return entries
}

func (store *dynamicBlacklistStore) pruneLocked(now time.Time) {
	for key, record := range store.entries {
		if !record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt) {
			delete(store.entries, key)
		}
	}
}

func (record blacklistRecord) snapshot(now time.Time) BlacklistEntry {
	entry := BlacklistEntry{
		IP:              record.IP,
		RuleID:          record.RuleID,
		RuleName:        record.RuleName,
		Manual:          record.RuleID == ManualBlacklistSourceID,
		BlockedAt:       record.BlockedAt,
		DurationSeconds: record.DurationSeconds,
		Permanent:       record.ExpiresAt.IsZero(),
	}
	if !record.ExpiresAt.IsZero() {
		expiresAt := record.ExpiresAt
		entry.ExpiresAt = &expiresAt
		remaining := expiresAt.Sub(now)
		if remaining <= 0 {
			entry.RemainingSeconds = 0
		} else {
			entry.RemainingSeconds = int64((remaining + time.Second - 1) / time.Second)
		}
	}
	return entry
}

// BuiltinBlacklistProtectionRule 返回内置的不可修改、不可删除防护规则。
func BuiltinBlacklistProtectionRule() ProtectionRule {
	return ProtectionRule{
		ID:         BuiltinBlacklistRuleID,
		Name:       "黑名单",
		Conditions: []ProtectionCondition{{Type: ProtectionConditionBlacklist}},
		OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
		OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
	}
}

func formatBlacklistDuration(seconds int) string {
	if seconds == 0 {
		return "永久"
	}
	if seconds%86400 == 0 {
		return fmt.Sprintf("%d 天", seconds/86400)
	}
	if seconds%3600 == 0 {
		return fmt.Sprintf("%d 小时", seconds/3600)
	}
	if seconds%60 == 0 {
		return fmt.Sprintf("%d 分钟", seconds/60)
	}
	return fmt.Sprintf("%d 秒", seconds)
}

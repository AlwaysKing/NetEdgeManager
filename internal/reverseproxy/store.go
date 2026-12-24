package reverseproxy

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

func ensureReverseProxySchema(database *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS reverse_proxy_sites (
			id INTEGER PRIMARY KEY,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS reverse_proxy_rules (
			id INTEGER PRIMARY KEY,
			site_id INTEGER NOT NULL,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_reverse_proxy_rules_site_id ON reverse_proxy_rules(site_id, id)`,
		`CREATE TABLE IF NOT EXISTS reverse_proxy_ddns_records (
			host TEXT PRIMARY KEY,
			domain_id INTEGER NOT NULL,
			record_id TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := database.Exec(statement); err != nil {
			return fmt.Errorf("初始化反向代理数据库结构失败: %w", err)
		}
	}
	return nil
}

func loadSitesFromDB(database *sql.DB) ([]Site, error) {
	rows, err := database.Query(`SELECT id, data FROM reverse_proxy_sites ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取反向代理站点失败: %w", err)
	}
	defer rows.Close()

	sites := make([]Site, 0)
	for rows.Next() {
		var id int
		var data string
		if err := rows.Scan(&id, &data); err != nil {
			return nil, fmt.Errorf("读取反向代理站点行失败: %w", err)
		}
		var site Site
		if err := json.Unmarshal([]byte(data), &site); err != nil {
			return nil, fmt.Errorf("解析反向代理站点 %d 失败: %w", id, err)
		}
		site.ID = id
		sites = append(sites, site)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历反向代理站点失败: %w", err)
	}
	return sites, nil
}

func loadRulesFromDB(database *sql.DB) ([]ProxyRule, error) {
	rows, err := database.Query(`SELECT id, site_id, data FROM reverse_proxy_rules ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取反向代理子域名规则失败: %w", err)
	}
	defer rows.Close()

	rules := make([]ProxyRule, 0)
	for rows.Next() {
		var id int
		var siteID int
		var data string
		if err := rows.Scan(&id, &siteID, &data); err != nil {
			return nil, fmt.Errorf("读取反向代理子域名规则行失败: %w", err)
		}
		var rule ProxyRule
		if err := json.Unmarshal([]byte(data), &rule); err != nil {
			return nil, fmt.Errorf("解析反向代理子域名规则 %d 失败: %w", id, err)
		}
		rule.ID = id
		rule.SiteID = siteID
		rules = append(rules, rule)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历反向代理子域名规则失败: %w", err)
	}
	return rules, nil
}

func saveSiteToDB(database *sql.DB, site Site) error {
	data, err := json.Marshal(site)
	if err != nil {
		return fmt.Errorf("编码反向代理站点失败: %w", err)
	}
	_, err = database.Exec(
		`INSERT INTO reverse_proxy_sites (id, data, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		site.ID,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存反向代理站点失败: %w", err)
	}
	return nil
}

func saveRuleToDB(database *sql.DB, rule ProxyRule) error {
	data, err := json.Marshal(rule)
	if err != nil {
		return fmt.Errorf("编码反向代理子域名规则失败: %w", err)
	}
	_, err = database.Exec(
		`INSERT INTO reverse_proxy_rules (id, site_id, data, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET
			site_id = excluded.site_id,
			data = excluded.data,
			updated_at = excluded.updated_at`,
		rule.ID,
		rule.SiteID,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存反向代理子域名规则失败: %w", err)
	}
	return nil
}

func saveSiteAndRulesToDB(database *sql.DB, site Site, rules []ProxyRule) error {
	transaction, err := database.Begin()
	if err != nil {
		return fmt.Errorf("开始保存反向代理站点事务失败: %w", err)
	}
	siteData, err := json.Marshal(site)
	if err != nil {
		_ = transaction.Rollback()
		return fmt.Errorf("编码反向代理站点失败: %w", err)
	}
	now := time.Now().UnixMilli()
	if _, err := transaction.Exec(
		`INSERT INTO reverse_proxy_sites (id, data, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		site.ID,
		string(siteData),
		now,
	); err != nil {
		_ = transaction.Rollback()
		return fmt.Errorf("保存反向代理站点失败: %w", err)
	}
	for _, rule := range rules {
		ruleData, err := json.Marshal(rule)
		if err != nil {
			_ = transaction.Rollback()
			return fmt.Errorf("编码反向代理子域名规则失败: %w", err)
		}
		if _, err := transaction.Exec(
			`INSERT INTO reverse_proxy_rules (id, site_id, data, updated_at) VALUES (?, ?, ?, ?)
			 ON CONFLICT(id) DO UPDATE SET
			 site_id = excluded.site_id,
			 data = excluded.data,
			 updated_at = excluded.updated_at`,
			rule.ID,
			rule.SiteID,
			string(ruleData),
			now,
		); err != nil {
			_ = transaction.Rollback()
			return fmt.Errorf("保存反向代理子域名规则失败: %w", err)
		}
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("提交保存反向代理站点事务失败: %w", err)
	}
	return nil
}

func deleteRuleFromDB(database *sql.DB, id int) error {
	if _, err := database.Exec(`DELETE FROM reverse_proxy_rules WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除反向代理子域名规则失败: %w", err)
	}
	return nil
}

func deleteSiteAndRulesFromDB(database *sql.DB, id int) error {
	transaction, err := database.Begin()
	if err != nil {
		return fmt.Errorf("开始删除反向代理站点事务失败: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM reverse_proxy_rules WHERE site_id = ?`, id); err != nil {
		_ = transaction.Rollback()
		return fmt.Errorf("删除反向代理站点子域名规则失败: %w", err)
	}
	if _, err := transaction.Exec(`DELETE FROM reverse_proxy_sites WHERE id = ?`, id); err != nil {
		_ = transaction.Rollback()
		return fmt.Errorf("删除反向代理站点失败: %w", err)
	}
	if err := transaction.Commit(); err != nil {
		return fmt.Errorf("提交删除反向代理站点事务失败: %w", err)
	}
	return nil
}

// DNSSyncBinding 记录反向代理自动创建并托管的 DDNS 解析记录。
type DNSSyncBinding struct {
	Host     string
	DomainID int
	RecordID string
}

// LoadDNSSyncBindings 读取全部反向代理自动创建的 DDNS 记录映射。
func LoadDNSSyncBindings(database *sql.DB) (map[string]DNSSyncBinding, error) {
	if database == nil {
		return map[string]DNSSyncBinding{}, nil
	}
	rows, err := database.Query(`SELECT host, domain_id, record_id FROM reverse_proxy_ddns_records ORDER BY host ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取反向代理 DDNS 同步映射失败: %w", err)
	}
	defer rows.Close()
	bindings := make(map[string]DNSSyncBinding)
	for rows.Next() {
		var binding DNSSyncBinding
		if err := rows.Scan(&binding.Host, &binding.DomainID, &binding.RecordID); err != nil {
			return nil, fmt.Errorf("读取反向代理 DDNS 同步映射行失败: %w", err)
		}
		bindings[binding.Host] = binding
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历反向代理 DDNS 同步映射失败: %w", err)
	}
	return bindings, nil
}

// SaveDNSSyncBinding 保存反向代理自动创建的 DDNS 记录映射。
func SaveDNSSyncBinding(database *sql.DB, binding DNSSyncBinding) error {
	if database == nil {
		return nil
	}
	_, err := database.Exec(
		`INSERT INTO reverse_proxy_ddns_records (host, domain_id, record_id, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(host) DO UPDATE SET
			domain_id = excluded.domain_id,
			record_id = excluded.record_id,
			updated_at = excluded.updated_at`,
		binding.Host,
		binding.DomainID,
		binding.RecordID,
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存反向代理 DDNS 同步映射失败: %w", err)
	}
	return nil
}

// DeleteDNSSyncBinding 删除反向代理自动创建的 DDNS 记录映射。
func DeleteDNSSyncBinding(database *sql.DB, host string) error {
	if database == nil {
		return nil
	}
	if _, err := database.Exec(`DELETE FROM reverse_proxy_ddns_records WHERE host = ?`, host); err != nil {
		return fmt.Errorf("删除反向代理 DDNS 同步映射失败: %w", err)
	}
	return nil
}

func assignSiteIDs(sites []Site) (int, bool, error) {
	return assignIntegerIDs(
		len(sites),
		func(index int) (int, error) { return sites[index].ID, nil },
		func(index int, id int) { sites[index].ID = id },
		"反向代理站点",
	)
}

func assignRuleIDs(rules []ProxyRule) (int, bool, error) {
	return assignIntegerIDs(
		len(rules),
		func(index int) (int, error) { return rules[index].ID, nil },
		func(index int, id int) { rules[index].ID = id },
		"反向代理子域名规则",
	)
}

func assignIntegerIDs(
	count int,
	getID func(int) (int, error),
	setID func(int, int),
	label string,
) (int, bool, error) {
	seen := make(map[int]struct{}, count)
	maxID := 0
	changed := false
	ids := make([]int, count)
	for index := 0; index < count; index++ {
		id, err := getID(index)
		if err != nil {
			return 0, false, err
		}
		ids[index] = id
		if id < 0 {
			return 0, false, fmt.Errorf("第 %d 个%s的 id 不能为负数", index+1, label)
		}
		if id == 0 {
			continue
		}
		if _, duplicate := seen[id]; duplicate {
			return 0, false, fmt.Errorf("%s id %d 重复", label, id)
		}
		seen[id] = struct{}{}
		if id > maxID {
			maxID = id
		}
	}
	for index, id := range ids {
		if id != 0 {
			continue
		}
		maxID++
		setID(index, maxID)
		changed = true
	}
	return maxID, changed, nil
}

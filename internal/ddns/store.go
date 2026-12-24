package ddns

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"time"
)

func ensureDDNSSchema(database *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS ddns_providers (
			id INTEGER PRIMARY KEY,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ddns_domains (
			id INTEGER PRIMARY KEY,
			provider_id INTEGER NOT NULL,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS ddns_dynamic_records (
			id INTEGER PRIMARY KEY,
			domain_id INTEGER NOT NULL,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_ddns_domains_provider_id ON ddns_domains(provider_id, id)`,
		`CREATE INDEX IF NOT EXISTS idx_ddns_dynamic_records_domain_id ON ddns_dynamic_records(domain_id, id)`,
	}
	for _, statement := range statements {
		if _, err := database.Exec(statement); err != nil {
			return fmt.Errorf("初始化 DDNS 数据库结构失败: %w", err)
		}
	}
	return nil
}

func loadProvidersFromDB(database *sql.DB) ([]Provider, error) {
	rows, err := database.Query(`SELECT id, data FROM ddns_providers ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取 DDNS 供应商失败: %w", err)
	}
	defer rows.Close()

	providers := make([]Provider, 0)
	for rows.Next() {
		var id int
		var data string
		if err := rows.Scan(&id, &data); err != nil {
			return nil, fmt.Errorf("读取 DDNS 供应商行失败: %w", err)
		}
		var provider Provider
		if err := json.Unmarshal([]byte(data), &provider); err != nil {
			return nil, fmt.Errorf("解析 DDNS 供应商 %d 失败: %w", id, err)
		}
		provider.ID = id
		providers = append(providers, provider)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 DDNS 供应商失败: %w", err)
	}
	return providers, nil
}

func saveProviderToDB(database *sql.DB, provider Provider) error {
	data, err := json.Marshal(provider)
	if err != nil {
		return fmt.Errorf("编码 DDNS 供应商失败: %w", err)
	}
	_, err = database.Exec(
		`INSERT INTO ddns_providers (id, data, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		provider.ID,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存 DDNS 供应商失败: %w", err)
	}
	return nil
}

func deleteProviderFromDB(database *sql.DB, id int) error {
	if _, err := database.Exec(`DELETE FROM ddns_providers WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除 DDNS 供应商失败: %w", err)
	}
	return nil
}

func loadDomainsFromDB(database *sql.DB) ([]Domain, error) {
	rows, err := database.Query(`SELECT id, provider_id, data FROM ddns_domains ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取 DDNS 域名失败: %w", err)
	}
	defer rows.Close()

	domains := make([]Domain, 0)
	for rows.Next() {
		var id int
		var providerID int
		var data string
		if err := rows.Scan(&id, &providerID, &data); err != nil {
			return nil, fmt.Errorf("读取 DDNS 域名行失败: %w", err)
		}
		var domain Domain
		if err := json.Unmarshal([]byte(data), &domain); err != nil {
			return nil, fmt.Errorf("解析 DDNS 域名 %d 失败: %w", id, err)
		}
		domain.ID = id
		domain.ProviderID = providerID
		domains = append(domains, domain)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 DDNS 域名失败: %w", err)
	}
	return domains, nil
}

func saveDomainToDB(database *sql.DB, domain Domain) error {
	data, err := json.Marshal(domain)
	if err != nil {
		return fmt.Errorf("编码 DDNS 域名失败: %w", err)
	}
	_, err = database.Exec(
		`INSERT INTO ddns_domains (id, provider_id, data, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET provider_id = excluded.provider_id, data = excluded.data, updated_at = excluded.updated_at`,
		domain.ID,
		domain.ProviderID,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存 DDNS 域名失败: %w", err)
	}
	return nil
}

func deleteDomainFromDB(database *sql.DB, id int) error {
	if _, err := database.Exec(`DELETE FROM ddns_domains WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除 DDNS 域名失败: %w", err)
	}
	return nil
}

func loadDynamicTasksFromDB(database *sql.DB) ([]dynamicTask, error) {
	rows, err := database.Query(`SELECT id, domain_id, data FROM ddns_dynamic_records ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取 DDNS 动态解析失败: %w", err)
	}
	defer rows.Close()

	tasks := make([]dynamicTask, 0)
	for rows.Next() {
		var id int
		var domainID int
		var data string
		if err := rows.Scan(&id, &domainID, &data); err != nil {
			return nil, fmt.Errorf("读取 DDNS 动态解析行失败: %w", err)
		}
		var task dynamicTask
		if err := json.Unmarshal([]byte(data), &task); err != nil {
			return nil, fmt.Errorf("解析 DDNS 动态解析 %d 失败: %w", id, err)
		}
		task.ID = id
		task.DomainID = domainID
		tasks = append(tasks, task)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历 DDNS 动态解析失败: %w", err)
	}
	return tasks, nil
}

func saveDynamicTaskToDB(database *sql.DB, task dynamicTask) error {
	data, err := json.Marshal(task)
	if err != nil {
		return fmt.Errorf("编码 DDNS 动态解析失败: %w", err)
	}
	_, err = database.Exec(
		`INSERT INTO ddns_dynamic_records (id, domain_id, data, updated_at) VALUES (?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET domain_id = excluded.domain_id, data = excluded.data, updated_at = excluded.updated_at`,
		task.ID,
		task.DomainID,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存 DDNS 动态解析失败: %w", err)
	}
	return nil
}

func deleteDynamicTaskFromDB(database *sql.DB, id int) error {
	if _, err := database.Exec(`DELETE FROM ddns_dynamic_records WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除 DDNS 动态解析失败: %w", err)
	}
	return nil
}

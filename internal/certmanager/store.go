package certmanager

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const certificateConfigFilename = "certificates.json"

type certificateConfigFile struct {
	Certificates []Certificate `json:"certificates"`
}

func ensureCertificateSchema(database *sql.DB) error {
	statements := []string{
		`CREATE TABLE IF NOT EXISTS certificates (
			id INTEGER PRIMARY KEY,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS acme_accounts (
			account_key TEXT PRIMARY KEY,
			data TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS certificate_settings (
			key TEXT PRIMARY KEY,
			value TEXT NOT NULL,
			updated_at INTEGER NOT NULL
		)`,
	}
	for _, statement := range statements {
		if _, err := database.Exec(statement); err != nil {
			return fmt.Errorf("初始化证书数据库结构失败: %w", err)
		}
	}
	return nil
}

func loadCertificatesFromDB(database *sql.DB) ([]Certificate, error) {
	rows, err := database.Query(`SELECT id, data FROM certificates ORDER BY id ASC`)
	if err != nil {
		return nil, fmt.Errorf("读取证书配置失败: %w", err)
	}
	defer rows.Close()

	certificates := make([]Certificate, 0)
	for rows.Next() {
		var id int
		var data string
		if err := rows.Scan(&id, &data); err != nil {
			return nil, fmt.Errorf("读取证书配置行失败: %w", err)
		}
		var certificate Certificate
		if err := json.Unmarshal([]byte(data), &certificate); err != nil {
			return nil, fmt.Errorf("解析证书配置行 %d 失败: %w", id, err)
		}
		certificate.ID = id
		certificates = append(certificates, certificate)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("遍历证书配置失败: %w", err)
	}
	return certificates, nil
}

func saveCertificateToDB(database *sql.DB, certificate Certificate) error {
	data, err := json.Marshal(certificate)
	if err != nil {
		return fmt.Errorf("编码证书配置失败: %w", err)
	}
	_, err = database.Exec(
		`INSERT INTO certificates (id, data, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		certificate.ID,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存证书配置失败: %w", err)
	}
	return nil
}

func deleteCertificateFromDB(database *sql.DB, id int) error {
	if _, err := database.Exec(`DELETE FROM certificates WHERE id = ?`, id); err != nil {
		return fmt.Errorf("删除证书配置失败: %w", err)
	}
	return nil
}

func loadACMEAccountFromDB(ctx context.Context, database *sql.DB, accountKey string) (acmeAccountFile, bool, error) {
	var data string
	err := database.QueryRowContext(ctx, `SELECT data FROM acme_accounts WHERE account_key = ?`, accountKey).Scan(&data)
	if errors.Is(err, sql.ErrNoRows) {
		return acmeAccountFile{}, false, nil
	}
	if err != nil {
		return acmeAccountFile{}, false, fmt.Errorf("读取 ACME 账户失败: %w", err)
	}
	var account acmeAccountFile
	if err := json.Unmarshal([]byte(data), &account); err != nil {
		return acmeAccountFile{}, false, fmt.Errorf("解析 ACME 账户失败: %w", err)
	}
	return account, true, nil
}

func saveACMEAccountToDB(ctx context.Context, database *sql.DB, accountKey string, account acmeAccountFile) error {
	data, err := json.Marshal(account)
	if err != nil {
		return fmt.Errorf("编码 ACME 账户失败: %w", err)
	}
	_, err = database.ExecContext(
		ctx,
		`INSERT INTO acme_accounts (account_key, data, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(account_key) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
		accountKey,
		string(data),
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存 ACME 账户失败: %w", err)
	}
	return nil
}

func loadCertificateSetting(database *sql.DB, key string) (string, error) {
	var value string
	err := database.QueryRow(`SELECT value FROM certificate_settings WHERE key = ?`, key).Scan(&value)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("读取证书设置 %s 失败: %w", key, err)
	}
	return value, nil
}

func saveCertificateSetting(database *sql.DB, key string, value string) error {
	_, err := database.Exec(
		`INSERT INTO certificate_settings (key, value, updated_at) VALUES (?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
		key,
		value,
		time.Now().UnixMilli(),
	)
	if err != nil {
		return fmt.Errorf("保存证书设置 %s 失败: %w", key, err)
	}
	return nil
}

func acmeAccountStorageKey(caURL string, email string) string {
	hash := sha256.Sum256([]byte(caURL + "\n" + email))
	return hex.EncodeToString(hash[:])
}

func migrateLegacyCertificateConfig(database *sql.DB, path string) error {
	var count int
	if err := database.QueryRow(`SELECT COUNT(*) FROM certificates`).Scan(&count); err != nil {
		return fmt.Errorf("检查现有证书配置失败: %w", err)
	}
	if count > 0 {
		return nil
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fmt.Errorf("检查旧版证书配置失败: %w", err)
	}

	certificates, err := loadCertificateConfig(path)
	if err != nil {
		return err
	}
	if _, _, err := assignCertificateIDs(certificates); err != nil {
		return err
	}

	tx, err := database.Begin()
	if err != nil {
		return fmt.Errorf("开始迁移证书配置失败: %w", err)
	}
	for _, certificate := range certificates {
		data, err := json.Marshal(certificate)
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("编码待迁移证书配置失败: %w", err)
		}
		if _, err := tx.Exec(
			`INSERT INTO certificates (id, data, updated_at) VALUES (?, ?, ?)`,
			certificate.ID,
			string(data),
			time.Now().UnixMilli(),
		); err != nil {
			tx.Rollback()
			return fmt.Errorf("迁移证书配置失败: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("提交证书配置迁移失败: %w", err)
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("移除旧版证书配置文件失败: %w", err)
	}
	return nil
}

func migrateLegacyACMEAccounts(database *sql.DB, configDir string) error {
	accountDir := filepath.Join(configDir, "acme", "accounts")
	entries, err := os.ReadDir(accountDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取旧版 ACME 账户目录失败: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		path := filepath.Join(accountDir, entry.Name())
		content, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("读取旧版 ACME 账户失败: %w", err)
		}
		var account acmeAccountFile
		if err := json.Unmarshal(content, &account); err != nil {
			return fmt.Errorf("解析旧版 ACME 账户失败: %w", err)
		}
		if strings.TrimSpace(account.CA) == "" || strings.TrimSpace(account.Email) == "" || strings.TrimSpace(account.PrivateKeyPEM) == "" {
			return fmt.Errorf("旧版 ACME 账户 %s 内容不完整", entry.Name())
		}
		accountKey := acmeAccountStorageKey(account.CA, account.Email)
		if err := saveACMEAccountToDB(context.Background(), database, accountKey, account); err != nil {
			return err
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("移除旧版 ACME 账户文件失败: %w", err)
		}
	}
	_ = os.Remove(accountDir)
	_ = os.Remove(filepath.Join(configDir, "acme"))
	return nil
}

func loadCertificateConfig(path string) ([]Certificate, error) {
	content, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []Certificate{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("读取旧版证书配置失败: %w", err)
	}

	decoder := json.NewDecoder(bytes.NewReader(content))
	decoder.DisallowUnknownFields()
	var file certificateConfigFile
	if err := decoder.Decode(&file); err != nil {
		return nil, fmt.Errorf("解析旧版证书配置失败: %w", err)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return nil, errors.New("解析旧版证书配置失败: 文件只能包含一个 JSON 对象")
		}
		return nil, fmt.Errorf("解析旧版证书配置失败: %w", err)
	}
	if file.Certificates == nil {
		file.Certificates = []Certificate{}
	}
	return file.Certificates, nil
}

func writeJSONFile(path string, value any, mode os.FileMode) error {
	content, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("编码 JSON 文件 %s 失败: %w", filepath.Base(path), err)
	}
	content = append(content, '\n')
	if err := writeFileAtomic(path, content, mode); err != nil {
		return fmt.Errorf("写入 JSON 文件 %s 失败: %w", filepath.Base(path), err)
	}
	return nil
}

func writeFileAtomic(path string, content []byte, mode os.FileMode) error {
	directory := filepath.Dir(path)
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("创建目录失败: %w", err)
	}
	temp, err := os.CreateTemp(directory, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("创建临时文件失败: %w", err)
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)

	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return fmt.Errorf("设置临时文件权限失败: %w", err)
	}
	if _, err := temp.Write(content); err != nil {
		temp.Close()
		return fmt.Errorf("写入临时文件失败: %w", err)
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return fmt.Errorf("同步临时文件失败: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("关闭临时文件失败: %w", err)
	}
	if err := os.Rename(tempPath, path); err != nil {
		return fmt.Errorf("替换文件失败: %w", err)
	}
	return nil
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

package certmanager

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func openTestDatabase(t *testing.T) *sql.DB {
	t.Helper()
	database, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "config.db"))
	if err != nil {
		t.Fatalf("sql.Open() error = %v", err)
	}
	database.SetMaxOpenConns(1)
	t.Cleanup(func() {
		if err := database.Close(); err != nil {
			t.Errorf("database.Close() error = %v", err)
		}
	})
	return database
}

func TestNormalizeCertificate(t *testing.T) {
	tests := []struct {
		name    string
		input   Certificate
		wantErr string
		check   func(t *testing.T, certificate Certificate)
	}{
		{
			name: "多个域名自动校验",
			input: Certificate{
				Domains: []string{" Example.COM. ", "www.example.com"},
				Email:   "admin@example.com",
			},
			check: func(t *testing.T, certificate Certificate) {
				if len(certificate.Domains) != 2 || certificate.Domains[0] != "example.com" || certificate.Domains[1] != "www.example.com" {
					t.Fatalf("Domains = %#v", certificate.Domains)
				}
				if certificate.Name != "example.com" {
					t.Fatalf("Name = %q, want example.com", certificate.Name)
				}
				if certificate.Environment != EnvironmentProduction {
					t.Fatalf("Environment = %q, want production", certificate.Environment)
				}
				if certificate.Challenge != ChallengeAuto {
					t.Fatalf("Challenge = %q, want auto", certificate.Challenge)
				}
			},
		},
		{
			name: "泛域名默认名称去除通配符",
			input: Certificate{
				Domains:     []string{"*.alwaysking.cn"},
				Email:       "admin@example.com",
				Challenge:   ChallengeDNS01,
				DNSProvider: DNSProviderCloudflare,
				DNSConfig:   map[string]string{"api_token": "token"},
			},
			check: func(t *testing.T, certificate Certificate) {
				if certificate.Name != "alwaysking.cn" {
					t.Fatalf("Name = %q, want alwaysking.cn", certificate.Name)
				}
			},
		},
		{
			name: "名称包含路径分隔符",
			input: Certificate{
				Name:    "a/b",
				Domains: []string{"example.com"},
				Email:   "admin@example.com",
			},
			wantErr: "证书名称不能包含路径分隔符",
		},
		{
			name: "名称不能全部为数字",
			input: Certificate{
				Name:    "12345",
				Domains: []string{"example.com"},
				Email:   "admin@example.com",
			},
			wantErr: "证书名称不能全部为数字",
		},
		{
			name: "域名重复",
			input: Certificate{
				Domains: []string{"example.com", "EXAMPLE.COM"},
				Email:   "admin@example.com",
			},
			wantErr: "域名 example.com 重复",
		},
		{
			name: "泛域名自动校验被拒绝",
			input: Certificate{
				Domains:   []string{"*.example.com"},
				Email:     "admin@example.com",
				Challenge: ChallengeAuto,
			},
			wantErr: "包含泛域名时必须使用 DNS-01 校验",
		},
		{
			name: "多域名含泛域名 DNS 校验",
			input: Certificate{
				Domains:     []string{"*.Example.com", "example.com"},
				Email:       "admin@example.com",
				Challenge:   ChallengeDNS01,
				DNSProvider: DNSProviderCloudflare,
				DNSConfig:   map[string]string{"api_token": "token"},
			},
			check: func(t *testing.T, certificate Certificate) {
				if len(certificate.Domains) != 2 || certificate.Domains[0] != "*.example.com" {
					t.Fatalf("Domains = %#v", certificate.Domains)
				}
				if certificate.DNSProvider != DNSProviderCloudflare {
					t.Fatalf("DNSProvider = %q", certificate.DNSProvider)
				}
			},
		},
		{
			name: "DNS 校验缺少凭据",
			input: Certificate{
				Domains:     []string{"example.com"},
				Email:       "admin@example.com",
				Challenge:   ChallengeDNS01,
				DNSProvider: DNSProviderCloudflare,
			},
			wantErr: "缺少 API Token",
		},
		{
			name: "邮箱无效",
			input: Certificate{
				Domains: []string{"example.com"},
				Email:   "invalid",
			},
			wantErr: "邮箱格式不正确",
		},
		{
			name: "IP 地址不支持",
			input: Certificate{
				Domains: []string{"192.168.1.10"},
				Email:   "admin@example.com",
			},
			wantErr: "暂不支持为 IP 地址申请",
		},
		{
			name: "非 DNS 校验清理 DNS 配置",
			input: Certificate{
				Domains:     []string{"example.com"},
				Email:       "admin@example.com",
				Challenge:   ChallengeHTTP01,
				DNSProvider: DNSProviderCloudflare,
				DNSConfig:   map[string]string{"api_token": "token"},
			},
			check: func(t *testing.T, certificate Certificate) {
				if certificate.DNSProvider != "" || certificate.DNSConfig != nil {
					t.Fatalf("DNS config was not cleared: %#v", certificate)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			certificate := test.input
			err := normalizeCertificate(&certificate)
			if test.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantErr) {
					t.Fatalf("normalizeCertificate() error = %v, want contains %q", err, test.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeCertificate() error = %v", err)
			}
			if test.check != nil {
				test.check(t, certificate)
			}
		})
	}
}

func TestCertificateDBRoundTrip(t *testing.T) {
	database := openTestDatabase(t)
	if err := ensureCertificateSchema(database); err != nil {
		t.Fatalf("ensureCertificateSchema() error = %v", err)
	}
	input := Certificate{
		ID:          1,
		Name:        "主域名",
		Domains:     []string{"example.com", "www.example.com"},
		Email:       "admin@example.com",
		Environment: EnvironmentProduction,
		Challenge:   ChallengeAuto,
		CreatedAt:   time.Now().Add(-time.Hour).UTC().Truncate(time.Second),
		UpdatedAt:   time.Now().UTC().Truncate(time.Second),
	}
	if err := saveCertificateToDB(database, input); err != nil {
		t.Fatalf("saveCertificateToDB() error = %v", err)
	}
	output, err := loadCertificatesFromDB(database)
	if err != nil {
		t.Fatalf("loadCertificatesFromDB() error = %v", err)
	}
	if len(output) != 1 || len(output[0].Domains) != 2 || output[0].Domains[0] != "example.com" {
		t.Fatalf("loadCertificatesFromDB() = %#v, want %#v", output, input)
	}
	if err := deleteCertificateFromDB(database, input.ID); err != nil {
		t.Fatalf("deleteCertificateFromDB() error = %v", err)
	}
	output, err = loadCertificatesFromDB(database)
	if err != nil || len(output) != 0 {
		t.Fatalf("loadCertificatesFromDB() after delete = %#v, %v", output, err)
	}
}

func TestCertificateDefaultEmailPersistence(t *testing.T) {
	database := openTestDatabase(t)
	directory := t.TempDir()
	manager, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	if err := manager.SetDefaultEmail(" admin@example.com "); err != nil {
		t.Fatalf("SetDefaultEmail() error = %v", err)
	}
	if manager.DefaultEmail() != "admin@example.com" {
		t.Fatalf("DefaultEmail() = %q", manager.DefaultEmail())
	}
	if _, err := manager.Create(CertificateInput{
		Name:        "邮件测试",
		Domains:     []string{"example.com"},
		Email:       "created@example.com",
		Environment: EnvironmentProduction,
		Challenge:   ChallengeAuto,
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if manager.DefaultEmail() != "created@example.com" {
		t.Fatalf("DefaultEmail() after Create = %q", manager.DefaultEmail())
	}
	if err := manager.SetDefaultEmail("invalid"); err == nil {
		t.Fatal("SetDefaultEmail(invalid) error = nil")
	}
	if err := manager.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}

	reopened, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("reopen newManager() error = %v", err)
	}
	defer reopened.Close()
	if reopened.DefaultEmail() != "created@example.com" {
		t.Fatalf("reopened DefaultEmail() = %q", reopened.DefaultEmail())
	}
}

func TestACMEAccountDBRoundTrip(t *testing.T) {
	database := openTestDatabase(t)
	if err := ensureCertificateSchema(database); err != nil {
		t.Fatalf("ensureCertificateSchema() error = %v", err)
	}
	account := acmeAccountFile{
		CA:            "https://auth.acme-dns.io",
		Email:         "admin@example.com",
		PrivateKeyPEM: "private-key",
	}
	accountKey := acmeAccountStorageKey(account.CA, account.Email)
	if err := saveACMEAccountToDB(context.Background(), database, accountKey, account); err != nil {
		t.Fatalf("saveACMEAccountToDB() error = %v", err)
	}
	loaded, found, err := loadACMEAccountFromDB(context.Background(), database, accountKey)
	if err != nil || !found {
		t.Fatalf("loadACMEAccountFromDB() found = %v, error = %v", found, err)
	}
	if loaded.CA != account.CA || loaded.Email != account.Email || loaded.PrivateKeyPEM != account.PrivateKeyPEM {
		t.Fatalf("loadACMEAccountFromDB() = %#v", loaded)
	}
}

func TestManagerUsesDatabaseAndCertsDirectory(t *testing.T) {
	directory := t.TempDir()
	database := openTestDatabase(t)
	manager, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	if _, err := manager.Create(CertificateInput{
		Domains: []string{"example.com"},
		Email:   "admin@example.com",
	}); err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if !manager.CertificateCoversDomain(1, "example.com") {
		t.Fatal("CertificateCoversDomain(example.com) = false")
	}
	if _, err := manager.GetTLSCertificate(1); !errors.Is(err, ErrCertificateNotIssued) {
		t.Fatalf("GetTLSCertificate() before issuance error = %v", err)
	}
	certificates, err := loadCertificatesFromDB(database)
	if err != nil || len(certificates) != 1 {
		t.Fatalf("loadCertificatesFromDB() = %#v, %v", certificates, err)
	}
	if _, err := os.Stat(filepath.Join(directory, certificateConfigFilename)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy certificates.json should not exist, error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "acme")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy acme directory should not exist, error = %v", err)
	}
	if info, err := os.Stat(filepath.Join(directory, certificateDirectoryName)); err != nil || !info.IsDir() {
		t.Fatalf("certs directory should exist, info = %v, error = %v", info, err)
	}
}

func TestMigrateLegacyCertificateConfig(t *testing.T) {
	directory := t.TempDir()
	legacyPath := filepath.Join(directory, certificateConfigFilename)
	now := time.Now().UTC().Truncate(time.Second)
	legacy := certificateConfigFile{Certificates: []Certificate{{
		ID:          1,
		Name:        "旧证书",
		Domains:     []string{"legacy.example.com"},
		Email:       "admin@example.com",
		Environment: EnvironmentProduction,
		Challenge:   ChallengeAuto,
		CreatedAt:   now,
		UpdatedAt:   now,
	}}}
	content, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if err := os.WriteFile(legacyPath, content, 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	database := openTestDatabase(t)
	manager, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()
	views := manager.List()
	if len(views) != 1 || views[0].Domains[0] != "legacy.example.com" {
		t.Fatalf("List() after migration = %#v", views)
	}
	if _, err := os.Stat(legacyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy certificates.json should be removed, error = %v", err)
	}
}

func TestMigrateLegacyACMEAccounts(t *testing.T) {
	directory := t.TempDir()
	accountDir := filepath.Join(directory, "acme", "accounts")
	if err := os.MkdirAll(accountDir, 0o700); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	account := acmeAccountFile{
		CA:            "https://acme-v02.api.letsencrypt.org/directory",
		Email:         "admin@example.com",
		PrivateKeyPEM: "legacy-private-key",
	}
	content, err := json.Marshal(account)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	accountPath := filepath.Join(accountDir, "legacy.json")
	if err := os.WriteFile(accountPath, content, 0o600); err != nil {
		t.Fatalf("os.WriteFile() error = %v", err)
	}

	database := openTestDatabase(t)
	if err := ensureCertificateSchema(database); err != nil {
		t.Fatalf("ensureCertificateSchema() error = %v", err)
	}
	if err := migrateLegacyACMEAccounts(database, directory); err != nil {
		t.Fatalf("migrateLegacyACMEAccounts() error = %v", err)
	}
	accountKey := acmeAccountStorageKey(account.CA, account.Email)
	loaded, found, err := loadACMEAccountFromDB(context.Background(), database, accountKey)
	if err != nil || !found || loaded.PrivateKeyPEM != account.PrivateKeyPEM {
		t.Fatalf("loadACMEAccountFromDB() = %#v, %v, %v", loaded, found, err)
	}
	if _, err := os.Stat(accountPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy account file should be removed, error = %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "acme")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("legacy acme directory should be removed, error = %v", err)
	}
}

func TestDNSProviderFactory(t *testing.T) {
	tests := []struct {
		provider string
		config   map[string]string
	}{
		{provider: DNSProviderCloudflare, config: map[string]string{"api_token": "token"}},
		{provider: DNSProviderAliDNS, config: map[string]string{"access_key_id": "id", "access_key_secret": "secret"}},
		{provider: DNSProviderTencentCloud, config: map[string]string{"secret_id": "id", "secret_key": "secret"}},
		{provider: DNSProviderDNSPod, config: map[string]string{"auth_token": "id,token"}},
		{provider: DNSProviderGoDaddy, config: map[string]string{"api_key": "key", "api_secret": "secret"}},
	}
	for _, test := range tests {
		t.Run(test.provider, func(t *testing.T) {
			provider, err := buildDNSProvider(test.provider, test.config, "")
			if err != nil {
				t.Fatalf("buildDNSProvider() error = %v", err)
			}
			if provider == nil {
				t.Fatal("buildDNSProvider() returned nil")
			}
		})
	}
	acmednsStoragePath := filepath.Join(t.TempDir(), "acmedns.json")
	if err := writeJSONFile(acmednsStoragePath, map[string]acmeDNSAccount{
		"example.com": {
			Username:   "user",
			Password:   "password",
			FullDomain: "example.auth.acme-dns.io",
			SubDomain:  "subdomain",
		},
	}, 0o600); err != nil {
		t.Fatalf("writeJSONFile() error = %v", err)
	}
	provider, err := buildDNSProvider(DNSProviderACMEDNS, map[string]string{
		"api_url":    "https://auth.acme-dns.io",
		"username":   "user",
		"password":   "password",
		"fulldomain": "example.auth.acme-dns.io",
		"subdomain":  "subdomain",
	}, acmednsStoragePath)
	if err != nil || provider == nil {
		t.Fatalf("buildDNSProvider(acmedns) provider = %v, error = %v", provider, err)
	}
	if _, err := buildDNSProvider("unknown", nil, ""); err == nil {
		t.Fatal("buildDNSProvider(unknown) error = nil")
	}
	if err := validateDNSConfig(DNSProviderHuaweiCloud, map[string]string{"access_key_id": "id", "secret_access_key": "secret", "region": "cn-south-1"}); err != nil {
		t.Fatalf("validateDNSConfig(huaweicloud) error = %v", err)
	}
}

func TestACMEDNSBaseDomain(t *testing.T) {
	if got := acmeDNSBaseDomain("*.alwaysking.cn"); got != "alwaysking.cn" {
		t.Fatalf("acmeDNSBaseDomain(wildcard) = %q", got)
	}
	if got := acmeDNSBaseDomain("_acme-challenge.alwaysking.cn"); got != "alwaysking.cn" {
		t.Fatalf("acmeDNSBaseDomain(validation name) = %q", got)
	}
	if got := acmeDNSBaseDomain("alwaysking.cn"); got != "alwaysking.cn" {
		t.Fatalf("acmeDNSBaseDomain(apex) = %q", got)
	}
}

func TestNormalizeCertificateACMEDNS(t *testing.T) {
	certificate := Certificate{
		Domains:     []string{"alwaysking.cn", "*.alwaysking.cn"},
		Email:       "admin@example.com",
		Challenge:   ChallengeDNS01,
		DNSProvider: DNSProviderACMEDNS,
		DNSConfig: map[string]string{
			"api_url":    "https://auth.acme-dns.io",
			"username":   "user",
			"password":   "password",
			"fulldomain": "sub.auth.acme-dns.io",
			"subdomain":  "sub",
		},
	}
	if err := normalizeCertificate(&certificate); err != nil {
		t.Fatalf("normalizeCertificate(acmedns) error = %v", err)
	}

	differentDomain := certificate
	differentDomain.Domains = []string{"alwaysking.cn", "other.example.com"}
	if err := normalizeCertificate(&differentDomain); err == nil {
		t.Fatal("normalizeCertificate(acmedns different domains) error = nil")
	}

	invalidURL := certificate
	invalidURL.DNSConfig = map[string]string{
		"api_url":    "not-a-url",
		"username":   "user",
		"password":   "password",
		"fulldomain": "sub.auth.acme-dns.io",
		"subdomain":  "sub",
	}
	if err := normalizeCertificate(&invalidURL); err == nil {
		t.Fatal("normalizeCertificate(acmedns invalid URL) error = nil")
	}
}

func TestPrepareACMEDNSStorage(t *testing.T) {
	database := openTestDatabase(t)
	manager, err := newManager(database, t.TempDir(), testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	view, err := manager.Create(CertificateInput{
		Domains:     []string{"*.alwaysking.cn"},
		Email:       "admin@example.com",
		Challenge:   ChallengeDNS01,
		DNSProvider: DNSProviderACMEDNS,
		DNSConfig: map[string]string{
			"api_url":    "https://auth.acme-dns.io",
			"username":   "user",
			"password":   "password",
			"fulldomain": "sub.auth.acme-dns.io",
			"subdomain":  "sub",
		},
	})
	if err != nil {
		t.Fatalf("Create(acmedns) error = %v", err)
	}
	manager.mu.RLock()
	certificate, exists := manager.certificateByIDLocked(view.ID)
	manager.mu.RUnlock()
	if !exists {
		t.Fatalf("certificate %d not found", view.ID)
	}
	storagePath, err := manager.prepareACMEDNSStorage(certificate)
	if err != nil {
		t.Fatalf("prepareACMEDNSStorage() error = %v", err)
	}
	defer os.Remove(storagePath)
	var accounts map[string]acmeDNSAccount
	content, err := os.ReadFile(storagePath)
	if err != nil {
		t.Fatalf("os.ReadFile(acmedns storage) error = %v", err)
	}
	if err := json.Unmarshal(content, &accounts); err != nil {
		t.Fatalf("read generated acmedns storage: %v", err)
	}
	if len(accounts) != 2 || accounts["alwaysking.cn"].Username != "user" || accounts["*.alwaysking.cn"].Username != "user" {
		t.Fatalf("generated acmedns storage = %#v", accounts)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(storagePath)
		if err != nil {
			t.Fatalf("os.Stat(acmedns storage) error = %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("acmedns storage mode = %o, want 600", info.Mode().Perm())
		}
	}
	if err := manager.Delete(view.ID); err != nil {
		t.Fatalf("Delete(acmedns) error = %v", err)
	}
	certificates, err := loadCertificatesFromDB(database)
	if err != nil || len(certificates) != 0 {
		t.Fatalf("loadCertificatesFromDB() after delete = %#v, %v", certificates, err)
	}
}

func TestManagerCRUDWithoutNetwork(t *testing.T) {
	directory := t.TempDir()
	database := openTestDatabase(t)
	manager, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	first, err := manager.Create(CertificateInput{
		Name:        "主站",
		Domains:     []string{"Example.com", "www.example.com"},
		Email:       "admin@example.com",
		Environment: EnvironmentProduction,
		Challenge:   ChallengeAuto,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if first.ID != 1 || len(first.Domains) != 2 || first.Domains[0] != "example.com" || first.Status != StatusPending {
		t.Fatalf("Create() = %#v", first)
	}

	dnsCertificate, err := manager.Create(CertificateInput{
		Domains:     []string{"api.example.com", "*.example.com"},
		Email:       "admin@example.com",
		Challenge:   ChallengeDNS01,
		DNSProvider: DNSProviderCloudflare,
		DNSConfig:   map[string]string{"api_token": "super-secret-token"},
	})
	if err != nil {
		t.Fatalf("Create DNS certificate error = %v", err)
	}
	if !dnsCertificate.DNSConfigured {
		t.Fatal("DNSConfigured = false, want true")
	}
	content, err := json.Marshal(dnsCertificate)
	if err != nil {
		t.Fatalf("json.Marshal() error = %v", err)
	}
	if strings.Contains(string(content), "super-secret-token") {
		t.Fatal("certificate view exposed DNS secret")
	}

	newName := "主站-修改"
	updated, err := manager.Update(first.ID, CertificatePatch{Name: &newName})
	if err != nil {
		t.Fatalf("Update() error = %v", err)
	}
	if updated.Name != newName {
		t.Fatalf("Update() Name = %q, want %q", updated.Name, newName)
	}

	newDomains := []string{"example.com", "api.example.com", "www.example.com"}
	updated, err = manager.Update(first.ID, CertificatePatch{Domains: &newDomains})
	if err != nil {
		t.Fatalf("Update domains error = %v", err)
	}
	if len(updated.Domains) != 3 {
		t.Fatalf("Update() Domains = %#v", updated.Domains)
	}

	if err := manager.Delete(first.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if len(manager.List()) != 1 {
		t.Fatalf("List() length = %d, want 1", len(manager.List()))
	}

	if err := manager.Close(); err != nil {
		t.Fatalf("manager.Close() error = %v", err)
	}
	reopened, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("reopen newManager() error = %v", err)
	}
	defer reopened.Close()
	if len(reopened.List()) != 1 || reopened.List()[0].Domains[0] != "api.example.com" {
		t.Fatalf("reopened List() = %#v", reopened.List())
	}
}

func TestManagerChallengePortConflict(t *testing.T) {
	manager, err := newManager(openTestDatabase(t), t.TempDir(), testLogger(), func(port int) string {
		if port == 80 {
			return "转发规则“Web”"
		}
		return ""
	}, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	certificate, err := manager.Create(CertificateInput{
		Domains:   []string{"example.com", "www.example.com"},
		Email:     "admin@example.com",
		Challenge: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	_, err = manager.Issue(certificate.ID)
	var validation *ValidationError
	if !errors.As(err, &validation) || !strings.Contains(err.Error(), "80 端口") {
		t.Fatalf("Issue() error = %v, want 80 port validation error", err)
	}
}

func TestCertificateFileWriteAndReload(t *testing.T) {
	directory := t.TempDir()
	manager, err := newManager(openTestDatabase(t), directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	certPEM, keyPEM, leaf := makeTestCertificate(t, []string{"example.com", "www.example.com"})
	certDir := filepath.Join(manager.certsDir, "测试证书")
	info, err := manager.writeCertificateFiles(certDir, certPEM, keyPEM, leaf)
	if err != nil {
		t.Fatalf("writeCertificateFiles() error = %v", err)
	}
	if info.NotAfter.IsZero() {
		t.Fatal("writeCertificateFiles() returned zero NotAfter")
	}
	loaded, err := loadStoredCertificateInfo(certDir)
	if err != nil {
		t.Fatalf("loadStoredCertificateInfo() error = %v", err)
	}
	if !loaded.NotAfter.Equal(info.NotAfter) {
		t.Fatalf("loaded NotAfter = %v, want %v", loaded.NotAfter, info.NotAfter)
	}
	if _, err := tls.LoadX509KeyPair(
		filepath.Join(certDir, "fullchain.pem"),
		filepath.Join(certDir, "privkey.pem"),
	); err != nil {
		t.Fatalf("tls.LoadX509KeyPair() error = %v", err)
	}
}

func TestDownloadCertificateArchive(t *testing.T) {
	manager, err := newManager(openTestDatabase(t), t.TempDir(), testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	view, err := manager.Create(CertificateInput{
		Name:    "下载证书",
		Domains: []string{"example.com"},
		Email:   "admin@example.com",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if _, _, err := manager.Download(view.ID); err == nil || !strings.Contains(err.Error(), "尚未签发") {
		t.Fatalf("Download() before issuance error = %v", err)
	}

	certPEM, keyPEM, leaf := makeTestCertificate(t, []string{"example.com"})
	certDir := manager.certificateDirectoryPath("下载证书")
	if _, err := manager.writeCertificateFiles(certDir, certPEM, keyPEM, leaf); err != nil {
		t.Fatalf("writeCertificateFiles() error = %v", err)
	}
	filename, content, err := manager.Download(view.ID)
	if err != nil {
		t.Fatalf("Download() error = %v", err)
	}
	if filename != "下载证书.zip" {
		t.Fatalf("Download() filename = %q", filename)
	}
	archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content)))
	if err != nil {
		t.Fatalf("zip.NewReader() error = %v", err)
	}
	files := make(map[string][]byte, len(archive.File))
	for _, file := range archive.File {
		reader, err := file.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", file.Name, err)
		}
		data, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatalf("read zip entry %s: %v", file.Name, err)
		}
		files[file.Name] = data
		if file.Name == "privkey.pem" && file.Mode().Perm() != 0o600 {
			t.Fatalf("privkey.zip mode = %o, want 600", file.Mode().Perm())
		}
	}
	if !bytes.Equal(files["fullchain.pem"], certPEM) || !bytes.Equal(files["privkey.pem"], keyPEM) {
		t.Fatalf("zip files = %v", files)
	}
}

func TestManagerUsesCertificateNameAsDirectory(t *testing.T) {
	directory := t.TempDir()
	database := openTestDatabase(t)
	manager, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()

	created, err := manager.Create(CertificateInput{
		Name:    "测试证书",
		Domains: []string{"example.com"},
		Email:   "admin@example.com",
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if manager.storageDirNames[created.ID] != "测试证书" {
		t.Fatalf("storageDirNames[%d] = %q", created.ID, manager.storageDirNames[created.ID])
	}
	certPEM, keyPEM, leaf := makeTestCertificate(t, []string{"example.com"})
	oldPath := manager.certificateDirectoryPath("测试证书")
	if _, err := manager.writeCertificateFiles(oldPath, certPEM, keyPEM, leaf); err != nil {
		t.Fatalf("writeCertificateFiles() error = %v", err)
	}

	newName := "新名称"
	if _, err := manager.Update(created.ID, CertificatePatch{Name: &newName}); err != nil {
		t.Fatalf("Update name error = %v", err)
	}
	if manager.storageDirNames[created.ID] != newName {
		t.Fatalf("storageDirNames after rename = %q", manager.storageDirNames[created.ID])
	}
	if pathExists(oldPath) {
		t.Fatalf("old certificate directory %s still exists", oldPath)
	}
	newPath := manager.certificateDirectoryPath(newName)
	if !pathExists(newPath) {
		t.Fatalf("new certificate directory %s does not exist", newPath)
	}

	second, err := manager.Create(CertificateInput{
		Name:    "第二个证书",
		Domains: []string{"second.example.com"},
		Email:   "admin@example.com",
	})
	if err != nil {
		t.Fatalf("Create second error = %v", err)
	}
	if _, err := manager.Update(second.ID, CertificatePatch{Name: &newName}); err == nil || !strings.Contains(err.Error(), "名称已存在") {
		t.Fatalf("Update duplicate name error = %v", err)
	}
	if _, err := manager.Create(CertificateInput{
		Name:    "12345",
		Domains: []string{"third.example.com"},
		Email:   "admin@example.com",
	}); err == nil {
		t.Fatal("Create numeric name error = nil")
	}
	if err := manager.Delete(created.ID); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if pathExists(newPath) {
		t.Fatalf("certificate directory %s still exists after delete", newPath)
	}
}

func TestManagerMigratesNumericCertificateDirectory(t *testing.T) {
	directory := t.TempDir()
	database := openTestDatabase(t)
	if err := ensureCertificateSchema(database); err != nil {
		t.Fatalf("ensureCertificateSchema() error = %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	certificate := Certificate{
		ID:          1,
		Name:        "alwaysking",
		Domains:     []string{"example.com"},
		Email:       "admin@example.com",
		Environment: EnvironmentProduction,
		Challenge:   ChallengeAuto,
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	if err := saveCertificateToDB(database, certificate); err != nil {
		t.Fatalf("saveCertificateToDB() error = %v", err)
	}
	certPEM, keyPEM, leaf := makeTestCertificate(t, []string{"example.com"})
	legacyDir := filepath.Join(directory, certificateDirectoryName, "1")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("os.MkdirAll() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "fullchain.pem"), certPEM, 0o644); err != nil {
		t.Fatalf("os.WriteFile(cert) error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "privkey.pem"), keyPEM, 0o600); err != nil {
		t.Fatalf("os.WriteFile(key) error = %v", err)
	}

	manager, err := newManager(database, directory, testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	defer manager.Close()
	if manager.storageDirNames[1] != "alwaysking" {
		t.Fatalf("storageDirNames[1] = %q", manager.storageDirNames[1])
	}
	if pathExists(legacyDir) {
		t.Fatalf("legacy numeric directory %s still exists", legacyDir)
	}
	targetDir := filepath.Join(directory, certificateDirectoryName, "alwaysking")
	if !pathExists(targetDir) {
		t.Fatalf("migrated directory %s does not exist", targetDir)
	}
	info := manager.infos[1]
	if !info.NotAfter.Equal(leaf.NotAfter) {
		t.Fatalf("loaded NotAfter = %v, want %v", info.NotAfter, leaf.NotAfter)
	}
	if _, err := manager.GetTLSCertificate(1); err != nil {
		t.Fatalf("GetTLSCertificate() error = %v", err)
	}
	if !manager.CertificateCoversDomain(1, "example.com") {
		t.Fatal("CertificateCoversDomain() = false after reopen")
	}
}

func TestCertificateCoversDomain(t *testing.T) {
	leaf := &x509.Certificate{DNSNames: []string{"*.example.com", "exact.example.com"}}
	if !certificateCoversDomain(leaf, "api.example.com") {
		t.Fatal("wildcard should cover one label")
	}
	if certificateCoversDomain(leaf, "deep.api.example.com") {
		t.Fatal("wildcard should not cover multiple labels")
	}
	if !certificateCoversDomain(leaf, "exact.example.com") {
		t.Fatal("exact domain should match")
	}
	if !certificateDomainsCover([]string{"*.example.com"}, "*.example.com") {
		t.Fatal("wildcard certificate should cover wildcard site domain")
	}
	if certificateDomainsCover([]string{"*.example.com"}, "example.com") {
		t.Fatal("wildcard certificate should not cover apex domain")
	}
}

func TestRenewalWindow(t *testing.T) {
	now := time.Now()
	if got := renewalWindow(now, now.Add(90*24*time.Hour)); got != 30*24*time.Hour {
		t.Fatalf("90 day renewalWindow = %v, want 30 days", got)
	}
	if got := renewalWindow(now, now.Add(6*24*time.Hour)); got != 2*24*time.Hour {
		t.Fatalf("6 day renewalWindow = %v, want 2 days", got)
	}
	if got := renewalWindow(now, now.Add(365*24*time.Hour)); got != 30*24*time.Hour {
		t.Fatalf("365 day renewalWindow = %v, want 30 days", got)
	}
}

func makeTestCertificate(t *testing.T, domains []string) ([]byte, []byte, *x509.Certificate) {
	t.Helper()
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey() error = %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domains[0]},
		DNSNames:     domains,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("x509.CreateCertificate() error = %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)})
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate() error = %v", err)
	}
	return certPEM, keyPEM, leaf
}

type fakeCertificateDNSProviderSource struct {
	providers map[int]fakeCertificateDNSProvider
}

type fakeCertificateDNSProvider struct {
	name         string
	providerType string
	config       map[string]string
}

func (source *fakeCertificateDNSProviderSource) CertificateDNSProvider(id int) (string, string, map[string]string, bool) {
	provider, ok := source.providers[id]
	if !ok {
		return "", "", nil, false
	}
	config := make(map[string]string, len(provider.config))
	for key, value := range provider.config {
		config[key] = value
	}
	return provider.name, provider.providerType, config, true
}

func TestCertificateReferencesDDNSProvider(t *testing.T) {
	database := openTestDatabase(t)
	source := &fakeCertificateDNSProviderSource{
		providers: map[int]fakeCertificateDNSProvider{
			7: {name: "主账号", providerType: DNSProviderCloudflare, config: map[string]string{"api_token": "token"}},
		},
	}
	manager, err := newManager(database, t.TempDir(), testLogger(), nil, false, source)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	view, err := manager.Create(CertificateInput{
		Domains:        []string{"example.com"},
		Email:          "admin@example.com",
		Challenge:      ChallengeDNS01,
		DDNSProviderID: 7,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}
	if view.DDNSProviderID != 7 || view.DDNSProviderName != "主账号" || view.DNSProvider != DNSProviderCloudflare || !view.DNSConfigured {
		t.Fatalf("Create() view = %#v", view)
	}
	manager.mu.RLock()
	stored, _ := manager.certificateByIDLocked(view.ID)
	manager.mu.RUnlock()
	if stored.DNSProvider != "" || stored.DNSConfig != nil || stored.DDNSProviderID != 7 {
		t.Fatalf("stored certificate = %#v", stored)
	}

	if _, err := manager.Create(CertificateInput{
		Domains:        []string{"bad.example.com"},
		Email:          "admin@example.com",
		Challenge:      ChallengeDNS01,
		DDNSProviderID: 99,
	}); err == nil {
		t.Fatal("Create() with missing DDNS provider error = nil")
	}

	zero := 0
	provider := DNSProviderCloudflare
	manual, err := manager.Update(view.ID, CertificatePatch{
		DDNSProviderID: &zero,
		DNSProvider:    &provider,
		DNSConfig:      map[string]string{"api_token": "manual-token"},
	})
	if err != nil {
		t.Fatalf("Update(manual) error = %v", err)
	}
	if manual.DDNSProviderID != 0 || manual.DDNSProviderName != "" || manual.DNSProvider != DNSProviderCloudflare {
		t.Fatalf("Update(manual) view = %#v", manual)
	}

	seven := 7
	referenced, err := manager.Update(view.ID, CertificatePatch{DDNSProviderID: &seven})
	if err != nil {
		t.Fatalf("Update(reference) error = %v", err)
	}
	if referenced.DDNSProviderID != 7 || referenced.DDNSProviderName != "主账号" || referenced.DNSProvider != DNSProviderCloudflare {
		t.Fatalf("Update(reference) view = %#v", referenced)
	}
	manager.mu.RLock()
	stored, _ = manager.certificateByIDLocked(view.ID)
	manager.mu.RUnlock()
	if stored.DNSProvider != "" || stored.DNSConfig != nil {
		t.Fatalf("stored certificate after reference = %#v", stored)
	}
}

func TestCertificateMissingDDNSProviderStopsRenewal(t *testing.T) {
	database := openTestDatabase(t)
	source := &fakeCertificateDNSProviderSource{
		providers: map[int]fakeCertificateDNSProvider{
			7: {name: "主账号", providerType: DNSProviderCloudflare, config: map[string]string{"api_token": "token"}},
		},
	}
	manager, err := newManager(database, t.TempDir(), testLogger(), nil, false, source)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	view, err := manager.Create(CertificateInput{
		Domains:        []string{"example.com"},
		Email:          "admin@example.com",
		Challenge:      ChallengeDNS01,
		DDNSProviderID: 7,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	delete(source.providers, 7)
	views := manager.List()
	if len(views) != 1 || views[0].Status != StatusError || !strings.Contains(views[0].StatusMessage, "DDNS 供应商不存在") {
		t.Fatalf("List() after provider deleted = %#v", views)
	}

	manager.checkRenewals()
	manager.mu.RLock()
	state := manager.runtime[view.ID]
	manager.mu.RUnlock()
	if state.Status != StatusError || !strings.Contains(state.Message, "DDNS 供应商不存在") {
		t.Fatalf("runtime after checkRenewals() = %#v", state)
	}
}

type fakeHuaweiCloudChallengeAPI struct {
	zoneIDs    map[string]string
	recordSets map[string][]huaweiCloudRecordSet
	deleted    []string
	deleteErr  error
}

func (api *fakeHuaweiCloudChallengeAPI) findZoneID(zoneName string) (string, error) {
	id, exists := api.zoneIDs[normalizeDomainName(zoneName)]
	if !exists {
		return "", errors.New("zone not found")
	}
	return id, nil
}

func (api *fakeHuaweiCloudChallengeAPI) listChallengeTXTRecords(zoneID, fqdn string) ([]huaweiCloudRecordSet, error) {
	records := api.recordSets[huaweiCloudTestRecordKey(zoneID, fqdn)]
	return append([]huaweiCloudRecordSet(nil), records...), nil
}

func (api *fakeHuaweiCloudChallengeAPI) deleteRecordSet(zoneID, recordID string) error {
	if api.deleteErr != nil {
		return api.deleteErr
	}
	api.deleted = append(api.deleted, zoneID+"/"+recordID)
	for key, records := range api.recordSets {
		if !strings.HasPrefix(key, zoneID+"|") {
			continue
		}
		filtered := records[:0]
		for _, record := range records {
			if record.id != recordID {
				filtered = append(filtered, record)
			}
		}
		api.recordSets[key] = filtered
	}
	return nil
}

func huaweiCloudTestRecordKey(zoneID, fqdn string) string {
	return zoneID + "|" + normalizeDomainName(fqdn)
}

func TestUniqueHuaweiCloudChallengeFQDNs(t *testing.T) {
	got := uniqueHuaweiCloudChallengeFQDNs(
		[]string{"alwaysking.cn", "*.alwaysking.cn", "www.example.com"},
		func(domain string) string {
			if strings.HasPrefix(domain, "*.") {
				t.Fatalf("通配符未转换为基准域名: %q", domain)
			}
			if strings.HasSuffix(domain, "alwaysking.cn") {
				return "_ACME-CHALLENGE.alwaysking.cn."
			}
			return "_acme-challenge.www.example.com."
		},
	)
	if len(got) != 2 || got[0] != "_acme-challenge.alwaysking.cn." || got[1] != "_acme-challenge.www.example.com." {
		t.Fatalf("uniqueHuaweiCloudChallengeFQDNs() = %#v", got)
	}
}

func TestCleanupHuaweiCloudChallengeRecords(t *testing.T) {
	fqdn := "_acme-challenge.alwaysking.cn."
	zoneID := "zone-1"
	recordKey := huaweiCloudTestRecordKey(zoneID, fqdn)
	api := &fakeHuaweiCloudChallengeAPI{
		zoneIDs: map[string]string{"alwaysking.cn": zoneID},
		recordSets: map[string][]huaweiCloudRecordSet{
			recordKey: {
				{id: "record-1"},
			},
		},
	}
	var lookedUp []string
	removed, err := cleanupHuaweiCloudChallengeRecords(
		context.Background(),
		api,
		[]string{fqdn},
		func(value string) (string, error) {
			lookedUp = append(lookedUp, value)
			return "alwaysking.cn.", nil
		},
		time.Second,
		time.Millisecond,
	)
	if err != nil {
		t.Fatalf("cleanupHuaweiCloudChallengeRecords() error = %v", err)
	}
	if removed != 1 || len(lookedUp) != 1 || lookedUp[0] != fqdn {
		t.Fatalf("cleanup result removed=%d lookedUp=%#v", removed, lookedUp)
	}
	if len(api.deleted) != 1 || api.deleted[0] != zoneID+"/record-1" {
		t.Fatalf("deleted = %#v", api.deleted)
	}
	if len(api.recordSets[recordKey]) != 0 {
		t.Fatalf("remaining records = %#v", api.recordSets[recordKey])
	}
}

func TestCleanupHuaweiCloudChallengeRecordsPropagatesDeleteError(t *testing.T) {
	fqdn := "_acme-challenge.alwaysking.cn."
	zoneID := "zone-1"
	recordKey := huaweiCloudTestRecordKey(zoneID, fqdn)
	api := &fakeHuaweiCloudChallengeAPI{
		zoneIDs: map[string]string{"alwaysking.cn": zoneID},
		recordSets: map[string][]huaweiCloudRecordSet{
			recordKey: {
				{id: "record-1"},
			},
		},
		deleteErr: errors.New("delete failed"),
	}
	_, err := cleanupHuaweiCloudChallengeRecords(
		context.Background(),
		api,
		[]string{fqdn},
		func(string) (string, error) {
			return "alwaysking.cn.", nil
		},
		time.Second,
		time.Millisecond,
	)
	if err == nil || !strings.Contains(err.Error(), "delete failed") {
		t.Fatalf("cleanupHuaweiCloudChallengeRecords() error = %v", err)
	}
}

type fakeProgressChallengeProvider struct {
	presentCalls int
	cleanUpCalls int
	presentErr   error
	cleanUpErr   error
	timeout      time.Duration
	interval     time.Duration
}

func (provider *fakeProgressChallengeProvider) Present(_, _, _ string) error {
	provider.presentCalls++
	return provider.presentErr
}

func (provider *fakeProgressChallengeProvider) CleanUp(_, _, _ string) error {
	provider.cleanUpCalls++
	return provider.cleanUpErr
}

func (provider *fakeProgressChallengeProvider) Timeout() (time.Duration, time.Duration) {
	return provider.timeout, provider.interval
}

func TestProgressChallengeProvider(t *testing.T) {
	inner := &fakeProgressChallengeProvider{timeout: 7 * time.Second, interval: 3 * time.Second}
	started := 0
	presented := 0
	provider := &progressChallengeProvider{
		provider: inner,
		onPresent: func() {
			started++
		},
		onPresentDone: func() {
			presented++
		},
	}
	if err := provider.Present("example.com", "token", "key"); err != nil {
		t.Fatalf("Present() error = %v", err)
	}
	if started != 1 || presented != 1 || inner.presentCalls != 1 {
		t.Fatalf("Present() callbacks started=%d presented=%d inner=%d", started, presented, inner.presentCalls)
	}
	timeout, interval := provider.Timeout()
	if timeout != 7*time.Second || interval != 3*time.Second {
		t.Fatalf("Timeout() = %v/%v", timeout, interval)
	}
	if err := provider.CleanUp("example.com", "token", "key"); err != nil {
		t.Fatalf("CleanUp() error = %v", err)
	}
	if inner.cleanUpCalls != 1 {
		t.Fatalf("CleanUp() calls = %d", inner.cleanUpCalls)
	}

	inner.presentErr = errors.New("present failed")
	if err := provider.Present("example.com", "token", "key"); err == nil {
		t.Fatal("Present() error = nil")
	}
	if started != 2 || presented != 1 || inner.presentCalls != 2 {
		t.Fatalf("failed Present() callbacks started=%d presented=%d inner=%d", started, presented, inner.presentCalls)
	}
}

func TestCertificateIssuingProgressView(t *testing.T) {
	database := openTestDatabase(t)
	manager, err := newManager(database, t.TempDir(), testLogger(), nil, false)
	if err != nil {
		t.Fatalf("newManager() error = %v", err)
	}
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("manager.Close() error = %v", err)
		}
	})
	created, err := manager.Create(CertificateInput{
		Domains:   []string{"example.com"},
		Email:     "admin@example.com",
		Challenge: ChallengeHTTP01,
	})
	if err != nil {
		t.Fatalf("Create() error = %v", err)
	}

	manager.mu.Lock()
	manager.runtime[created.ID] = runtimeStatus{
		Status:    StatusIssuing,
		Message:   certificateIssueProgress(certificateIssueStepInitialize, "初始化 ACME 账户"),
		UpdatedAt: time.Now(),
	}
	manager.mu.Unlock()
	view := manager.viewForID(created.ID)
	if view.Status != StatusIssuing || view.StatusMessage != "1/5 初始化 ACME 账户" {
		t.Fatalf("viewForID() = %#v", view)
	}

	manager.setRuntimeProgress(created.ID, certificateIssueProgress(certificateIssueStepPresent, "添加 TXT 记录"))
	view = manager.viewForID(created.ID)
	if view.Status != StatusIssuing || view.StatusMessage != "3/5 添加 TXT 记录" {
		t.Fatalf("viewForID() progress = %#v", view)
	}

	manager.setRuntimeError(created.ID, errors.New("签发失败"))
	manager.setRuntimeProgress(created.ID, certificateIssueProgress(certificateIssueStepValidate, "等待域名验证"))
	view = manager.viewForID(created.ID)
	if view.Status != StatusError || view.StatusMessage != "签发失败" {
		t.Fatalf("viewForID() after error = %#v", view)
	}
}

package certmanager

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"net"
	"net/mail"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/certcrypto"
	legocertificate "github.com/go-acme/lego/v4/certificate"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/challenge/http01"
	"github.com/go-acme/lego/v4/challenge/tlsalpn01"
	"github.com/go-acme/lego/v4/lego"
	"github.com/go-acme/lego/v4/registration"
	"golang.org/x/net/idna"
)

const (
	certificateDirectoryName = "certs"
	issueTimeout             = 30 * time.Minute
	renewalCheckInterval     = time.Hour
	retryBackoff             = 15 * time.Minute
	closeWaitTimeout         = 5 * time.Second
	maxStatusMessageLength   = 500
	maxDomainsPerCertificate = 100
	maxRenewBefore           = 30 * 24 * time.Hour
	maxConcurrentIssues      = 2
	defaultEmailSettingKey   = "default_email"
)

// Manager 管理 Let's Encrypt 证书配置、申请、续签和状态。
type Manager struct {
	database          *sql.DB
	certsDir          string
	logger            *slog.Logger
	portOwner         func(int) string
	autoManage        bool
	defaultEmail      string
	issueSem          chan struct{}
	dnsIssueSem       chan struct{}
	dnsProviderSource DNSProviderSource

	ctx       context.Context
	cancelAll context.CancelFunc
	accountMu sync.Mutex

	mu              sync.RWMutex
	certificates    []Certificate
	storageDirNames map[int]string
	infos           map[int]certificateInfo
	tlsCertificates map[int]*tls.Certificate
	runtime         map[int]runtimeStatus
	running         map[int]bool
	issueCancels    map[int]context.CancelFunc
	nextID          int
	closed          bool

	wg        sync.WaitGroup
	closeOnce sync.Once
}

type acmeUser struct {
	Email        string
	Key          crypto.PrivateKey
	Registration *registration.Resource
}

func (user *acmeUser) GetEmail() string {
	return user.Email
}

func (user *acmeUser) GetRegistration() *registration.Resource {
	return user.Registration
}

func (user *acmeUser) GetPrivateKey() crypto.PrivateKey {
	return user.Key
}

type acmeAccountFile struct {
	CA            string                 `json:"ca"`
	Email         string                 `json:"email"`
	PrivateKeyPEM string                 `json:"private_key_pem"`
	Registration  *registration.Resource `json:"registration"`
}

// NewManager 创建证书管理器，并在后台检查、申请和续签证书。
func NewManager(database *sql.DB, configDir string, logger *slog.Logger, portOwner func(int) string, dnsSources ...DNSProviderSource) (*Manager, error) {
	return newManager(database, configDir, logger, portOwner, true, dnsSources...)
}

func newManager(database *sql.DB, configDir string, logger *slog.Logger, portOwner func(int) string, autoManage bool, dnsSources ...DNSProviderSource) (*Manager, error) {
	if database == nil {
		return nil, errors.New("证书管理数据库未初始化")
	}
	if strings.TrimSpace(configDir) == "" {
		configDir = "."
	}
	if logger == nil {
		logger = slog.Default()
	}
	configPath := filepath.Join(configDir, certificateConfigFilename)
	legacyACMEAccountDir := filepath.Join(configDir, "acme", "accounts")
	hasLegacyStorage := pathExists(configPath) || pathExists(legacyACMEAccountDir)
	certsDir := filepath.Join(configDir, certificateDirectoryName)
	if err := os.MkdirAll(certsDir, 0o700); err != nil {
		return nil, fmt.Errorf("创建证书存储目录失败: %w", err)
	}
	if err := ensureCertificateSchema(database); err != nil {
		return nil, err
	}
	if err := migrateLegacyCertificateConfig(database, configPath); err != nil {
		return nil, err
	}
	if err := migrateLegacyACMEAccounts(database, configDir); err != nil {
		return nil, err
	}
	if hasLegacyStorage {
		logger.Info("已将旧版证书配置迁移到数据库", "certs_dir", certsDir)
	}

	certificates, err := loadCertificatesFromDB(database)
	if err != nil {
		return nil, err
	}
	defaultEmail, err := loadCertificateSetting(database, defaultEmailSettingKey)
	if err != nil {
		return nil, err
	}
	nextID, idChanged, err := assignCertificateIDs(certificates)
	if err != nil {
		return nil, err
	}

	manager := &Manager{
		database:          database,
		certsDir:          certsDir,
		logger:            logger,
		portOwner:         portOwner,
		autoManage:        autoManage,
		defaultEmail:      defaultEmail,
		issueSem:          make(chan struct{}, maxConcurrentIssues),
		dnsIssueSem:       make(chan struct{}, 1),
		dnsProviderSource: firstDNSProviderSource(dnsSources),
		certificates:      certificates,
		storageDirNames:   make(map[int]string),
		infos:             make(map[int]certificateInfo),
		tlsCertificates:   make(map[int]*tls.Certificate),
		runtime:           make(map[int]runtimeStatus),
		running:           make(map[int]bool),
		issueCancels:      make(map[int]context.CancelFunc),
		nextID:            nextID,
	}
	manager.ctx, manager.cancelAll = context.WithCancel(context.Background())

	validIDs := make([]int, 0, len(manager.certificates))
	for index := range manager.certificates {
		certificate := &manager.certificates[index]
		if err := normalizeCertificate(certificate); err != nil {
			manager.runtime[certificate.ID] = runtimeStatus{Status: StatusError, Message: err.Error(), UpdatedAt: time.Now()}
			manager.logger.Warn("证书配置无效", "certificate_id", certificate.ID, "error", err)
			continue
		}
		validIDs = append(validIDs, certificate.ID)
	}
	manager.assignStorageDirectories(validIDs)
	for _, id := range validIDs {
		directory := manager.certificateDirectoryPath(manager.storageDirNames[id])
		info, loadErr := loadStoredCertificateInfo(directory)
		if loadErr == nil {
			manager.infos[id] = info
			tlsCertificate, tlsErr := loadStoredTLSCertificate(directory)
			if tlsErr == nil {
				manager.tlsCertificates[id] = tlsCertificate
			} else {
				manager.runtime[id] = runtimeStatus{Status: StatusError, Message: "本地证书私钥无效: " + tlsErr.Error(), UpdatedAt: time.Now()}
				manager.logger.Warn("读取本地证书私钥失败", "certificate_id", id, "error", tlsErr)
			}
		} else if !errors.Is(loadErr, os.ErrNotExist) {
			manager.runtime[id] = runtimeStatus{Status: StatusError, Message: "本地证书文件无效: " + loadErr.Error(), UpdatedAt: time.Now()}
			manager.logger.Warn("读取本地证书失败", "certificate_id", id, "error", loadErr)
		}
	}
	if idChanged {
		for _, certificate := range manager.certificates {
			if err := saveCertificateToDB(database, certificate); err != nil {
				return nil, err
			}
		}
	}

	if autoManage {
		manager.wg.Add(1)
		go manager.renewalLoop()
	}
	return manager, nil
}

// Close 停止证书续签和后台任务。
func (manager *Manager) Close() error {
	manager.closeOnce.Do(func() {
		manager.mu.Lock()
		manager.closed = true
		cancel := manager.cancelAll
		manager.mu.Unlock()
		if cancel != nil {
			cancel()
		}

		done := make(chan struct{})
		go func() {
			manager.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(closeWaitTimeout):
			manager.logger.Warn("等待证书后台任务退出超时")
		}
	})
	return nil
}

// List 返回全部证书及其当前状态。
func (manager *Manager) List() []CertificateView {
	manager.mu.RLock()
	certificates := make([]Certificate, len(manager.certificates))
	copy(certificates, manager.certificates)
	infos := make(map[int]certificateInfo, len(manager.infos))
	for id, info := range manager.infos {
		infos[id] = info
	}
	runtimeStates := make(map[int]runtimeStatus, len(manager.runtime))
	for id, state := range manager.runtime {
		runtimeStates[id] = state
	}
	manager.mu.RUnlock()

	views := make([]CertificateView, 0, len(certificates))
	for _, certificate := range certificates {
		view := buildCertificateView(certificate, infos[certificate.ID], runtimeStates[certificate.ID])
		manager.applyCertificateDNSProvider(&view, certificate)
		views = append(views, view)
	}
	sort.Slice(views, func(left, right int) bool {
		return views[left].ID < views[right].ID
	})
	return views
}

// GetTLSCertificate 返回指定证书当前可用于 TLS 握手的证书和私钥。
func (manager *Manager) GetTLSCertificate(id int) (*tls.Certificate, error) {
	manager.mu.RLock()
	certificate := manager.tlsCertificates[id]
	manager.mu.RUnlock()
	if certificate == nil {
		return nil, ErrCertificateNotIssued
	}
	return certificate, nil
}

// CertificateCoversDomain 返回指定证书配置是否覆盖目标域名。
func (manager *Manager) CertificateCoversDomain(id int, domain string) bool {
	manager.mu.RLock()
	certificate, exists := manager.certificateByIDLocked(id)
	manager.mu.RUnlock()
	if !exists {
		return false
	}
	return certificateDomainsCover(certificate.Domains, domain)
}

// Download 将证书和私钥打包成 ZIP 下载。
func (manager *Manager) Download(id int) (string, []byte, error) {
	manager.mu.RLock()
	certificate, exists := manager.certificateByIDLocked(id)
	dirName := manager.storageDirNames[id]
	manager.mu.RUnlock()
	if !exists {
		return "", nil, ErrNotFound
	}
	if dirName == "" {
		dirName = certificate.Name
	}
	directory := manager.certificateDirectoryPath(dirName)
	certPEM, err := os.ReadFile(filepath.Join(directory, "fullchain.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, validationError("证书尚未签发，无法下载")
	}
	if err != nil {
		return "", nil, fmt.Errorf("读取证书文件失败: %w", err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(directory, "privkey.pem"))
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, validationError("证书私钥不存在，无法下载")
	}
	if err != nil {
		return "", nil, fmt.Errorf("读取证书私钥失败: %w", err)
	}

	var buffer bytes.Buffer
	archive := zip.NewWriter(&buffer)
	if err := addZipFile(archive, "fullchain.pem", certPEM, 0o644); err != nil {
		_ = archive.Close()
		return "", nil, err
	}
	if err := addZipFile(archive, "privkey.pem", keyPEM, 0o600); err != nil {
		_ = archive.Close()
		return "", nil, err
	}
	if err := archive.Close(); err != nil {
		return "", nil, fmt.Errorf("生成证书压缩包失败: %w", err)
	}
	filename := certificate.Name
	if filename == "" {
		filename = "certificate"
	}
	return filename + ".zip", buffer.Bytes(), nil
}

func addZipFile(archive *zip.Writer, name string, content []byte, mode os.FileMode) error {
	header := &zip.FileHeader{Name: name, Method: zip.Deflate}
	header.SetMode(mode)
	writer, err := archive.CreateHeader(header)
	if err != nil {
		return fmt.Errorf("创建压缩包文件 %s 失败: %w", name, err)
	}
	if _, err := writer.Write(content); err != nil {
		return fmt.Errorf("写入压缩包文件 %s 失败: %w", name, err)
	}
	return nil
}

// DNSProviders 返回 DNS-01 可选服务商。
func (manager *Manager) DNSProviders() []DNSProviderOption {
	return DNSProviders()
}

// DefaultEmail 返回自动创建证书时复用的默认邮箱。
func (manager *Manager) DefaultEmail() string {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	return manager.defaultEmail
}

// SetDefaultEmail 保存自动创建证书时复用的默认邮箱。
func (manager *Manager) SetDefaultEmail(email string) error {
	normalized, err := normalizeCertificateEmail(email)
	if err != nil {
		return err
	}
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("证书管理器已关闭")
	}
	if err := saveCertificateSetting(manager.database, defaultEmailSettingKey, normalized); err != nil {
		return err
	}
	manager.defaultEmail = normalized
	return nil
}

func (manager *Manager) rememberDefaultEmailLocked(email string) {
	if email == "" || email == manager.defaultEmail {
		return
	}
	if err := saveCertificateSetting(manager.database, defaultEmailSettingKey, email); err != nil {
		manager.logger.Error("保存证书默认邮箱失败", "error", err)
		return
	}
	manager.defaultEmail = email
}

// Create 保存新证书配置并开始自动申请。
func (manager *Manager) Create(input CertificateInput) (CertificateView, error) {
	certificate := Certificate{
		Name:           input.Name,
		Domains:        append([]string(nil), input.Domains...),
		Email:          input.Email,
		Environment:    input.Environment,
		Challenge:      input.Challenge,
		DNSProvider:    input.DNSProvider,
		DNSConfig:      copyStringMap(input.DNSConfig),
		DDNSProviderID: input.DDNSProviderID,
	}
	if err := normalizeCertificate(&certificate); err != nil {
		return CertificateView{}, err
	}
	if err := manager.validateCertificateDNSReference(certificate); err != nil {
		return CertificateView{}, err
	}

	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return CertificateView{}, errors.New("证书管理器已关闭")
	}
	if manager.certificateNameExistsLocked(certificate.Name, 0) {
		manager.mu.Unlock()
		return CertificateView{}, validationError("证书名称已存在")
	}
	if pathExists(manager.certificateDirectoryPath(certificate.Name)) {
		manager.mu.Unlock()
		return CertificateView{}, validationError("证书目录已存在，请更换名称")
	}
	manager.nextID++
	certificate.ID = manager.nextID
	now := time.Now()
	certificate.CreatedAt = now
	certificate.UpdatedAt = now
	if err := saveCertificateToDB(manager.database, certificate); err != nil {
		manager.mu.Unlock()
		return CertificateView{}, err
	}
	manager.rememberDefaultEmailLocked(certificate.Email)
	manager.certificates = append(manager.certificates, certificate)
	manager.storageDirNames[certificate.ID] = certificate.Name
	manager.mu.Unlock()

	if manager.autoManage {
		if err := manager.startIssue(certificate.ID); err != nil && !errors.Is(err, ErrAlreadyRunning) {
			manager.setRuntimeError(certificate.ID, err)
		}
	}
	return manager.viewForID(certificate.ID), nil
}

// Update 修改证书配置，必要时重新申请证书。
func (manager *Manager) Update(id int, patch CertificatePatch) (CertificateView, error) {
	if patch.Empty() {
		return CertificateView{}, validationError("至少需要提供一个要修改的字段")
	}

	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return CertificateView{}, errors.New("证书管理器已关闭")
	}
	index := manager.certificateIndexLocked(id)
	if index < 0 {
		manager.mu.Unlock()
		return CertificateView{}, ErrNotFound
	}
	if manager.running[id] {
		manager.mu.Unlock()
		return CertificateView{}, ErrAlreadyRunning
	}
	oldCertificate := manager.certificates[index]
	updated := oldCertificate
	updated.Domains = append([]string(nil), oldCertificate.Domains...)
	updated.DNSConfig = copyStringMap(oldCertificate.DNSConfig)
	if patch.Name != nil {
		updated.Name = *patch.Name
	}
	if patch.Domains != nil {
		updated.Domains = append([]string(nil), (*patch.Domains)...)
	}
	if patch.Email != nil {
		updated.Email = *patch.Email
	}
	if patch.Environment != nil {
		updated.Environment = *patch.Environment
	}
	if patch.Challenge != nil {
		updated.Challenge = *patch.Challenge
	}
	if patch.DNSProvider != nil {
		updated.DNSProvider = *patch.DNSProvider
	}
	if patch.DNSConfig != nil {
		updated.DNSConfig = copyStringMap(patch.DNSConfig)
	}
	if patch.DDNSProviderID != nil {
		updated.DDNSProviderID = *patch.DDNSProviderID
	}
	if patch.Challenge != nil && strings.TrimSpace(*patch.Challenge) != ChallengeDNS01 && patch.DNSProvider == nil && patch.DNSConfig == nil {
		updated.DNSProvider = ""
		updated.DNSConfig = nil
	}
	if err := normalizeCertificate(&updated); err != nil {
		manager.mu.Unlock()
		return CertificateView{}, err
	}
	if err := manager.validateCertificateDNSReference(updated); err != nil {
		manager.mu.Unlock()
		return CertificateView{}, err
	}
	if manager.certificateNameExistsLocked(updated.Name, id) {
		manager.mu.Unlock()
		return CertificateView{}, validationError("证书名称已存在")
	}
	updated.UpdatedAt = time.Now()

	oldDirName := manager.storageDirNames[id]
	if oldDirName == "" {
		oldDirName = oldCertificate.Name
	}
	newDirName := updated.Name
	oldPath := manager.certificateDirectoryPath(oldDirName)
	newPath := manager.certificateDirectoryPath(newDirName)
	dirMoved := false
	if oldDirName != newDirName {
		sameDirName := strings.EqualFold(oldDirName, newDirName)
		oldExists := pathExists(oldPath)
		newExists := pathExists(newPath)
		if !sameDirName && newExists {
			manager.mu.Unlock()
			return CertificateView{}, validationError("证书目录已存在，请更换名称")
		}
		if oldExists {
			if err := os.Rename(oldPath, newPath); err != nil {
				manager.mu.Unlock()
				return CertificateView{}, fmt.Errorf("重命名证书目录失败: %w", err)
			}
			dirMoved = true
		}
	}

	nextCertificates := append([]Certificate(nil), manager.certificates...)
	nextCertificates[index] = updated
	if err := saveCertificateToDB(manager.database, updated); err != nil {
		if dirMoved {
			if rollbackErr := os.Rename(newPath, oldPath); rollbackErr != nil {
				manager.logger.Error("回滚证书目录名称失败", "certificate_id", id, "error", rollbackErr)
			}
		}
		manager.mu.Unlock()
		return CertificateView{}, err
	}
	manager.rememberDefaultEmailLocked(updated.Email)
	manager.certificates = nextCertificates
	manager.storageDirNames[id] = newDirName
	manager.mu.Unlock()

	certificateChanged := !slices.Equal(oldCertificate.Domains, updated.Domains) ||
		oldCertificate.Environment != updated.Environment ||
		oldCertificate.Challenge != updated.Challenge ||
		oldCertificate.DNSProvider != updated.DNSProvider ||
		oldCertificate.DDNSProviderID != updated.DDNSProviderID ||
		!maps.Equal(oldCertificate.DNSConfig, updated.DNSConfig)
	if manager.autoManage && certificateChanged {
		if err := manager.startIssue(id); err != nil && !errors.Is(err, ErrAlreadyRunning) {
			manager.setRuntimeError(id, err)
		}
	}
	return manager.viewForID(id), nil
}

// Delete 删除证书配置和本地证书文件。
func (manager *Manager) Delete(id int) error {
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return errors.New("证书管理器已关闭")
	}
	index := manager.certificateIndexLocked(id)
	if index < 0 {
		manager.mu.Unlock()
		return ErrNotFound
	}
	if err := deleteCertificateFromDB(manager.database, id); err != nil {
		manager.mu.Unlock()
		return err
	}
	nextCertificates := make([]Certificate, 0, len(manager.certificates)-1)
	nextCertificates = append(nextCertificates, manager.certificates[:index]...)
	nextCertificates = append(nextCertificates, manager.certificates[index+1:]...)
	manager.certificates = nextCertificates
	delete(manager.infos, id)
	delete(manager.tlsCertificates, id)
	delete(manager.runtime, id)
	dirName := manager.storageDirNames[id]
	delete(manager.storageDirNames, id)
	cancel := manager.issueCancels[id]
	delete(manager.issueCancels, id)
	manager.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	paths := make([]string, 0, 2)
	legacyPath := filepath.Join(manager.certsDir, strconv.Itoa(id))
	if dirName != "" {
		paths = append(paths, manager.certificateDirectoryPath(dirName))
	}
	if len(paths) == 0 || paths[0] != legacyPath {
		paths = append(paths, legacyPath)
	}
	for _, path := range paths {
		if err := os.RemoveAll(path); err != nil {
			manager.logger.Warn("清理证书文件失败", "certificate_id", id, "path", path, "error", err)
		}
	}
	return nil
}

// Issue 立即申请或续签指定证书。
func (manager *Manager) Issue(id int) (CertificateView, error) {
	if err := manager.startIssue(id); err != nil {
		return CertificateView{}, err
	}
	return manager.viewForID(id), nil
}

func (manager *Manager) startIssue(id int) error {
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return errors.New("证书管理器已关闭")
	}
	certificate, exists := manager.certificateByIDLocked(id)
	if !exists {
		manager.mu.Unlock()
		return ErrNotFound
	}
	if manager.running[id] {
		manager.mu.Unlock()
		return ErrAlreadyRunning
	}
	manager.running[id] = true
	manager.mu.Unlock()

	normalized := certificate
	if err := normalizeCertificate(&normalized); err != nil {
		manager.finishStartFailure(id, err)
		return err
	}
	certificate = normalized

	method, err := manager.resolveChallengeMethod(certificate)
	if err != nil {
		manager.finishStartFailure(id, err)
		return err
	}

	manager.mu.Lock()
	if manager.closed {
		delete(manager.running, id)
		manager.mu.Unlock()
		return errors.New("证书管理器已关闭")
	}
	_, exists = manager.certificateByIDLocked(id)
	if !exists {
		delete(manager.running, id)
		manager.mu.Unlock()
		return ErrNotFound
	}
	ctx, cancel := context.WithTimeout(manager.ctx, issueTimeout)
	manager.issueCancels[id] = cancel
	manager.runtime[id] = runtimeStatus{Status: StatusIssuing, Message: certificateIssueProgress(certificateIssueStepInitialize, "等待签发任务"), UpdatedAt: time.Now()}
	manager.wg.Add(1)
	manager.mu.Unlock()

	go func() {
		defer manager.wg.Done()
		defer func() {
			cancel()
			manager.mu.Lock()
			delete(manager.running, id)
			delete(manager.issueCancels, id)
			manager.mu.Unlock()
		}()

		select {
		case manager.issueSem <- struct{}{}:
			defer func() { <-manager.issueSem }()
		case <-ctx.Done():
			manager.setRuntimeError(id, ctx.Err())
			return
		}

		if err := manager.issueCertificate(ctx, certificate, method); err != nil {
			manager.setRuntimeError(id, err)
			manager.logger.Error("证书申请或续签失败", "certificate_id", id, "domains", certificate.Domains, "error", err)
			return
		}
		manager.mu.Lock()
		if _, exists := manager.certificateByIDLocked(id); exists {
			manager.runtime[id] = runtimeStatus{Status: "", Message: "", UpdatedAt: time.Now()}
		}
		manager.mu.Unlock()
		manager.logger.Info("证书申请或续签成功", "certificate_id", id, "domains", certificate.Domains)
	}()
	return nil
}

func (manager *Manager) finishStartFailure(id int, err error) {
	manager.mu.Lock()
	delete(manager.running, id)
	delete(manager.issueCancels, id)
	if _, exists := manager.certificateByIDLocked(id); exists {
		manager.runtime[id] = runtimeStatus{Status: StatusError, Message: truncateText(err.Error(), maxStatusMessageLength), UpdatedAt: time.Now()}
	}
	manager.mu.Unlock()
}

func (manager *Manager) issueCertificate(ctx context.Context, certificate Certificate, method string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepInitialize, "初始化 ACME 账户"))
	caURL := lego.LEDirectoryProduction
	if certificate.Environment == EnvironmentStaging {
		caURL = lego.LEDirectoryStaging
	}
	client, err := manager.newACMEClient(ctx, certificate.Email, caURL)
	if err != nil {
		return err
	}

	manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepPrepare, "准备校验方式"))
	switch method {
	case ChallengeHTTP01:
		provider := manager.progressChallengeProvider(certificate.ID, http01.NewProviderServer("", "80"), "启动 HTTP 校验服务", "等待域名验证")
		if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
			return err
		}
	case ChallengeTLSALPN01:
		provider := manager.progressChallengeProvider(certificate.ID, tlsalpn01.NewProviderServer("", "443"), "启动 TLS-ALPN 校验服务", "等待域名验证")
		if err := client.Challenge.SetTLSALPN01Provider(provider); err != nil {
			return err
		}
	case ChallengeDNS01:
		manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepPrepare, "等待 DNS 校验任务"))
		select {
		case manager.dnsIssueSem <- struct{}{}:
			defer func() { <-manager.dnsIssueSem }()
		case <-ctx.Done():
			return ctx.Err()
		}
		manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepPrepare, "配置 DNS 校验"))
		dns01.ClearFqdnCache()
		providerType := certificate.DNSProvider
		providerConfig := certificate.DNSConfig
		if certificate.DDNSProviderID > 0 {
			_, resolvedType, resolvedConfig, ok := manager.resolveDNSProvider(certificate.DDNSProviderID)
			if !ok {
				return validationError("引用的 DDNS 供应商不存在，请重新配置 DNS 凭据")
			}
			providerType = resolvedType
			providerConfig = resolvedConfig
		}
		storagePath := ""
		if providerType == DNSProviderACMEDNS {
			storagePath, err = manager.prepareACMEDNSStorage(certificate)
			if err != nil {
				return err
			}
			defer os.Remove(storagePath)
		}
		provider, err := buildDNSProvider(providerType, providerConfig, storagePath)
		if err != nil {
			return err
		}
		if providerType == DNSProviderHuaweiCloud {
			manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepPrepare, "清理旧 TXT 记录"))
			removed, err := clearHuaweiCloudDNS01Records(ctx, providerConfig, certificate.Domains)
			if err != nil {
				return fmt.Errorf("清理华为云 DNS-01 残留记录失败: %w", err)
			}
			if removed > 0 {
				manager.logger.Info("已清理华为云 DNS-01 残留记录", "certificate_id", certificate.ID, "records", removed)
			}
		}
		provider = manager.progressChallengeProvider(certificate.ID, provider, "添加 TXT 记录", "等待 DNS 生效并验证")
		if err := client.Challenge.SetDNS01Provider(provider); err != nil {
			return err
		}
	default:
		return validationError("不支持的证书校验方式")
	}

	manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepPrepare, "提交 ACME 订单"))
	resource, err := client.Certificate.Obtain(legocertificate.ObtainRequest{
		Domains: certificate.Domains,
		Bundle:  true,
	})
	if err != nil {
		return err
	}
	manager.setRuntimeProgress(certificate.ID, certificateIssueProgress(certificateIssueStepSave, "校验证书并保存"))
	tlsCertificate, err := tls.X509KeyPair(resource.Certificate, resource.PrivateKey)
	if err != nil {
		return fmt.Errorf("校验证书和私钥匹配失败: %w", err)
	}
	leaf, err := certcrypto.ParsePEMCertificate(resource.Certificate)
	if err != nil {
		return fmt.Errorf("解析签发证书失败: %w", err)
	}
	if err := verifyCertificateDomains(leaf, certificate.Domains); err != nil {
		return err
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("证书管理器已关闭")
	}
	if _, exists := manager.certificateByIDLocked(certificate.ID); !exists {
		return errors.New("证书已删除，忽略申请结果")
	}
	dirName := manager.storageDirNames[certificate.ID]
	if dirName == "" {
		dirName = certificate.Name
	}
	info, err := manager.writeCertificateFiles(manager.certificateDirectoryPath(dirName), resource.Certificate, resource.PrivateKey, leaf)
	if err != nil {
		return err
	}
	manager.infos[certificate.ID] = info
	manager.tlsCertificates[certificate.ID] = &tlsCertificate
	return nil
}

func (manager *Manager) resolveChallengeMethod(certificate Certificate) (string, error) {
	if certificate.Challenge == ChallengeDNS01 {
		return ChallengeDNS01, nil
	}
	owner80 := manager.portOwnerString(80)
	owner443 := manager.portOwnerString(443)
	switch certificate.Challenge {
	case ChallengeHTTP01:
		if owner80 != "" {
			return "", validationError(fmt.Sprintf("HTTP-01 需要监听 80 端口，但该端口已被%s占用", owner80))
		}
		return ChallengeHTTP01, nil
	case ChallengeTLSALPN01:
		if owner443 != "" {
			return "", validationError(fmt.Sprintf("TLS-ALPN-01 需要监听 443 端口，但该端口已被%s占用", owner443))
		}
		return ChallengeTLSALPN01, nil
	case ChallengeAuto:
		if owner80 == "" {
			return ChallengeHTTP01, nil
		}
		if owner443 == "" {
			return ChallengeTLSALPN01, nil
		}
		return "", validationError(fmt.Sprintf("自动校验需要 80 或 443 端口，但 80 已被%s占用、443 已被%s占用；请改用 DNS-01", owner80, owner443))
	default:
		return "", validationError("不支持的证书校验方式")
	}
}

func (manager *Manager) portOwnerString(port int) string {
	if manager.portOwner == nil {
		return ""
	}
	return strings.TrimSpace(manager.portOwner(port))
}

func (manager *Manager) assignStorageDirectories(validIDs []int) {
	used := make(map[string]struct{}, len(validIDs))
	for _, id := range validIDs {
		certificate, exists := manager.certificateByIDLocked(id)
		if !exists {
			continue
		}
		dirName := certificate.Name
		if dirName == "" {
			dirName = strconv.Itoa(id)
		}
		if _, duplicate := used[strings.ToLower(dirName)]; duplicate {
			base := dirName
			dirName = fmt.Sprintf("%s-%d", base, id)
			for suffix := 2; ; suffix++ {
				if _, exists := used[strings.ToLower(dirName)]; !exists {
					break
				}
				dirName = fmt.Sprintf("%s-%d-%d", base, id, suffix)
			}
			manager.logger.Warn("证书名称重复，使用备用目录名", "certificate_id", id, "name", certificate.Name, "directory", dirName)
		}
		used[strings.ToLower(dirName)] = struct{}{}
		manager.storageDirNames[id] = dirName
		manager.migrateLegacyCertificateDirectory(id, dirName)
	}
}

func (manager *Manager) migrateLegacyCertificateDirectory(id int, dirName string) {
	legacyPath := filepath.Join(manager.certsDir, strconv.Itoa(id))
	targetPath := manager.certificateDirectoryPath(dirName)
	if legacyPath == targetPath {
		return
	}
	if _, err := os.Stat(legacyPath); errors.Is(err, os.ErrNotExist) {
		return
	} else if err != nil {
		manager.logger.Warn("检查旧版证书目录失败", "certificate_id", id, "error", err)
		return
	}
	if _, err := os.Stat(targetPath); err == nil {
		manager.logger.Warn("证书目录迁移跳过：目标目录已存在", "certificate_id", id, "directory", dirName)
		return
	} else if !errors.Is(err, os.ErrNotExist) {
		manager.logger.Warn("检查证书目标目录失败", "certificate_id", id, "error", err)
		return
	}
	if err := os.Rename(legacyPath, targetPath); err != nil {
		manager.logger.Warn("迁移证书目录失败", "certificate_id", id, "directory", dirName, "error", err)
		return
	}
	manager.logger.Info("证书目录已迁移为配置名称", "certificate_id", id, "directory", dirName)
}

func (manager *Manager) certificateDirectoryPath(dirName string) string {
	return filepath.Join(manager.certsDir, dirName)
}

func (manager *Manager) certificateNameExistsLocked(name string, exceptID int) bool {
	for _, certificate := range manager.certificates {
		if certificate.ID == exceptID {
			continue
		}
		if strings.EqualFold(certificate.Name, name) {
			return true
		}
		if dirName, exists := manager.storageDirNames[certificate.ID]; exists && strings.EqualFold(dirName, name) {
			return true
		}
	}
	return false
}

func (manager *Manager) prepareACMEDNSStorage(certificate Certificate) (string, error) {
	if err := validateACMEDNSConfig(certificate.Domains, certificate.DNSConfig); err != nil {
		return "", err
	}
	account := acmeDNSAccount{
		Username:   strings.TrimSpace(certificate.DNSConfig["username"]),
		Password:   strings.TrimSpace(certificate.DNSConfig["password"]),
		FullDomain: normalizeDomainName(certificate.DNSConfig["fulldomain"]),
		SubDomain:  strings.TrimSpace(certificate.DNSConfig["subdomain"]),
	}
	storageAccounts := make(map[string]acmeDNSAccount, len(certificate.Domains))
	for _, domain := range certificate.Domains {
		normalized := normalizeDomainName(domain)
		storageAccounts[normalized] = account
		if baseDomain := strings.TrimPrefix(normalized, "*."); baseDomain != normalized {
			storageAccounts[baseDomain] = account
		}
	}
	temp, err := os.CreateTemp("", "netedgemanager-acmedns-*.json")
	if err != nil {
		return "", fmt.Errorf("创建 acme-dns 临时文件失败: %w", err)
	}
	path := temp.Name()
	if err := temp.Close(); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("关闭 acme-dns 临时文件失败: %w", err)
	}
	if err := os.Remove(path); err != nil {
		return "", fmt.Errorf("准备 acme-dns 临时文件失败: %w", err)
	}
	if err := writeJSONFile(path, storageAccounts, 0o600); err != nil {
		_ = os.Remove(path)
		return "", fmt.Errorf("准备 acme-dns 账户文件失败: %w", err)
	}
	return path, nil
}

func (manager *Manager) newACMEClient(ctx context.Context, email string, caURL string) (*lego.Client, error) {
	manager.accountMu.Lock()
	defer manager.accountMu.Unlock()

	accountKey := acmeAccountStorageKey(caURL, email)
	accountFile, found, err := loadACMEAccountFromDB(ctx, manager.database, accountKey)
	if err != nil {
		return nil, err
	}

	user := &acmeUser{Email: email}
	if found {
		if accountFile.CA != caURL || accountFile.Email != email {
			return nil, errors.New("ACME 账户与证书配置不匹配")
		}
		privateKey, err := certcrypto.ParsePEMPrivateKey([]byte(accountFile.PrivateKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("解析 ACME 账户私钥失败: %w", err)
		}
		user.Key = privateKey
		if accountFile.Registration != nil && strings.TrimSpace(accountFile.Registration.URI) != "" {
			user.Registration = accountFile.Registration
		}
	} else {
		privateKey, err := certcrypto.GeneratePrivateKey(certcrypto.RSA2048)
		if err != nil {
			return nil, fmt.Errorf("生成 ACME 账户私钥失败: %w", err)
		}
		user.Key = privateKey
	}

	client, err := newLegoClient(user, caURL)
	if err != nil {
		return nil, err
	}
	if user.Registration == nil {
		resource, err := client.Registration.Register(registration.RegisterOptions{TermsOfServiceAgreed: true})
		if err != nil {
			return nil, fmt.Errorf("注册 ACME 账户失败: %w", err)
		}
		user.Registration = resource
		accountFile = acmeAccountFile{
			CA:            caURL,
			Email:         email,
			PrivateKeyPEM: string(certcrypto.PEMEncode(user.Key)),
			Registration:  user.Registration,
		}
		if err := saveACMEAccountToDB(ctx, manager.database, accountKey, accountFile); err != nil {
			return nil, fmt.Errorf("保存 ACME 账户失败: %w", err)
		}
	}
	return client, nil
}

func newLegoClient(user *acmeUser, caURL string) (*lego.Client, error) {
	config := lego.NewConfig(user)
	config.CADirURL = caURL
	config.UserAgent = "NetEdgeManager"
	config.Certificate.KeyType = certcrypto.RSA2048
	client, err := lego.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("创建 ACME 客户端失败: %w", err)
	}
	return client, nil
}

func (manager *Manager) renewalLoop() {
	defer manager.wg.Done()
	manager.checkRenewals()
	ticker := time.NewTicker(renewalCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-manager.ctx.Done():
			return
		case <-ticker.C:
			manager.checkRenewals()
		}
	}
}

func (manager *Manager) checkRenewals() {
	manager.mu.RLock()
	certificates := append([]Certificate(nil), manager.certificates...)
	infos := make(map[int]certificateInfo, len(manager.infos))
	for id, info := range manager.infos {
		infos[id] = info
	}
	runtimeStates := make(map[int]runtimeStatus, len(manager.runtime))
	for id, state := range manager.runtime {
		runtimeStates[id] = state
	}
	running := make(map[int]bool, len(manager.running))
	for id, active := range manager.running {
		running[id] = active
	}
	closed := manager.closed
	manager.mu.RUnlock()
	if closed {
		return
	}

	now := time.Now()
	for _, certificate := range certificates {
		if running[certificate.ID] {
			continue
		}
		state := runtimeStates[certificate.ID]
		if certificate.DDNSProviderID > 0 {
			if _, _, _, ok := manager.resolveDNSProvider(certificate.DDNSProviderID); !ok {
				if state.Status != StatusError || state.Message != missingDDNSProviderMessage {
					manager.setRuntimeError(certificate.ID, validationError(missingDDNSProviderMessage))
				}
				continue
			}
		}
		if state.Status == StatusError && now.Sub(state.UpdatedAt) < retryBackoff {
			continue
		}
		info, hasInfo := infos[certificate.ID]
		due := !hasInfo || !now.Before(info.NotAfter) || info.NotAfter.Sub(now) <= renewalWindow(info.NotBefore, info.NotAfter)
		if !due {
			continue
		}
		if err := manager.startIssue(certificate.ID); err != nil && !errors.Is(err, ErrAlreadyRunning) {
			manager.logger.Debug("启动证书自动续签失败", "certificate_id", certificate.ID, "error", err)
		}
	}
}

func (manager *Manager) writeCertificateFiles(directory string, certPEM []byte, keyPEM []byte, leaf *x509.Certificate) (certificateInfo, error) {
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return certificateInfo{}, fmt.Errorf("创建证书目录失败: %w", err)
	}
	certPath := filepath.Join(directory, "fullchain.pem")
	keyPath := filepath.Join(directory, "privkey.pem")
	certBackup := certPath + ".bak"
	keyBackup := keyPath + ".bak"

	tempCert, err := os.CreateTemp(directory, ".fullchain.tmp-*")
	if err != nil {
		return certificateInfo{}, fmt.Errorf("创建证书临时文件失败: %w", err)
	}
	tempCertPath := tempCert.Name()
	defer os.Remove(tempCertPath)
	tempKey, err := os.CreateTemp(directory, ".privkey.tmp-*")
	if err != nil {
		tempCert.Close()
		return certificateInfo{}, fmt.Errorf("创建私钥临时文件失败: %w", err)
	}
	tempKeyPath := tempKey.Name()
	defer os.Remove(tempKeyPath)

	if err := tempCert.Chmod(0o644); err != nil {
		tempCert.Close()
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("设置证书文件权限失败: %w", err)
	}
	if err := tempKey.Chmod(0o600); err != nil {
		tempCert.Close()
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("设置私钥文件权限失败: %w", err)
	}
	if _, err := tempCert.Write(certPEM); err != nil {
		tempCert.Close()
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("写入证书失败: %w", err)
	}
	if _, err := tempKey.Write(keyPEM); err != nil {
		tempCert.Close()
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("写入私钥失败: %w", err)
	}
	if err := tempCert.Sync(); err != nil {
		tempCert.Close()
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("同步证书失败: %w", err)
	}
	if err := tempKey.Sync(); err != nil {
		tempCert.Close()
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("同步私钥失败: %w", err)
	}
	if err := tempCert.Close(); err != nil {
		tempKey.Close()
		return certificateInfo{}, fmt.Errorf("关闭证书临时文件失败: %w", err)
	}
	if err := tempKey.Close(); err != nil {
		return certificateInfo{}, fmt.Errorf("关闭私钥临时文件失败: %w", err)
	}

	_ = os.Remove(certBackup)
	_ = os.Remove(keyBackup)
	certBackedUp := false
	keyBackedUp := false
	if _, err := os.Stat(certPath); err == nil {
		if err := os.Rename(certPath, certBackup); err != nil {
			return certificateInfo{}, fmt.Errorf("备份旧证书失败: %w", err)
		}
		certBackedUp = true
	}
	if _, err := os.Stat(keyPath); err == nil {
		if err := os.Rename(keyPath, keyBackup); err != nil {
			restoreFile(certBackup, certPath, certBackedUp)
			return certificateInfo{}, fmt.Errorf("备份旧私钥失败: %w", err)
		}
		keyBackedUp = true
	}

	if err := os.Rename(tempKeyPath, keyPath); err != nil {
		restoreFile(keyBackup, keyPath, keyBackedUp)
		restoreFile(certBackup, certPath, certBackedUp)
		return certificateInfo{}, fmt.Errorf("替换私钥失败: %w", err)
	}
	if err := os.Rename(tempCertPath, certPath); err != nil {
		_ = os.Remove(keyPath)
		restoreFile(keyBackup, keyPath, keyBackedUp)
		restoreFile(certBackup, certPath, certBackedUp)
		return certificateInfo{}, fmt.Errorf("替换证书失败: %w", err)
	}
	_ = os.Remove(certBackup)
	_ = os.Remove(keyBackup)

	return certificateInfo{
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		DNSNames:  append([]string(nil), leaf.DNSNames...),
	}, nil
}

func restoreFile(backup string, original string, backedUp bool) {
	if !backedUp {
		return
	}
	_ = os.Remove(original)
	_ = os.Rename(backup, original)
}

func loadStoredCertificateInfo(directory string) (certificateInfo, error) {
	path := filepath.Join(directory, "fullchain.pem")
	content, err := os.ReadFile(path)
	if err != nil {
		return certificateInfo{}, err
	}
	leaf, err := certcrypto.ParsePEMCertificate(content)
	if err != nil {
		return certificateInfo{}, err
	}
	return certificateInfo{
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		DNSNames:  append([]string(nil), leaf.DNSNames...),
	}, nil
}

func loadStoredTLSCertificate(directory string) (*tls.Certificate, error) {
	certificate, err := tls.LoadX509KeyPair(filepath.Join(directory, "fullchain.pem"), filepath.Join(directory, "privkey.pem"))
	if err != nil {
		return nil, err
	}
	return &certificate, nil
}

func verifyCertificateDomains(leaf *x509.Certificate, domains []string) error {
	for _, domain := range domains {
		if !certificateCoversDomain(leaf, domain) {
			return fmt.Errorf("签发证书未覆盖域名 %s", domain)
		}
	}
	return nil
}

func certificateCoversDomain(leaf *x509.Certificate, domain string) bool {
	if leaf == nil {
		return false
	}
	return certificateDomainsCover(leaf.DNSNames, domain)
}

func certificateDomainsCover(domains []string, domain string) bool {
	domain = normalizeDomainName(domain)
	for _, name := range domains {
		name = normalizeDomainName(name)
		if name == domain {
			return true
		}
		if strings.HasPrefix(domain, "*.") || !strings.HasPrefix(name, "*.") {
			continue
		}
		suffix := strings.TrimPrefix(name, "*.")
		if strings.HasSuffix(domain, "."+suffix) {
			label := strings.TrimSuffix(domain, "."+suffix)
			if label != "" && !strings.Contains(label, ".") {
				return true
			}
		}
	}
	return false
}

func buildCertificateView(certificate Certificate, info certificateInfo, state runtimeStatus) CertificateView {
	view := CertificateView{
		ID:             certificate.ID,
		Name:           certificate.Name,
		Domains:        append([]string(nil), certificate.Domains...),
		Email:          certificate.Email,
		Environment:    certificate.Environment,
		Challenge:      certificate.Challenge,
		DNSProvider:    certificate.DNSProvider,
		DNSConfigured:  certificate.DDNSProviderID > 0 || len(certificate.DNSConfig) > 0,
		DDNSProviderID: certificate.DDNSProviderID,
		AutoRenew:      true,
		CreatedAt:      certificate.CreatedAt,
		UpdatedAt:      certificate.UpdatedAt,
	}
	if !info.NotAfter.IsZero() {
		notBefore := info.NotBefore
		notAfter := info.NotAfter
		view.NotBefore = &notBefore
		view.NotAfter = &notAfter
		days := int(math.Ceil(time.Until(notAfter).Hours() / 24))
		if days < 0 {
			days = 0
		}
		view.DaysRemaining = &days
	}

	switch state.Status {
	case StatusIssuing:
		view.Status = StatusIssuing
		view.StatusMessage = state.Message
		return view
	case StatusError:
		view.Status = StatusError
		view.StatusMessage = state.Message
		return view
	}
	if view.NotAfter == nil {
		view.Status = StatusPending
		return view
	}
	now := time.Now()
	if !now.Before(*view.NotAfter) {
		view.Status = StatusExpired
		return view
	}
	if view.NotAfter.Sub(now) <= renewalWindow(*view.NotBefore, *view.NotAfter) {
		view.Status = StatusExpiring
		return view
	}
	view.Status = StatusValid
	return view
}

const missingDDNSProviderMessage = "引用的 DDNS 供应商不存在，请重新配置 DNS 凭据"

func firstDNSProviderSource(sources []DNSProviderSource) DNSProviderSource {
	if len(sources) == 0 {
		return nil
	}
	return sources[0]
}

func (manager *Manager) resolveDNSProvider(id int) (string, string, map[string]string, bool) {
	if id <= 0 || manager.dnsProviderSource == nil {
		return "", "", nil, false
	}
	return manager.dnsProviderSource.CertificateDNSProvider(id)
}

func (manager *Manager) validateCertificateDNSReference(certificate Certificate) error {
	if certificate.DDNSProviderID <= 0 {
		return nil
	}
	if _, _, _, ok := manager.resolveDNSProvider(certificate.DDNSProviderID); !ok {
		return validationError(missingDDNSProviderMessage)
	}
	return nil
}

func (manager *Manager) applyCertificateDNSProvider(view *CertificateView, certificate Certificate) {
	if view == nil || certificate.DDNSProviderID <= 0 {
		return
	}
	name, providerType, _, ok := manager.resolveDNSProvider(certificate.DDNSProviderID)
	if !ok {
		view.DDNSProviderName = ""
		view.DNSProvider = ""
		view.Status = StatusError
		view.StatusMessage = missingDDNSProviderMessage
		return
	}
	view.DDNSProviderName = name
	view.DNSProvider = providerType
}

func renewalWindow(notBefore time.Time, notAfter time.Time) time.Duration {
	lifetime := notAfter.Sub(notBefore)
	window := lifetime / 3
	if window > maxRenewBefore {
		window = maxRenewBefore
	}
	return window
}

func (manager *Manager) viewForID(id int) CertificateView {
	manager.mu.RLock()
	certificate, exists := manager.certificateByIDLocked(id)
	info := manager.infos[id]
	state := manager.runtime[id]
	manager.mu.RUnlock()
	if !exists {
		return CertificateView{}
	}
	view := buildCertificateView(certificate, info, state)
	manager.applyCertificateDNSProvider(&view, certificate)
	return view
}

func (manager *Manager) setRuntimeError(id int, err error) {
	manager.mu.Lock()
	if _, exists := manager.certificateByIDLocked(id); exists {
		manager.runtime[id] = runtimeStatus{Status: StatusError, Message: truncateText(err.Error(), maxStatusMessageLength), UpdatedAt: time.Now()}
	}
	manager.mu.Unlock()
}

func (manager *Manager) certificateByIDLocked(id int) (Certificate, bool) {
	index := manager.certificateIndexLocked(id)
	if index < 0 {
		return Certificate{}, false
	}
	return manager.certificates[index], true
}

func (manager *Manager) certificateIndexLocked(id int) int {
	for index := range manager.certificates {
		if manager.certificates[index].ID == id {
			return index
		}
	}
	return -1
}

func normalizeCertificate(certificate *Certificate) error {
	domains, err := normalizeDomains(certificate.Domains)
	if err != nil {
		return err
	}
	certificate.Domains = domains
	certificate.Name = strings.TrimSpace(certificate.Name)
	if certificate.Name == "" {
		certificate.Name = strings.TrimPrefix(certificate.Domains[0], "*.")
	}
	if len([]rune(certificate.Name)) > 80 {
		return validationError("名称不能超过 80 个字符")
	}
	if err := validateCertificateDirectoryName(certificate.Name); err != nil {
		return err
	}

	email, err := normalizeCertificateEmail(certificate.Email)
	if err != nil {
		return err
	}
	certificate.Email = email

	certificate.Environment = strings.ToLower(strings.TrimSpace(certificate.Environment))
	if certificate.Environment == "" {
		certificate.Environment = EnvironmentProduction
	}
	if certificate.Environment != EnvironmentProduction && certificate.Environment != EnvironmentStaging {
		return validationError("Let's Encrypt 环境无效")
	}

	certificate.Challenge = strings.ToLower(strings.TrimSpace(certificate.Challenge))
	if certificate.Challenge == "" {
		certificate.Challenge = ChallengeAuto
	}
	switch certificate.Challenge {
	case ChallengeAuto, ChallengeHTTP01, ChallengeTLSALPN01, ChallengeDNS01:
	default:
		return validationError("校验方式无效")
	}
	hasWildcard := false
	for _, domain := range certificate.Domains {
		if strings.HasPrefix(domain, "*.") {
			hasWildcard = true
			break
		}
	}
	if hasWildcard && certificate.Challenge != ChallengeDNS01 {
		return validationError("包含泛域名时必须使用 DNS-01 校验")
	}

	certificate.DNSProvider = strings.ToLower(strings.TrimSpace(certificate.DNSProvider))
	if certificate.DDNSProviderID < 0 {
		return validationError("DDNS 供应商 ID 无效")
	}
	if certificate.Challenge == ChallengeDNS01 {
		if certificate.DDNSProviderID > 0 {
			certificate.DNSProvider = ""
			certificate.DNSConfig = nil
			return nil
		}
		if certificate.DNSProvider == "" {
			return validationError("DNS-01 需要选择 DNS 服务商")
		}
		normalizedConfig := make(map[string]string, len(certificate.DNSConfig))
		for key, value := range certificate.DNSConfig {
			value = strings.TrimSpace(value)
			if value != "" {
				normalizedConfig[strings.TrimSpace(key)] = value
			}
		}
		certificate.DNSConfig = normalizedConfig
		if certificate.DNSProvider == DNSProviderACMEDNS {
			if err := validateACMEDNSConfig(certificate.Domains, certificate.DNSConfig); err != nil {
				return err
			}
		} else if err := validateDNSConfig(certificate.DNSProvider, certificate.DNSConfig); err != nil {
			return err
		}
	} else {
		certificate.DDNSProviderID = 0
		certificate.DNSProvider = ""
		certificate.DNSConfig = nil
	}
	return nil
}

func normalizeCertificateEmail(input string) (string, error) {
	email := strings.TrimSpace(input)
	if email == "" {
		return "", validationError("邮箱不能为空")
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || !strings.Contains(email, "@") {
		return "", validationError("邮箱格式不正确")
	}
	return email, nil
}

func validateCertificateDirectoryName(name string) error {
	if name == "" {
		return validationError("名称不能为空")
	}
	if name == "." || name == ".." || strings.HasSuffix(name, ".") {
		return validationError("证书名称不能为 . 或 ..，也不能以点结尾")
	}
	if len(name) > 255 {
		return validationError("证书名称不能超过 255 字节")
	}
	for _, character := range name {
		if character < 32 || character == 127 || strings.ContainsRune(`<>:"/\|?*`, character) {
			return validationError("证书名称不能包含路径分隔符或 Windows 保留字符")
		}
	}
	if isAllDigits(name) {
		return validationError("证书名称不能全部为数字")
	}
	base := name
	if index := strings.IndexByte(base, '.'); index >= 0 {
		base = base[:index]
	}
	if isWindowsReservedName(base) {
		return validationError("证书名称不能使用 Windows 保留设备名")
	}
	return nil
}

func isAllDigits(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func isWindowsReservedName(name string) bool {
	upper := strings.ToUpper(name)
	switch upper {
	case "CON", "PRN", "AUX", "NUL":
		return true
	}
	if len(upper) == 4 && (strings.HasPrefix(upper, "COM") || strings.HasPrefix(upper, "LPT")) && upper[3] >= '1' && upper[3] <= '9' {
		return true
	}
	return false
}

func normalizeDomains(input []string) ([]string, error) {
	if len(input) == 0 {
		return nil, validationError("至少需要填写一个域名")
	}
	domains := make([]string, 0, len(input))
	seen := make(map[string]struct{}, len(input))
	for _, raw := range input {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		domain, err := normalizeDomain(raw)
		if err != nil {
			return nil, err
		}
		if _, duplicate := seen[domain]; duplicate {
			return nil, validationError(fmt.Sprintf("域名 %s 重复", domain))
		}
		seen[domain] = struct{}{}
		domains = append(domains, domain)
	}
	if len(domains) == 0 {
		return nil, validationError("至少需要填写一个域名")
	}
	if len(domains) > maxDomainsPerCertificate {
		return nil, validationError(fmt.Sprintf("单张证书最多支持 %d 个域名", maxDomainsPerCertificate))
	}
	return domains, nil
}

func normalizeDomain(input string) (string, error) {
	domain := strings.TrimSuffix(strings.TrimSpace(input), ".")
	if domain == "" {
		return "", validationError("域名不能为空")
	}
	if strings.ContainsAny(domain, " /:\\?#@[]") {
		return "", validationError("域名格式不正确")
	}
	if net.ParseIP(domain) != nil {
		return "", validationError("暂不支持为 IP 地址申请 Let's Encrypt 证书")
	}

	wildcard := strings.HasPrefix(domain, "*.")
	suffix := domain
	if wildcard {
		suffix = strings.TrimPrefix(domain, "*.")
		if suffix == "" || strings.Contains(suffix, "*") {
			return "", validationError("泛域名格式不正确")
		}
	} else if strings.Contains(domain, "*") {
		return "", validationError("泛域名只支持 *.example.com 格式")
	}

	ascii, err := idna.Lookup.ToASCII(suffix)
	if err != nil {
		return "", validationError("域名格式不正确")
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	if ascii == "" || !strings.Contains(ascii, ".") {
		return "", validationError("域名格式不正确")
	}
	if wildcard {
		ascii = "*." + ascii
	}
	if len(ascii) > 253 {
		return "", validationError("域名长度不能超过 253 个字符")
	}

	checkDomain := strings.TrimPrefix(ascii, "*.")
	for _, label := range strings.Split(checkDomain, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", validationError("域名标签长度无效")
		}
		if !isASCIIAlphaNumeric(label[0]) || !isASCIIAlphaNumeric(label[len(label)-1]) {
			return "", validationError("域名标签不能以连字符开头或结尾")
		}
		for index := 1; index < len(label)-1; index++ {
			character := label[index]
			if !isASCIIAlphaNumeric(character) && character != '-' {
				return "", validationError("域名包含无效字符")
			}
		}
	}
	return ascii, nil
}

func normalizeDomainName(input string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(input), "."))
}

func isASCIIAlphaNumeric(character byte) bool {
	return character >= 'a' && character <= 'z' || character >= '0' && character <= '9'
}

func assignCertificateIDs(certificates []Certificate) (int, bool, error) {
	seen := make(map[int]struct{}, len(certificates))
	maxID := 0
	changed := false
	for index := range certificates {
		id := certificates[index].ID
		if id < 0 {
			return 0, false, fmt.Errorf("第 %d 张证书的 id 不能为负数", index+1)
		}
		if id > 0 {
			if _, duplicate := seen[id]; duplicate {
				return 0, false, fmt.Errorf("证书 id %d 重复", id)
			}
			seen[id] = struct{}{}
			if id > maxID {
				maxID = id
			}
		}
	}
	for index := range certificates {
		if certificates[index].ID == 0 {
			maxID++
			certificates[index].ID = maxID
			changed = true
		}
	}
	return maxID, changed, nil
}

func copyStringMap(source map[string]string) map[string]string {
	if len(source) == 0 {
		return nil
	}
	target := make(map[string]string, len(source))
	for key, value := range source {
		target[key] = value
	}
	return target
}

func truncateText(text string, limit int) string {
	runes := []rune(strings.TrimSpace(text))
	if len(runes) <= limit {
		return string(runes)
	}
	return string(runes[:limit]) + "…"
}

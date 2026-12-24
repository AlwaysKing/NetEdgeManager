package ddns

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"netedgemanager/internal/dnsprovider"
)

const (
	dynamicPollInterval = 5 * time.Minute
	dynamicInitialDelay = 10 * time.Second
	apiCallTimeout      = 60 * time.Second
)

// Manager 管理 DDNS 供应商、同步域名、解析记录和动态解析任务。
type Manager struct {
	database *sql.DB
	logger   *slog.Logger

	clientFactory func(Provider) (providerClient, error)
	publicIP      func(context.Context, string) (string, error)

	mu             sync.RWMutex
	providers      []Provider
	domains        []Domain
	tasks          map[string]*dynamicTask
	nextProviderID int
	nextDomainID   int
	nextTaskID     int
	started        bool
	closed         bool

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

// NewManager 创建 DDNS 管理器。
func NewManager(database *sql.DB, logger *slog.Logger) (*Manager, error) {
	if database == nil {
		return nil, errors.New("DDNS 数据库未初始化")
	}
	if logger == nil {
		logger = slog.Default()
	}
	if err := ensureDDNSSchema(database); err != nil {
		return nil, err
	}
	providers, err := loadProvidersFromDB(database)
	if err != nil {
		return nil, err
	}
	domains, err := loadDomainsFromDB(database)
	if err != nil {
		return nil, err
	}
	tasks, err := loadDynamicTasksFromDB(database)
	if err != nil {
		return nil, err
	}

	manager := &Manager{
		database:       database,
		logger:         logger,
		providers:      providers,
		domains:        domains,
		tasks:          make(map[string]*dynamicTask, len(tasks)),
		nextProviderID: 1,
		nextDomainID:   1,
		nextTaskID:     1,
		clientFactory:  buildProviderClient,
		publicIP:       detectPublicIP,
	}

	providerIDs := make(map[int]struct{}, len(providers))
	for _, provider := range providers {
		providerIDs[provider.ID] = struct{}{}
		if provider.ID >= manager.nextProviderID {
			manager.nextProviderID = provider.ID + 1
		}
	}
	domainIDs := make(map[int]struct{}, len(domains))
	validDomains := make([]Domain, 0, len(domains))
	for _, domain := range domains {
		if _, ok := providerIDs[domain.ProviderID]; !ok {
			if err := deleteDomainFromDB(database, domain.ID); err != nil {
				return nil, err
			}
			logger.Warn("已清理无对应供应商的 DDNS 域名", "domain_id", domain.ID, "provider_id", domain.ProviderID)
			continue
		}
		validDomains = append(validDomains, domain)
		domainIDs[domain.ID] = struct{}{}
		if domain.ID >= manager.nextDomainID {
			manager.nextDomainID = domain.ID + 1
		}
	}
	manager.domains = validDomains

	for _, task := range tasks {
		if _, ok := domainIDs[task.DomainID]; !ok {
			if err := deleteDynamicTaskFromDB(database, task.ID); err != nil {
				return nil, err
			}
			logger.Warn("已清理无对应域名的 DDNS 动态解析任务", "task_id", task.ID, "domain_id", task.DomainID)
			continue
		}
		copied := task
		manager.tasks[taskKey(task.DomainID, task.RecordID)] = &copied
		if task.ID >= manager.nextTaskID {
			manager.nextTaskID = task.ID + 1
		}
	}
	return manager, nil
}

// ProviderTypes 返回 DDNS 支持的服务商定义。
func (manager *Manager) ProviderTypes() []dnsprovider.Option {
	return dnsprovider.DDNSOptions()
}

// CertificateDNSProvider 返回供证书模块引用的供应商名称、类型和凭据副本。
func (manager *Manager) CertificateDNSProvider(id int) (string, string, map[string]string, bool) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	provider, ok := manager.providerLocked(id)
	if !ok {
		return "", "", nil, false
	}
	return provider.Name, provider.Type, copyStringMap(provider.Config), true
}

// Start 启动动态解析后台轮询。
func (manager *Manager) Start() error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("DDNS 管理器已关闭")
	}
	if manager.started {
		return nil
	}
	manager.started = true
	manager.ctx, manager.cancel = context.WithCancel(context.Background())
	ctx := manager.ctx
	manager.wg.Add(1)
	go manager.run(ctx)
	return nil
}

// Close 停止动态解析后台轮询。
func (manager *Manager) Close(ctx context.Context) error {
	manager.mu.Lock()
	if manager.closed {
		manager.mu.Unlock()
		return nil
	}
	manager.closed = true
	cancel := manager.cancel
	manager.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		manager.wg.Wait()
		close(done)
	}()
	if ctx.Err() != nil {
		<-done
		return nil
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ListProviders 返回供应商及其同步到的域名。
func (manager *Manager) ListProviders() []ProviderView {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	views := make([]ProviderView, 0, len(manager.providers))
	for _, provider := range manager.providers {
		views = append(views, manager.providerViewLocked(provider))
	}
	return views
}

// CreateProvider 创建独立的 DDNS 供应商凭据。
func (manager *Manager) CreateProvider(input ProviderInput) (ProviderView, error) {
	providerType, config, err := normalizeProviderInput(input.Name, input.Type, input.Config)
	if err != nil {
		return ProviderView{}, err
	}
	option, _ := dnsprovider.FindDDNS(providerType)
	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = option.Name
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return ProviderView{}, errors.New("DDNS 管理器已关闭")
	}
	now := time.Now()
	provider := Provider{
		ID:        manager.nextProviderID,
		Name:      name,
		Type:      providerType,
		Config:    config,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := saveProviderToDB(manager.database, provider); err != nil {
		return ProviderView{}, err
	}
	manager.nextProviderID++
	manager.providers = append(manager.providers, provider)
	return manager.providerViewLocked(provider), nil
}

// UpdateProvider 修改 DDNS 供应商。
func (manager *Manager) UpdateProvider(id int, patch ProviderPatch) (ProviderView, error) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return ProviderView{}, errors.New("DDNS 管理器已关闭")
	}
	index := manager.providerIndexLocked(id)
	if index < 0 {
		return ProviderView{}, ErrProviderNotFound
	}
	provider := manager.providers[index]
	providerType := provider.Type
	if patch.Type != nil {
		normalizedType := strings.ToLower(strings.TrimSpace(*patch.Type))
		if _, ok := dnsprovider.FindDDNS(normalizedType); !ok {
			return ProviderView{}, validationError("请选择有效的 DNS 服务商")
		}
		providerType = normalizedType
	}
	config := copyStringMap(provider.Config)
	if patch.Config != nil {
		normalizedConfig := normalizeProviderConfig(patch.Config)
		if err := dnsprovider.ValidateDDNS(providerType, normalizedConfig); err != nil {
			return ProviderView{}, validationError(err.Error())
		}
		config = normalizedConfig
	} else if providerType != provider.Type {
		return ProviderView{}, validationError("更换服务商类型时请重新填写凭据")
	}

	name := provider.Name
	if patch.Name != nil {
		name = strings.TrimSpace(*patch.Name)
	}
	if len([]rune(name)) > 80 {
		return ProviderView{}, validationError("供应商名称不能超过 80 个字符")
	}
	if name == "" {
		option, _ := dnsprovider.FindDDNS(providerType)
		name = option.Name
	}
	provider.Name = name
	provider.Type = providerType
	provider.Config = config
	provider.UpdatedAt = time.Now()
	if err := saveProviderToDB(manager.database, provider); err != nil {
		return ProviderView{}, err
	}
	manager.providers[index] = provider
	return manager.providerViewLocked(provider), nil
}

// DeleteProvider 删除供应商及其本地域名和动态解析配置，不会修改服务商侧记录。
func (manager *Manager) DeleteProvider(id int) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return errors.New("DDNS 管理器已关闭")
	}
	index := manager.providerIndexLocked(id)
	if index < 0 {
		return ErrProviderNotFound
	}
	remainingDomains := make([]Domain, 0, len(manager.domains))
	for _, domain := range manager.domains {
		if domain.ProviderID == id {
			if err := manager.deleteDomainTasksLocked(domain.ID); err != nil {
				return err
			}
			if err := deleteDomainFromDB(manager.database, domain.ID); err != nil {
				return err
			}
			continue
		}
		remainingDomains = append(remainingDomains, domain)
	}
	if err := deleteProviderFromDB(manager.database, id); err != nil {
		return err
	}
	manager.domains = remainingDomains
	manager.providers = append(manager.providers[:index], manager.providers[index+1:]...)
	return nil
}

// SyncDomains 从供应商同步托管的域名列表。
func (manager *Manager) SyncDomains(providerID int) (ProviderView, error) {
	manager.mu.RLock()
	provider, ok := manager.providerLocked(providerID)
	manager.mu.RUnlock()
	if !ok {
		return ProviderView{}, ErrProviderNotFound
	}
	client, err := manager.clientFactory(provider)
	if err != nil {
		return ProviderView{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	zones, err := client.ListZones(ctx)
	if err != nil {
		return ProviderView{}, err
	}

	manager.mu.Lock()
	defer manager.mu.Unlock()
	if manager.closed {
		return ProviderView{}, errors.New("DDNS 管理器已关闭")
	}
	if manager.providerIndexLocked(providerID) < 0 {
		return ProviderView{}, ErrProviderNotFound
	}

	existing := make(map[string]Domain)
	for _, domain := range manager.domains {
		if domain.ProviderID == providerID {
			existing[domain.ZoneID] = domain
		}
	}
	seen := make(map[string]struct{}, len(zones))
	now := time.Now()
	remaining := make([]Domain, 0, len(manager.domains)+len(zones))
	for _, domain := range manager.domains {
		if domain.ProviderID != providerID {
			remaining = append(remaining, domain)
		}
	}
	for _, zone := range zones {
		if strings.TrimSpace(zone.ID) == "" || strings.TrimSpace(zone.Name) == "" {
			continue
		}
		if _, duplicate := seen[zone.ID]; duplicate {
			continue
		}
		seen[zone.ID] = struct{}{}
		if current, ok := existing[zone.ID]; ok {
			if current.Name != zone.Name {
				current.Name = zone.Name
				current.UpdatedAt = now
				if err := saveDomainToDB(manager.database, current); err != nil {
					return ProviderView{}, err
				}
			}
			remaining = append(remaining, current)
			continue
		}
		domain := Domain{
			ID:         manager.nextDomainID,
			ProviderID: providerID,
			ZoneID:     zone.ID,
			Name:       zone.Name,
			CreatedAt:  now,
			UpdatedAt:  now,
		}
		if err := saveDomainToDB(manager.database, domain); err != nil {
			return ProviderView{}, err
		}
		manager.nextDomainID++
		remaining = append(remaining, domain)
	}
	for zoneID, domain := range existing {
		if _, ok := seen[zoneID]; ok {
			continue
		}
		if err := manager.deleteDomainTasksLocked(domain.ID); err != nil {
			return ProviderView{}, err
		}
		if err := deleteDomainFromDB(manager.database, domain.ID); err != nil {
			return ProviderView{}, err
		}
	}
	manager.domains = remaining
	current, ok := manager.providerLocked(providerID)
	if !ok {
		return ProviderView{}, ErrProviderNotFound
	}
	return manager.providerViewLocked(current), nil
}

// ListRecords 实时读取域名下的解析记录，并合并本地动态解析状态。
func (manager *Manager) ListRecords(domainID int) ([]Record, error) {
	domain, provider, err := manager.domainContext(domainID)
	if err != nil {
		return nil, err
	}
	client, err := manager.clientFactory(provider)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	records, err := client.ListRecords(ctx, Zone{ID: domain.ZoneID, Name: domain.Name})
	if err != nil {
		return nil, err
	}

	manager.mu.RLock()
	result := make([]Record, 0, len(records))
	for _, record := range records {
		converted := Record{
			ID:       record.ID,
			DomainID: domain.ID,
			Name:     record.Name,
			Type:     record.Type,
			Value:    record.Value,
			TTL:      record.TTL,
			Priority: record.Priority,
			Weight:   record.Weight,
			Port:     record.Port,
			Flags:    record.Flags,
			Tag:      record.Tag,
		}
		if task, ok := manager.tasks[taskKey(domain.ID, record.ID)]; ok {
			converted.Dynamic = true
			converted.DynamicState = dynamicStateFromTask(task)
		}
		result = append(result, converted)
	}
	manager.mu.RUnlock()

	sort.SliceStable(result, func(left, right int) bool {
		if result[left].Name != result[right].Name {
			return result[left].Name < result[right].Name
		}
		if result[left].Type != result[right].Type {
			return result[left].Type < result[right].Type
		}
		return result[left].Value < result[right].Value
	})
	return result, nil
}

// CreateRecord 在域名下创建解析记录。
func (manager *Manager) CreateRecord(domainID int, input RecordInput) (Record, error) {
	domain, provider, err := manager.domainContext(domainID)
	if err != nil {
		return Record{}, err
	}
	normalized, err := normalizeRecordInput(domain.Name, input)
	if err != nil {
		return Record{}, err
	}
	if normalized.Dynamic && normalized.Value == "" {
		ip, err := manager.detectIPForRecord(normalized.Type)
		if err != nil {
			return Record{}, err
		}
		normalized.Value = ip
	}
	client, err := manager.clientFactory(provider)
	if err != nil {
		return Record{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	created, err := client.CreateRecord(ctx, Zone{ID: domain.ZoneID, Name: domain.Name}, normalized)
	if err != nil {
		return Record{}, err
	}
	record := Record{
		ID:       created.ID,
		DomainID: domain.ID,
		Name:     normalized.Name,
		Type:     normalized.Type,
		Value:    normalized.Value,
		TTL:      normalized.TTL,
		Priority: normalized.Priority,
		Weight:   normalized.Weight,
		Port:     normalized.Port,
		Flags:    normalized.Flags,
		Tag:      normalized.Tag,
	}
	if normalized.Dynamic {
		now := time.Now()
		task := dynamicTask{
			ProviderID:    provider.ID,
			DomainID:      domain.ID,
			RecordID:      created.ID,
			RecordName:    normalized.Name,
			RecordType:    normalized.Type,
			TTL:           normalized.TTL,
			LastIP:        normalized.Value,
			LastSyncedAt:  &now,
			LastCheckedAt: &now,
			UpdatedAt:     now,
		}
		if err := manager.upsertTask(&task); err != nil {
			return Record{}, err
		}
		record.Dynamic = true
		record.DynamicState = dynamicStateFromTask(&task)
	}
	return record, nil
}

// UpdateRecord 更新解析记录。
func (manager *Manager) UpdateRecord(domainID int, recordID string, input RecordInput) (Record, error) {
	domain, provider, err := manager.domainContext(domainID)
	if err != nil {
		return Record{}, err
	}
	normalized, err := normalizeRecordInput(domain.Name, input)
	if err != nil {
		return Record{}, err
	}
	if normalized.Dynamic && normalized.Value == "" {
		ip, err := manager.detectIPForRecord(normalized.Type)
		if err != nil {
			return Record{}, err
		}
		normalized.Value = ip
	}
	client, err := manager.clientFactory(provider)
	if err != nil {
		return Record{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	updated, err := client.UpdateRecord(ctx, Zone{ID: domain.ZoneID, Name: domain.Name}, recordID, normalized)
	if err != nil {
		return Record{}, err
	}
	newRecordID := recordID
	if updated.ID != "" {
		newRecordID = updated.ID
	}
	record := Record{
		ID:       newRecordID,
		DomainID: domain.ID,
		Name:     normalized.Name,
		Type:     normalized.Type,
		Value:    normalized.Value,
		TTL:      normalized.TTL,
		Priority: normalized.Priority,
		Weight:   normalized.Weight,
		Port:     normalized.Port,
		Flags:    normalized.Flags,
		Tag:      normalized.Tag,
	}
	if normalized.Dynamic {
		now := time.Now()
		manager.mu.Lock()
		oldKey := taskKey(domain.ID, recordID)
		newKey := taskKey(domain.ID, newRecordID)
		task, ok := manager.tasks[oldKey]
		if !ok {
			task = &dynamicTask{
				ID:         manager.nextTaskID,
				ProviderID: provider.ID,
				DomainID:   domain.ID,
				RecordID:   newRecordID,
			}
			manager.nextTaskID++
		}
		if newRecordID != recordID {
			delete(manager.tasks, oldKey)
		}
		task.RecordID = newRecordID
		task.ProviderID = provider.ID
		task.RecordName = normalized.Name
		task.RecordType = normalized.Type
		task.TTL = normalized.TTL
		task.LastCheckedAt = &now
		if normalized.Value != "" && task.LastIP != normalized.Value {
			task.LastIP = normalized.Value
			task.LastSyncedAt = &now
		}
		task.LastError = ""
		task.UpdatedAt = now
		if err := saveDynamicTaskToDB(manager.database, *task); err != nil {
			manager.mu.Unlock()
			return Record{}, err
		}
		manager.tasks[newKey] = task
		record.Dynamic = true
		record.DynamicState = dynamicStateFromTask(task)
		manager.mu.Unlock()
	} else if err := manager.deleteTask(domain.ID, recordID); err != nil {
		return Record{}, err
	}
	return record, nil
}

// DeleteRecord 删除解析记录及其动态解析配置。
func (manager *Manager) DeleteRecord(domainID int, recordID string) error {
	domain, provider, err := manager.domainContext(domainID)
	if err != nil {
		return err
	}
	client, err := manager.clientFactory(provider)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	if err := client.DeleteRecord(ctx, Zone{ID: domain.ZoneID, Name: domain.Name}, recordID); err != nil {
		return err
	}
	return manager.deleteTask(domain.ID, recordID)
}

// SyncRecord 立即把动态解析记录更新为当前公网 IP。
func (manager *Manager) SyncRecord(domainID int, recordID string) (Record, error) {
	domain, provider, err := manager.domainContext(domainID)
	if err != nil {
		return Record{}, err
	}
	manager.mu.RLock()
	task, ok := manager.tasks[taskKey(domain.ID, recordID)]
	if !ok {
		manager.mu.RUnlock()
		return Record{}, validationError("该记录未启用动态解析")
	}
	copied := *task
	manager.mu.RUnlock()

	ip, err := manager.detectIPForRecord(copied.RecordType)
	if err != nil {
		manager.setTaskError(copied.ID, err.Error())
		return Record{}, err
	}
	client, err := manager.clientFactory(provider)
	if err != nil {
		manager.setTaskError(copied.ID, err.Error())
		return Record{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	input := RecordInput{
		Name:    copied.RecordName,
		Type:    copied.RecordType,
		Value:   ip,
		TTL:     copied.TTL,
		Dynamic: true,
	}
	if _, err := client.UpdateRecord(ctx, Zone{ID: domain.ZoneID, Name: domain.Name}, copied.RecordID, input); err != nil {
		manager.setTaskError(copied.ID, err.Error())
		return Record{}, err
	}
	now := time.Now()
	manager.mu.Lock()
	if current, ok := manager.tasks[taskKey(domain.ID, recordID)]; ok {
		current.LastIP = ip
		current.LastSyncedAt = &now
		current.LastCheckedAt = &now
		current.LastError = ""
		current.UpdatedAt = now
		if err := saveDynamicTaskToDB(manager.database, *current); err != nil {
			manager.mu.Unlock()
			return Record{}, err
		}
		copied = *current
	}
	manager.mu.Unlock()
	return Record{
		ID:           recordID,
		DomainID:     domain.ID,
		Name:         copied.RecordName,
		Type:         copied.RecordType,
		Value:        ip,
		TTL:          copied.TTL,
		Dynamic:      true,
		DynamicState: dynamicStateFromTask(&copied),
	}, nil
}

// PublicIP 返回当前探测到的公网 IPv4/IPv6 地址。
func (manager *Manager) PublicIP(ctx context.Context) PublicIP {
	var ipv4 string
	var ipv6 string
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if ip, err := manager.publicIP(ctx, "ipv4"); err == nil {
			ipv4 = ip
		}
	}()
	go func() {
		defer wg.Done()
		if ip, err := manager.publicIP(ctx, "ipv6"); err == nil {
			ipv6 = ip
		}
	}()
	wg.Wait()
	return PublicIP{IPv4: ipv4, IPv6: ipv6}
}

func (manager *Manager) run(ctx context.Context) {
	defer manager.wg.Done()
	timer := time.NewTimer(dynamicInitialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			manager.syncDynamicRecords(ctx)
			timer.Reset(dynamicPollInterval)
		}
	}
}

func (manager *Manager) syncDynamicRecords(ctx context.Context) {
	manager.mu.RLock()
	if len(manager.tasks) == 0 {
		manager.mu.RUnlock()
		return
	}
	tasks := make([]dynamicTask, 0, len(manager.tasks))
	needIPv4 := false
	needIPv6 := false
	for _, task := range manager.tasks {
		tasks = append(tasks, *task)
		if task.RecordType == RecordTypeAAAA {
			needIPv6 = true
		} else {
			needIPv4 = true
		}
	}
	domains := make(map[int]Domain, len(manager.domains))
	for _, domain := range manager.domains {
		domains[domain.ID] = domain
	}
	providers := make(map[int]Provider, len(manager.providers))
	for _, provider := range manager.providers {
		providers[provider.ID] = provider
	}
	manager.mu.RUnlock()

	sort.Slice(tasks, func(left, right int) bool {
		return tasks[left].ID < tasks[right].ID
	})
	ips := make(map[string]string)
	if needIPv4 {
		if ip, err := manager.publicIP(ctx, "ipv4"); err == nil {
			ips[RecordTypeA] = ip
		} else {
			manager.logger.Warn("探测公网 IPv4 失败", "error", err)
		}
	}
	if needIPv6 {
		if ip, err := manager.publicIP(ctx, "ipv6"); err == nil {
			ips[RecordTypeAAAA] = ip
		} else {
			manager.logger.Warn("探测公网 IPv6 失败", "error", err)
		}
	}

	clients := make(map[int]providerClient)
	for _, task := range tasks {
		if ctx.Err() != nil {
			return
		}
		ip := ips[task.RecordType]
		if ip == "" {
			manager.setTaskError(task.ID, "获取公网 IP 失败")
			continue
		}
		if task.LastIP == ip && task.LastError == "" {
			manager.markTaskChecked(task.ID)
			continue
		}
		domain, ok := domains[task.DomainID]
		if !ok {
			manager.setTaskError(task.ID, "域名不存在")
			continue
		}
		provider, ok := providers[task.ProviderID]
		if !ok {
			manager.setTaskError(task.ID, "供应商不存在")
			continue
		}
		client, ok := clients[provider.ID]
		if !ok {
			var err error
			client, err = manager.clientFactory(provider)
			if err != nil {
				manager.setTaskError(task.ID, err.Error())
				continue
			}
			clients[provider.ID] = client
		}
		callCtx, cancel := context.WithTimeout(ctx, apiCallTimeout)
		input := RecordInput{
			Name:    task.RecordName,
			Type:    task.RecordType,
			Value:   ip,
			TTL:     task.TTL,
			Dynamic: true,
		}
		_, err := client.UpdateRecord(callCtx, Zone{ID: domain.ZoneID, Name: domain.Name}, task.RecordID, input)
		cancel()
		if err != nil {
			manager.setTaskError(task.ID, err.Error())
			manager.logger.Warn("更新 DDNS 动态解析失败", "domain", domain.Name, "record", task.RecordName, "error", err)
			continue
		}
		now := time.Now()
		manager.mu.Lock()
		if current, ok := manager.tasks[taskKey(task.DomainID, task.RecordID)]; ok {
			current.LastIP = ip
			current.LastSyncedAt = &now
			current.LastCheckedAt = &now
			current.LastError = ""
			current.UpdatedAt = now
			if err := saveDynamicTaskToDB(manager.database, *current); err != nil {
				manager.logger.Error("保存 DDNS 动态解析状态失败", "error", err)
			}
		}
		manager.mu.Unlock()
	}
}

func (manager *Manager) markTaskChecked(taskID int) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for _, task := range manager.tasks {
		if task.ID != taskID {
			continue
		}
		now := time.Now()
		task.LastCheckedAt = &now
		task.UpdatedAt = now
		if err := saveDynamicTaskToDB(manager.database, *task); err != nil {
			manager.logger.Error("保存 DDNS 动态解析检测状态失败", "error", err)
		}
		return
	}
}

func (manager *Manager) setTaskError(taskID int, message string) {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	for _, task := range manager.tasks {
		if task.ID != taskID {
			continue
		}
		now := time.Now()
		task.LastCheckedAt = &now
		task.LastError = message
		task.UpdatedAt = now
		if err := saveDynamicTaskToDB(manager.database, *task); err != nil {
			manager.logger.Error("保存 DDNS 动态解析错误状态失败", "error", err)
		}
		return
	}
}

func (manager *Manager) upsertTask(task *dynamicTask) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	if task.ID == 0 {
		task.ID = manager.nextTaskID
		manager.nextTaskID++
	}
	if err := saveDynamicTaskToDB(manager.database, *task); err != nil {
		return err
	}
	if manager.nextTaskID <= task.ID {
		manager.nextTaskID = task.ID + 1
	}
	copied := *task
	manager.tasks[taskKey(task.DomainID, task.RecordID)] = &copied
	return nil
}

func (manager *Manager) deleteTask(domainID int, recordID string) error {
	manager.mu.Lock()
	defer manager.mu.Unlock()
	key := taskKey(domainID, recordID)
	task, ok := manager.tasks[key]
	if !ok {
		return nil
	}
	if err := deleteDynamicTaskFromDB(manager.database, task.ID); err != nil {
		return err
	}
	delete(manager.tasks, key)
	return nil
}

func (manager *Manager) deleteDomainTasksLocked(domainID int) error {
	for key, task := range manager.tasks {
		if task.DomainID != domainID {
			continue
		}
		if err := deleteDynamicTaskFromDB(manager.database, task.ID); err != nil {
			return err
		}
		delete(manager.tasks, key)
	}
	return nil
}

func (manager *Manager) domainContext(domainID int) (Domain, Provider, error) {
	manager.mu.RLock()
	defer manager.mu.RUnlock()
	domain, ok := manager.domainLocked(domainID)
	if !ok {
		return Domain{}, Provider{}, ErrDomainNotFound
	}
	provider, ok := manager.providerLocked(domain.ProviderID)
	if !ok {
		return Domain{}, Provider{}, ErrProviderNotFound
	}
	return domain, provider, nil
}

func (manager *Manager) detectIPForRecord(recordType string) (string, error) {
	network := "ipv4"
	if recordType == RecordTypeAAAA {
		network = "ipv6"
	}
	ctx, cancel := context.WithTimeout(context.Background(), apiCallTimeout)
	defer cancel()
	ip, err := manager.publicIP(ctx, network)
	if err != nil {
		return "", fmt.Errorf("获取公网 IP 失败: %w", err)
	}
	return ip, nil
}

func (manager *Manager) providerViewLocked(provider Provider) ProviderView {
	view := ProviderView{
		ID:         provider.ID,
		Name:       provider.Name,
		Type:       provider.Type,
		Configured: len(provider.Config) > 0,
		Domains:    make([]Domain, 0),
		CreatedAt:  provider.CreatedAt,
		UpdatedAt:  provider.UpdatedAt,
	}
	if option, ok := dnsprovider.FindDDNS(provider.Type); ok {
		view.TypeName = option.Name
	} else {
		view.TypeName = provider.Type
	}
	for _, domain := range manager.domains {
		if domain.ProviderID == provider.ID {
			view.Domains = append(view.Domains, domain)
		}
	}
	sort.SliceStable(view.Domains, func(left, right int) bool {
		return view.Domains[left].Name < view.Domains[right].Name
	})
	return view
}

func (manager *Manager) providerIndexLocked(id int) int {
	for index, provider := range manager.providers {
		if provider.ID == id {
			return index
		}
	}
	return -1
}

func (manager *Manager) providerLocked(id int) (Provider, bool) {
	index := manager.providerIndexLocked(id)
	if index < 0 {
		return Provider{}, false
	}
	return manager.providers[index], true
}

func (manager *Manager) domainLocked(id int) (Domain, bool) {
	for _, domain := range manager.domains {
		if domain.ID == id {
			return domain, true
		}
	}
	return Domain{}, false
}

func normalizeProviderInput(name, providerType string, config map[string]string) (string, map[string]string, error) {
	providerType = strings.ToLower(strings.TrimSpace(providerType))
	if _, ok := dnsprovider.FindDDNS(providerType); !ok {
		return "", nil, validationError("请选择有效的 DNS 服务商")
	}
	if len([]rune(strings.TrimSpace(name))) > 80 {
		return "", nil, validationError("供应商名称不能超过 80 个字符")
	}
	normalizedConfig := normalizeProviderConfig(config)
	if err := dnsprovider.ValidateDDNS(providerType, normalizedConfig); err != nil {
		return "", nil, validationError(err.Error())
	}
	return providerType, normalizedConfig, nil
}

func normalizeProviderConfig(config map[string]string) map[string]string {
	normalized := make(map[string]string, len(config))
	for key, value := range config {
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if key == "" || value == "" {
			continue
		}
		normalized[key] = value
	}
	return normalized
}

func copyStringMap(source map[string]string) map[string]string {
	if len(source) == 0 {
		return nil
	}
	result := make(map[string]string, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

func dynamicStateFromTask(task *dynamicTask) *DynamicState {
	if task == nil {
		return nil
	}
	return &DynamicState{
		LastIP:        task.LastIP,
		LastSyncedAt:  task.LastSyncedAt,
		LastCheckedAt: task.LastCheckedAt,
		LastError:     task.LastError,
	}
}

package admin

import (
	"fmt"
	"sort"
	"strings"

	"netedgemanager/internal/ddns"
	"netedgemanager/internal/reverseproxy"
)

type managedDDNSDomain struct {
	ID   int
	Name string
}

type ddnsRecordCacheEntry struct {
	records []ddns.Record
	err     error
}

func normalizeDNSSyncHost(host string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
}

func (server *Server) reconcileReverseProxyDDNSSync() []string {
	if server.proxyManager == nil || server.ddnsManager == nil || server.database == nil {
		return nil
	}
	database := server.database.SQLDB()
	if database == nil {
		return nil
	}
	bindings, err := reverseproxy.LoadDNSSyncBindings(database)
	if err != nil {
		return []string{err.Error()}
	}
	managedDomains := server.managedDDNSDomains()
	domainByID := make(map[int]managedDDNSDomain, len(managedDomains))
	for _, domain := range managedDomains {
		if _, exists := domainByID[domain.ID]; !exists {
			domainByID[domain.ID] = domain
		}
	}
	desiredHosts, warnings := server.desiredReverseProxyDNSSyncHosts()
	if len(warnings) > 0 {
		for _, warning := range warnings {
			if server.logger != nil {
				server.logger.Warn("读取反向代理 DNS 同步规则失败", "message", warning)
			}
		}
		return warnings
	}
	seenWarnings := make(map[string]struct{}, len(warnings))
	appendWarning := func(message string) {
		if message == "" {
			return
		}
		if _, exists := seenWarnings[message]; exists {
			return
		}
		seenWarnings[message] = struct{}{}
		warnings = append(warnings, message)
		if server.logger != nil {
			server.logger.Warn("反向代理 DNS 同步异常", "message", message)
		}
	}
	recordCache := make(map[int]ddnsRecordCacheEntry)
	loadRecords := func(domainID int) ([]ddns.Record, error) {
		if entry, exists := recordCache[domainID]; exists {
			return entry.records, entry.err
		}
		records, err := server.ddnsManager.ListRecords(domainID)
		recordCache[domainID] = ddnsRecordCacheEntry{records: records, err: err}
		return records, err
	}
	deleteBinding := func(host string) {
		if err := reverseproxy.DeleteDNSSyncBinding(database, host); err != nil {
			appendWarning(err.Error())
			return
		}
		delete(bindings, host)
	}
	deleteOwnedRecord := func(host string, binding reverseproxy.DNSSyncBinding) {
		domain, exists := domainByID[binding.DomainID]
		if !exists {
			deleteBinding(host)
			return
		}
		records, err := loadRecords(binding.DomainID)
		if err != nil {
			appendWarning(fmt.Sprintf("读取 DDNS 域名 %s 记录失败：%v", domain.Name, err))
			return
		}
		record, found := findDDNSRecordByID(records, binding.RecordID)
		if !found || record.Type != ddns.RecordTypeA || ddnsRecordHost(domain.Name, record.Name) != host {
			deleteBinding(host)
			return
		}
		if err := server.ddnsManager.DeleteRecord(binding.DomainID, binding.RecordID); err != nil {
			appendWarning(fmt.Sprintf("删除 DDNS 记录 %s 失败：%v", host, err))
			return
		}
		delete(recordCache, binding.DomainID)
		deleteBinding(host)
	}

	for host, binding := range bindings {
		if _, wanted := desiredHosts[host]; !wanted {
			deleteOwnedRecord(host, binding)
		}
	}
	hosts := make([]string, 0, len(desiredHosts))
	for host := range desiredHosts {
		hosts = append(hosts, host)
	}
	sort.Strings(hosts)
	for _, host := range hosts {
		domain, managed := findManagedDDNSDomain(host, managedDomains)
		if !managed {
			if binding, exists := bindings[host]; exists {
				deleteOwnedRecord(host, binding)
			}
			continue
		}
		if binding, exists := bindings[host]; exists {
			if binding.DomainID == domain.ID {
				records, err := loadRecords(domain.ID)
				if err != nil {
					appendWarning(fmt.Sprintf("读取 DDNS 域名 %s 记录失败：%v", domain.Name, err))
					continue
				}
				record, found := findDDNSRecordByID(records, binding.RecordID)
				if found && record.Type == ddns.RecordTypeA && ddnsRecordHost(domain.Name, record.Name) == host {
					continue
				}
			}
			deleteOwnedRecord(host, binding)
			if _, stillBound := bindings[host]; stillBound {
				continue
			}
		}
		records, err := loadRecords(domain.ID)
		if err != nil {
			appendWarning(fmt.Sprintf("读取 DDNS 域名 %s 记录失败：%v", domain.Name, err))
			continue
		}
		conflictType := ""
		for _, record := range records {
			if ddnsRecordHost(domain.Name, record.Name) != host {
				continue
			}
			if record.Type == ddns.RecordTypeA {
				conflictType = ddns.RecordTypeA
				break
			}
			if record.Type == ddns.RecordTypeCNAME {
				conflictType = ddns.RecordTypeCNAME
				break
			}
		}
		if conflictType == ddns.RecordTypeCNAME {
			appendWarning(fmt.Sprintf("%s 已存在 CNAME 记录，未自动创建 A 记录", host))
			continue
		}
		if conflictType == ddns.RecordTypeA {
			continue
		}
		record, err := server.ddnsManager.CreateRecord(domain.ID, ddns.RecordInput{Name: host, Type: ddns.RecordTypeA, TTL: 600, Dynamic: true})
		if err != nil {
			appendWarning(fmt.Sprintf("创建 DDNS 记录 %s 失败：%v", host, err))
			continue
		}
		binding := reverseproxy.DNSSyncBinding{Host: host, DomainID: domain.ID, RecordID: record.ID}
		if err := reverseproxy.SaveDNSSyncBinding(database, binding); err != nil {
			appendWarning(err.Error())
			if rollbackErr := server.ddnsManager.DeleteRecord(domain.ID, record.ID); rollbackErr != nil {
				appendWarning(fmt.Sprintf("回滚 DDNS 记录 %s 失败：%v", host, rollbackErr))
			}
			continue
		}
		bindings[host] = binding
		delete(recordCache, domain.ID)
	}
	return warnings
}

func (server *Server) desiredReverseProxyDNSSyncHosts() (map[string]struct{}, []string) {
	desired := make(map[string]struct{})
	warnings := make([]string, 0)
	for _, site := range server.proxyManager.List() {
		rules, err := server.proxyManager.ListRules(site.ID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("读取反向代理站点 %s 的子域名规则失败：%v", site.Name, err))
			continue
		}
		for _, rule := range rules {
			if !rule.DNSSync {
				continue
			}
			for _, host := range rule.EffectiveHosts() {
				normalized := normalizeDNSSyncHost(host)
				if normalized != "" {
					desired[normalized] = struct{}{}
				}
			}
		}
	}
	return desired, warnings
}

func (server *Server) managedDDNSDomains() []managedDDNSDomain {
	domains := make([]managedDDNSDomain, 0)
	for _, provider := range server.ddnsManager.ListProviders() {
		for _, domain := range provider.Domains {
			name := normalizeDNSSyncHost(domain.Name)
			if name == "" {
				continue
			}
			domains = append(domains, managedDDNSDomain{ID: domain.ID, Name: name})
		}
	}
	sort.SliceStable(domains, func(left, right int) bool {
		if len(domains[left].Name) != len(domains[right].Name) {
			return len(domains[left].Name) > len(domains[right].Name)
		}
		return domains[left].ID < domains[right].ID
	})
	return domains
}

func findManagedDDNSDomain(host string, domains []managedDDNSDomain) (managedDDNSDomain, bool) {
	base := strings.TrimPrefix(host, "*.")
	for _, domain := range domains {
		if base == domain.Name || strings.HasSuffix(base, "."+domain.Name) {
			return domain, true
		}
	}
	return managedDDNSDomain{}, false
}

func ddnsRecordHost(domain string, recordName string) string {
	domain = normalizeDNSSyncHost(domain)
	recordName = normalizeDNSSyncHost(recordName)
	if recordName == "" || recordName == "@" || recordName == domain || strings.HasSuffix(recordName, "."+domain) {
		if recordName == "" || recordName == "@" || recordName == domain {
			return domain
		}
		return recordName
	}
	return recordName + "." + domain
}

func findDDNSRecordByID(records []ddns.Record, recordID string) (ddns.Record, bool) {
	for _, record := range records {
		if record.ID == recordID {
			return record, true
		}
	}
	return ddns.Record{}, false
}

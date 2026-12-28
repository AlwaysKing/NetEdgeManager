package reverseproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"netedgemanager/internal/forward"
)

const (
	protocolSniffTimeout = 5 * time.Second
)

const defaultNotFoundPageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>404 Not Found</title>
  <style>
    html,body{height:100%;margin:0}
    body{display:grid;place-items:center;background:#f8fafc;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
    main{padding:32px;text-align:center}
    h1{margin:0;font-size:72px;line-height:1;color:#2563eb}
    p{margin:14px 0 0;color:#64748b;font-size:16px}
  </style>
</head>
<body>
  <main>
    <h1>404</h1>
    <p>页面不存在</p>
  </main>
</body>
</html>`

const defaultForbiddenPageHTML = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>403 Forbidden</title>
  <style>
    html,body{height:100%;margin:0}
    body{display:grid;place-items:center;background:#f8fafc;color:#0f172a;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
    main{padding:32px;text-align:center}
    h1{margin:0;font-size:72px;line-height:1;color:#be123c}
    p{margin:14px 0 0;color:#64748b;font-size:16px}
  </style>
</head>
<body>
  <main>
    <h1>403</h1>
    <p>访问被拒绝</p>
  </main>
</body>
</html>`

type portRouteConfig struct {
	port        int
	httpRoutes  *siteRouteTable
	httpsRoutes *siteRouteTable
}

func (config *portRouteConfig) hasHTTP() bool {
	return config != nil && config.httpRoutes != nil
}

func (config *portRouteConfig) hasHTTPS() bool {
	return config != nil && config.httpsRoutes != nil
}

type portRuntime struct {
	port          int
	manager       *Manager
	certProvider  CertificateProvider
	base          net.Listener
	httpListener  *connectionListener
	httpsListener *connectionListener
	httpServer    *http.Server
	httpsServer   *http.Server
	config        atomic.Pointer[portRouteConfig]
	stopBaseOnce  sync.Once
	acceptWG      sync.WaitGroup
	serveWG       sync.WaitGroup
}

type connectionListener struct {
	addr    net.Addr
	mu      sync.Mutex
	cond    *sync.Cond
	pending []net.Conn
	closed  bool
}

func newConnectionListener(addr net.Addr) *connectionListener {
	listener := &connectionListener{addr: addr}
	listener.cond = sync.NewCond(&listener.mu)
	return listener
}

func (listener *connectionListener) Accept() (net.Conn, error) {
	listener.mu.Lock()
	defer listener.mu.Unlock()
	for len(listener.pending) == 0 && !listener.closed {
		listener.cond.Wait()
	}
	if listener.closed {
		return nil, net.ErrClosed
	}
	connection := listener.pending[0]
	copy(listener.pending, listener.pending[1:])
	listener.pending[len(listener.pending)-1] = nil
	listener.pending = listener.pending[:len(listener.pending)-1]
	return connection, nil
}

func (listener *connectionListener) Close() error {
	listener.mu.Lock()
	if listener.closed {
		listener.mu.Unlock()
		return nil
	}
	listener.closed = true
	for _, connection := range listener.pending {
		_ = connection.Close()
	}
	listener.pending = nil
	listener.cond.Broadcast()
	listener.mu.Unlock()
	return nil
}

func (listener *connectionListener) enqueue(connection net.Conn) bool {
	listener.mu.Lock()
	defer listener.mu.Unlock()
	if listener.closed {
		return false
	}
	listener.pending = append(listener.pending, connection)
	listener.cond.Signal()
	return true
}

func (listener *connectionListener) Addr() net.Addr {
	return listener.addr
}

func (manager *Manager) startPortRuntime(port int, config *portRouteConfig) (*portRuntime, error) {
	address := net.JoinHostPort(listenHost, strconv.Itoa(port))
	base, err := listenSite(address)
	if err != nil {
		return nil, err
	}
	runtime := &portRuntime{
		port:          port,
		manager:       manager,
		certProvider:  manager.certProvider,
		base:          base,
		httpListener:  newConnectionListener(base.Addr()),
		httpsListener: newConnectionListener(base.Addr()),
	}
	runtime.config.Store(config)
	runtime.httpServer = &http.Server{
		Handler:           manager.portHandler(runtime, ProtocolHTTP),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
	}
	runtime.httpsServer = &http.Server{
		Handler:           manager.portHandler(runtime, ProtocolHTTPS),
		ReadHeaderTimeout: readHeaderTimeout,
		IdleTimeout:       idleTimeout,
		TLSConfig: &tls.Config{
			GetCertificate: runtime.getCertificate,
			MinVersion:     tls.VersionTLS12,
		},
	}

	runtime.serveWG.Add(2)
	go func() {
		defer runtime.serveWG.Done()
		err := runtime.httpServer.Serve(runtime.httpListener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			manager.logger.Error("反向代理共享端口 HTTP 服务异常停止", "port", port, "error", err)
		}
	}()
	go func() {
		defer runtime.serveWG.Done()
		err := runtime.httpsServer.ServeTLS(runtime.httpsListener, "", "")
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			manager.logger.Error("反向代理共享端口 HTTPS 服务异常停止", "port", port, "error", err)
		}
	}()
	runtime.acceptWG.Add(1)
	go runtime.acceptLoop()
	return runtime, nil
}

func (runtime *portRuntime) acceptLoop() {
	defer runtime.acceptWG.Done()
	for {
		connection, err := runtime.base.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			runtime.manager.logger.Error("接受反向代理共享端口连接失败", "port", runtime.port, "error", err)
			return
		}
		runtime.dispatch(connection)
	}
}

func (runtime *portRuntime) dispatch(connection net.Conn) {
	config := runtime.config.Load()
	hasHTTP := config.hasHTTP()
	hasHTTPS := config.hasHTTPS()
	if !hasHTTP && !hasHTTPS {
		_ = connection.Close()
		return
	}

	protocol := ""
	dispatchConnection := connection
	switch {
	case hasHTTP && !hasHTTPS:
		protocol = ProtocolHTTP
	case hasHTTPS && !hasHTTP:
		protocol = ProtocolHTTPS
	default:
		wrapped, detected, err := sniffConnectionProtocol(connection)
		if err != nil {
			_ = connection.Close()
			return
		}
		dispatchConnection = wrapped
		protocol = detected
	}

	var target *connectionListener
	if protocol == ProtocolHTTPS {
		target = runtime.httpsListener
	} else {
		target = runtime.httpListener
	}
	if !target.enqueue(dispatchConnection) {
		_ = dispatchConnection.Close()
	}
}

type bufferedConnection struct {
	net.Conn
	reader *bufio.Reader
}

func (connection *bufferedConnection) Read(buffer []byte) (int, error) {
	return connection.reader.Read(buffer)
}

func sniffConnectionProtocol(connection net.Conn) (net.Conn, string, error) {
	if err := connection.SetReadDeadline(time.Now().Add(protocolSniffTimeout)); err != nil {
		return nil, "", err
	}
	reader := bufio.NewReader(connection)
	first, err := reader.Peek(1)
	if err != nil {
		return nil, "", err
	}
	_ = connection.SetReadDeadline(time.Time{})
	wrapped := &bufferedConnection{Conn: connection, reader: reader}
	if first[0] == 0x16 {
		return wrapped, ProtocolHTTPS, nil
	}
	if first[0] >= 'A' && first[0] <= 'Z' {
		return wrapped, ProtocolHTTP, nil
	}
	return nil, "", fmt.Errorf("无法识别连接协议")
}

func (runtime *portRuntime) stopBase() {
	runtime.stopBaseOnce.Do(func() {
		_ = runtime.base.Close()
	})
}

func (runtime *portRuntime) closeImmediate() error {
	runtime.stopBase()
	var errs []error
	if err := runtime.httpServer.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errs = append(errs, err)
	}
	if err := runtime.httpsServer.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		errs = append(errs, err)
	}
	_ = runtime.httpListener.Close()
	_ = runtime.httpsListener.Close()
	runtime.acceptWG.Wait()
	runtime.serveWG.Wait()
	return errors.Join(errs...)
}

func (runtime *portRuntime) closeGraceful(ctx context.Context) error {
	runtime.stopBase()
	var errs []error
	if err := runtime.httpServer.Shutdown(ctx); err != nil {
		_ = runtime.httpServer.Close()
		errs = append(errs, err)
	}
	if err := runtime.httpsServer.Shutdown(ctx); err != nil {
		_ = runtime.httpsServer.Close()
		errs = append(errs, err)
	}
	_ = runtime.httpListener.Close()
	_ = runtime.httpsListener.Close()
	runtime.acceptWG.Wait()
	runtime.serveWG.Wait()
	return errors.Join(errs...)
}

type portConfigBuilder struct {
	http  *siteRouteTable
	https *siteRouteTable
}

func newPortConfigBuilder() *portConfigBuilder {
	return &portConfigBuilder{}
}

func (builder *portConfigBuilder) table(protocol string) *siteRouteTable {
	if protocol == ProtocolHTTPS {
		if builder.https == nil {
			builder.https = newSiteRouteTable()
		}
		return builder.https
	}
	if builder.http == nil {
		builder.http = newSiteRouteTable()
	}
	return builder.http
}

func newSiteRouteTable() *siteRouteTable {
	return &siteRouteTable{
		exactRoutes:    make(map[string]*siteRoute),
		wildcardRoutes: make([]*siteRoute, 0),
		siteFallbacks:  make([]siteDomainRoute, 0),
	}
}

func (manager *Manager) buildPortConfigs(
	sites []Site,
	rules map[int]ProxyRule,
	filterPorts map[int]struct{},
) (map[int]*portRouteConfig, error) {
	builders := make(map[int]*portConfigBuilder)
	activeSites := make(map[int]Site)
	for _, site := range sites {
		if site.Disabled {
			continue
		}
		site = cloneSite(site)
		activeSites[site.ID] = site
		for _, listener := range site.Listeners {
			if filterPorts != nil {
				if _, included := filterPorts[listener.Port]; !included {
					continue
				}
			}
			builder := builders[listener.Port]
			if builder == nil {
				builder = newPortConfigBuilder()
				builders[listener.Port] = builder
			}
			table := builder.table(listener.Protocol)
			for _, binding := range site.Domains {
				table.siteFallbacks = append(table.siteFallbacks, siteDomainRoute{
					domain:        binding.Domain,
					certificateID: binding.CertificateID,
					site:          site,
				})
			}
		}
	}

	ruleIDs := make([]int, 0, len(rules))
	for id := range rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Ints(ruleIDs)
	for _, id := range ruleIDs {
		rule := rules[id]
		if rule.Disabled {
			continue
		}
		site, exists := activeSites[rule.SiteID]
		if !exists {
			continue
		}
		proxy, err := manager.newReverseProxy(site, rule)
		if err != nil {
			return nil, err
		}
		bindings := make(map[string]DomainBinding, len(site.Domains))
		for _, binding := range site.Domains {
			bindings[binding.Domain] = binding
		}
		effectiveProtection := mergeProtectionRuleIDs(rule.ProtectionRuleIDs, site.ProtectionRuleIDs)
		scope := fmt.Sprintf("reverse-proxy-rule:%d", rule.ID)
		for _, domain := range rule.Domains {
			binding := bindings[domain]
			host := effectiveRuleHost(rule.Subdomain, domain)
			for _, listener := range site.Listeners {
				if filterPorts != nil {
					if _, included := filterPorts[listener.Port]; !included {
						continue
					}
				}
				builder := builders[listener.Port]
				if builder == nil {
					continue
				}
				table := builder.table(listener.Protocol)
				route := &siteRoute{
					site:              site,
					hostPattern:       host,
					certificateID:     binding.CertificateID,
					rule:              cloneRule(rule),
					protectionRuleIDs: append([]int(nil), effectiveProtection...),
					protectionScope:   scope,
					proxy:             proxy,
				}
				if strings.HasPrefix(host, "*.") {
					table.wildcardRoutes = append(table.wildcardRoutes, route)
				} else {
					if _, duplicate := table.exactRoutes[host]; duplicate {
						return nil, validationError(fmt.Sprintf("域名 %s 在共享端口配置中重复", host))
					}
					table.exactRoutes[host] = route
				}
			}
		}
	}

	configs := make(map[int]*portRouteConfig, len(builders))
	for port, builder := range builders {
		for _, table := range []*siteRouteTable{builder.http, builder.https} {
			if table == nil {
				continue
			}
			sort.Slice(table.wildcardRoutes, func(left, right int) bool {
				if len(table.wildcardRoutes[left].hostPattern) != len(table.wildcardRoutes[right].hostPattern) {
					return len(table.wildcardRoutes[left].hostPattern) > len(table.wildcardRoutes[right].hostPattern)
				}
				return table.wildcardRoutes[left].rule.ID < table.wildcardRoutes[right].rule.ID
			})
			sort.Slice(table.siteFallbacks, func(left, right int) bool {
				if len(table.siteFallbacks[left].domain) != len(table.siteFallbacks[right].domain) {
					return len(table.siteFallbacks[left].domain) > len(table.siteFallbacks[right].domain)
				}
				return table.siteFallbacks[left].site.ID < table.siteFallbacks[right].site.ID
			})
		}
		configs[port] = &portRouteConfig{
			port:        port,
			httpRoutes:  builder.http,
			httpsRoutes: builder.https,
		}
	}
	return configs, nil
}

func (manager *Manager) reconcilePortsLocked(
	sites []Site,
	rules map[int]ProxyRule,
	affectedPorts map[int]struct{},
) error {
	if len(affectedPorts) == 0 {
		return nil
	}
	desired, err := manager.buildPortConfigs(sites, rules, affectedPorts)
	if err != nil {
		return err
	}
	ports := make([]int, 0, len(affectedPorts))
	for port := range affectedPorts {
		ports = append(ports, port)
	}
	sort.Ints(ports)

	type snapshot struct {
		runtime  *portRuntime
		previous *portRouteConfig
	}
	snapshots := make([]snapshot, 0, len(ports))
	created := make(map[int]*portRuntime)
	obsolete := make([]*portRuntime, 0)
	rollback := func() {
		for _, saved := range snapshots {
			saved.runtime.config.Store(saved.previous)
		}
		for _, runtime := range created {
			_ = runtime.closeImmediate()
		}
	}

	for _, port := range ports {
		current := manager.ports[port]
		config := desired[port]
		switch {
		case current != nil:
			snapshots = append(snapshots, snapshot{runtime: current, previous: current.config.Load()})
			if config != nil {
				current.config.Store(config)
			} else {
				obsolete = append(obsolete, current)
			}
		case config != nil:
			if manager.portOwner != nil {
				if owner := strings.TrimSpace(manager.portOwner(port)); owner != "" {
					rollback()
					return portConflictError(fmt.Sprintf("端口 %d 已被%s占用", port, owner))
				}
			}
			runtime, err := manager.startPortRuntime(port, config)
			if err != nil {
				rollback()
				return portConflictError(fmt.Sprintf("监听端口 %d 失败: %v", port, err))
			}
			created[port] = runtime
		}
	}

	for port, runtime := range created {
		manager.ports[port] = runtime
	}
	for _, runtime := range obsolete {
		if manager.ports[runtime.port] == runtime {
			delete(manager.ports, runtime.port)
		}
		if err := runtime.closeImmediate(); err != nil {
			manager.logger.Warn("关闭反向代理共享端口失败", "port", runtime.port, "error", err)
		}
	}
	return nil
}

type sharedHostKey struct {
	port     int
	protocol string
	host     string
}

type sharedHostOwner struct {
	siteID    int
	ruleID    int
	siteName  string
	subdomain string
}

func validateSharedPortHosts(sites []Site, rules map[int]ProxyRule) error {
	sitesByID := make(map[int]Site, len(sites))
	for _, site := range sites {
		sitesByID[site.ID] = site
	}
	ruleIDs := make([]int, 0, len(rules))
	for id := range rules {
		ruleIDs = append(ruleIDs, id)
	}
	sort.Ints(ruleIDs)
	owners := make(map[sharedHostKey]sharedHostOwner)
	for _, ruleID := range ruleIDs {
		rule := rules[ruleID]
		site, exists := sitesByID[rule.SiteID]
		if !exists {
			continue
		}
		owner := sharedHostOwner{
			siteID:    site.ID,
			ruleID:    rule.ID,
			siteName:  site.Name,
			subdomain: ruleDisplaySubdomain(rule.Subdomain),
		}
		for _, host := range ruleEffectiveHosts(rule) {
			for _, listener := range site.Listeners {
				key := sharedHostKey{
					port:     listener.Port,
					protocol: listener.Protocol,
					host:     host,
				}
				if previous, conflict := owners[key]; conflict &&
					(previous.siteID != owner.siteID || previous.ruleID != owner.ruleID) {
					return validationError(fmt.Sprintf(
						"端口 %d 的 %s 域名 %s 同时被站点“%s”的规则“%s”和站点“%s”的规则“%s”匹配",
						listener.Port,
						strings.ToUpper(listener.Protocol),
						host,
						previous.siteName,
						previous.subdomain,
						owner.siteName,
						owner.subdomain,
					))
				}
				owners[key] = owner
			}
		}
	}
	return nil
}

func (table *siteRouteTable) routeForHost(host string) *siteRoute {
	if table == nil {
		return nil
	}
	host = normalizeProxyHost(host)
	if host == "" {
		return nil
	}
	if route := table.exactRoutes[host]; route != nil {
		return route
	}
	for _, route := range table.wildcardRoutes {
		if domainMatchesProxyPattern(route.hostPattern, host) {
			return route
		}
	}
	return nil
}

func (table *siteRouteTable) siteForHost(host string) (Site, bool) {
	if table == nil {
		return Site{}, false
	}
	host = normalizeProxyHost(host)
	for _, fallback := range table.siteFallbacks {
		if host == fallback.domain || strings.HasSuffix(host, "."+fallback.domain) {
			return fallback.site, true
		}
	}
	return Site{}, false
}

func (manager *Manager) portHandler(runtime *portRuntime, protocol string) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		manager.servePortRequest(runtime, protocol, writer, request)
	})
}

func (manager *Manager) servePortRequest(
	runtime *portRuntime,
	protocol string,
	writer http.ResponseWriter,
	request *http.Request,
) {
	host := requestHost(request.Host)
	record := newReverseProxyRequestRecord(manager, runtime, request, host)
	result := forward.RecordResultSuccess
	detail := ""
	defer func() {
		record.finish(result, detail)
	}()
	writer = record.wrapWriter(writer)
	request = record.wrapRequest(request)

	config := runtime.config.Load()
	if config == nil {
		http.NotFound(writer, request)
		result = forward.RecordResultNotFound
		detail = "反向代理配置不可用"
		return
	}
	var table *siteRouteTable
	if protocol == ProtocolHTTPS {
		table = config.httpsRoutes
	} else {
		table = config.httpRoutes
	}
	if table == nil {
		http.NotFound(writer, request)
		result = forward.RecordResultNotFound
		detail = "当前协议未配置反向代理路由"
		return
	}

	if manager.accessAuthProvider != nil {
		authRuleID, authRuleName, originalURL, handled := manager.accessAuthProvider.ServeChallenge(writer, request, runtime.port, protocol)
		if handled {
			record.record.Kind = forward.RecordKindAuth
			record.record.RuleID = authRuleID
			record.record.RuleName = strings.TrimSpace(authRuleName)
			if record.record.RuleName == "" {
				record.record.RuleName = "认证防护规则"
			}
			record.record.Target = originalURL
			switch {
			case record.status >= 300 && record.status < 400:
				result = forward.RecordResultRedirect
				detail = "访问认证跳转"
			case record.status >= 400:
				result = forward.RecordResultFailed
				detail = "访问认证请求失败"
			default:
				result = forward.RecordResultSuccess
				detail = "访问认证页面"
			}
			return
		}
	}
	route := table.routeForHost(host)
	site := Site{}
	fallbackSite := Site{}
	fallbackMatched := false
	protectionIDs := []int(nil)
	protectionScope := ""
	if route != nil {
		site = route.site
		protectionIDs = route.protectionRuleIDs
		protectionScope = route.protectionScope
		record.record.RuleID = route.rule.ID
		record.record.RuleKey = forward.ReverseProxyRuleKey(route.rule.UID)
		record.record.SiteID = route.site.ID
		record.record.SiteName = route.site.Name
		record.record.RuleName = reverseProxyRecordRuleName(route.site, route.rule)
		record.record.Target = route.rule.Upstream
		defer manager.trackActiveRuleRequest(record.record.RuleKey)()
	} else if matchedSite, exists := table.siteForHost(host); exists {
		fallbackSite = matchedSite
		site = matchedSite
		fallbackMatched = true
		protectionIDs = matchedSite.ProtectionRuleIDs
		protectionScope = fmt.Sprintf("reverse-proxy-site:%d:fallback", matchedSite.ID)
		record.record.RuleName = reverseProxyRecordFallbackName(matchedSite)
	} else {
		record.record.RuleName = "未匹配站点"
	}
	if route != nil && len(route.rule.CustomResponseHeaders) > 0 {
		responseState := newReverseProxyResponseState(record.record.StartedAt, request)
		request = request.WithContext(context.WithValue(request.Context(), reverseProxyResponseStateKey{}, responseState))
		writer = newCustomResponseHeaderWriter(writer, request, route.rule.CustomResponseHeaders, responseState, manager.logger)
	}
	allowed, requiresAuth, authRuleID, authRuleName, authConfig, reason := manager.authorizeRequest(
		protectionIDs,
		request.RemoteAddr,
		protectionScope,
	)
	if !allowed {
		writeDefaultForbiddenPage(writer, request)
		result = forward.RecordResultBlocked
		detail = strings.TrimSpace(reason)
		if detail == "" {
			detail = "防护规则拒绝"
		}
		return
	}
	if route == nil {
		if fallbackMatched && fallbackSite.NotFoundPageEnabled {
			writeDefaultNotFoundPage(writer, request)
		} else {
			http.NotFound(writer, request)
		}
		result = forward.RecordResultNotFound
		if fallbackMatched {
			detail = "未匹配子域名规则"
		} else {
			detail = "未匹配反向代理站点"
		}
		return
	}

	httpsSupported := runtime.supportsHTTPS(route)
	if protocol == ProtocolHTTPS && !httpsSupported {
		http.Error(writer, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
		result = forward.RecordResultFailed
		detail = "当前域名不支持 HTTPS"
		return
	}
	if protocol == ProtocolHTTP && site.RedirectHTTPToHTTPS && httpsSupported {
		authority := host
		firstHTTPSPort := firstHTTPSListenerPort(site)
		if firstHTTPSPort == 0 {
			http.NotFound(writer, request)
			result = forward.RecordResultNotFound
			detail = "未找到 HTTPS 监听端口"
			return
		}
		if firstHTTPSPort != 443 {
			authority = net.JoinHostPort(host, strconv.Itoa(firstHTTPSPort))
		}
		location := "https://" + authority + request.URL.RequestURI()
		http.Redirect(writer, request, location, http.StatusPermanentRedirect)
		result = forward.RecordResultRedirect
		detail = "HTTP 跳转 HTTPS: " + location
		return
	}
	if requiresAuth {
		if manager.accessAuthProvider == nil {
			http.Error(writer, "访问认证暂不可用", http.StatusServiceUnavailable)
			result = forward.RecordResultFailed
			detail = "访问认证暂不可用"
			return
		}
		if !manager.accessAuthProvider.ValidRequest(request) {
			originalURL := protocol + "://" + request.Host + request.URL.RequestURI()
			challengeURL, err := manager.accessAuthProvider.CreateChallenge(
				runtime.port,
				protocol,
				request.Host,
				originalURL,
				authRuleID,
				authRuleName,
				authConfig,
			)
			if err != nil {
				manager.logger.Error(
					"创建反向代理访问认证 Challenge 失败",
					"port", runtime.port,
					"host", host,
					"error", err,
				)
				http.Error(writer, "访问认证暂不可用", http.StatusServiceUnavailable)
				result = forward.RecordResultFailed
				detail = "创建访问认证挑战失败: " + err.Error()
				return
			}
			http.Redirect(writer, request, challengeURL, http.StatusFound)
			result = forward.RecordResultRedirect
			detail = "访问认证跳转: " + challengeURL
			return
		}
	}

	if manager.accessAuthProvider != nil {
		// 访问 Token Cookie 可能因主域作用域出现在其他子域名的请求中，不能泄漏给上游。
		manager.accessAuthProvider.StripRequestCredentials(request)
	}
	route.proxy.ServeHTTP(writer, request)
	if err := record.upstreamErr(); err != nil {
		result = forward.RecordResultFailed
		detail = "上游请求失败: " + err.Error()
		return
	}
	result = forward.RecordResultSuccess
}

func firstHTTPSListenerPort(site Site) int {
	for _, listener := range site.Listeners {
		if listener.Protocol == ProtocolHTTPS {
			return listener.Port
		}
	}
	return 0
}

func writeDefaultNotFoundPage(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusNotFound)
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(writer, defaultNotFoundPageHTML)
	}
}

func writeDefaultForbiddenPage(writer http.ResponseWriter, request *http.Request) {
	writer.Header().Set("Content-Type", "text/html; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.WriteHeader(http.StatusForbidden)
	if request.Method != http.MethodHead {
		_, _ = io.WriteString(writer, defaultForbiddenPageHTML)
	}
}

func (runtime *portRuntime) getCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if runtime.certProvider == nil {
		return nil, errors.New("证书管理尚未初始化")
	}
	config := runtime.config.Load()
	if config == nil {
		return nil, errors.New("当前端口未配置 HTTPS 站点")
	}
	table := config.httpsRoutes
	if table == nil {
		return nil, errors.New("当前端口未配置 HTTPS 站点")
	}
	host := normalizeProxyHost(hello.ServerName)
	if host == "" {
		return nil, errors.New("HTTPS 请求缺少 SNI")
	}
	route := table.routeForHost(host)
	if route != nil {
		if route.certificateID <= 0 {
			return nil, fmt.Errorf("域名 %s 未绑定证书", route.hostPattern)
		}
		if !runtime.certProvider.CertificateCoversDomain(route.certificateID, route.hostPattern) {
			return nil, fmt.Errorf("证书未覆盖域名 %s", route.hostPattern)
		}
		return runtime.certProvider.GetTLSCertificate(route.certificateID)
	}
	for _, fallback := range table.siteFallbacks {
		if host != fallback.domain && !strings.HasSuffix(host, "."+fallback.domain) {
			continue
		}
		if !fallback.site.NotFoundPageEnabled || fallback.certificateID <= 0 {
			continue
		}
		if !runtime.certProvider.CertificateCoversDomain(fallback.certificateID, host) {
			continue
		}
		return runtime.certProvider.GetTLSCertificate(fallback.certificateID)
	}
	return nil, fmt.Errorf("未找到域名 %s 的 HTTPS 路由或 404 页面证书", hello.ServerName)
}

func (runtime *portRuntime) supportsHTTPS(route *siteRoute) bool {
	if route == nil || route.certificateID <= 0 || runtime.certProvider == nil {
		return false
	}
	return runtime.certProvider.CertificateCoversDomain(route.certificateID, route.hostPattern)
}

func cloneSites(sites []Site) []Site {
	cloned := make([]Site, len(sites))
	for index := range sites {
		cloned[index] = cloneSite(sites[index])
	}
	return cloned
}

func cloneRulesMap(rules map[int]ProxyRule) map[int]ProxyRule {
	cloned := make(map[int]ProxyRule, len(rules))
	for id, rule := range rules {
		cloned[id] = cloneRule(rule)
	}
	return cloned
}

func listenerPortSet(sites ...Site) map[int]struct{} {
	ports := make(map[int]struct{})
	for _, site := range sites {
		for _, listener := range site.Listeners {
			ports[listener.Port] = struct{}{}
		}
	}
	return ports
}

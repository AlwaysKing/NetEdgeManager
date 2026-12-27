package forward

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"netedgemanager/internal/geoip"
)

func TestManagerForwardsTCPAndPropagatesHalfClose(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	adminPort := ports[0]
	localPort := ports[1]

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	config := Config{
		AdminPort: adminPort,
		Rules: []Rule{{
			Name:      "test",
			LocalPort: localPort,
			Target:    target.Addr().String(),
		}},
	}
	if err := manager.Start(config); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	verifyForwarding(t, localPort, []byte("transparent proxy payload"))
}

func TestManagerMultiMappingAndRangeRule(t *testing.T) {
	targetRange := reserveContiguousPorts(t, 2)
	startHalfCloseServerAtPort(t, targetRange[0])
	startHalfCloseServerAtPort(t, targetRange[1])
	targetSingle := startHalfCloseServer(t)
	targetSinglePort := targetSingle.Addr().(*net.TCPAddr).Port

	localRange := reserveContiguousPorts(t, 2)
	var singlePort int
	for {
		singlePort = reservePorts(t, 1)[0]
		if singlePort != localRange[0] && singlePort != localRange[1] {
			break
		}
	}
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	rule := Rule{
		Name: "multi-range",
		Mappings: []RuleMapping{
			{
				LocalPort:     localRange[0],
				LocalPortEnd:  localRange[1],
				TargetHost:    "127.0.0.1",
				TargetPort:    targetRange[0],
				TargetPortEnd: targetRange[1],
			},
			{
				LocalPort:  singlePort,
				TargetHost: "127.0.0.1",
				TargetPort: targetSinglePort,
			},
		},
	}
	if err := manager.Start(Config{AdminPort: 1, Rules: []Rule{rule}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	verifyForwarding(t, localRange[0], []byte("range first"))
	verifyForwarding(t, localRange[1], []byte("range second"))
	verifyForwarding(t, singlePort, []byte("single mapping"))

	records := waitForRecords(t, manager, 3)
	expectedTargets := map[int]string{
		localRange[0]: net.JoinHostPort("127.0.0.1", strconv.Itoa(targetRange[0])),
		localRange[1]: net.JoinHostPort("127.0.0.1", strconv.Itoa(targetRange[1])),
		singlePort:    net.JoinHostPort("127.0.0.1", strconv.Itoa(targetSinglePort)),
	}
	for _, record := range records[:3] {
		if record.RuleID != 1 {
			t.Fatalf("转发记录规则 ID = %d, want 1: %#v", record.RuleID, record)
		}
		if expectedTargets[record.LocalPort] != record.Target {
			t.Fatalf("本地端口 %d 的目标 = %q, want %q", record.LocalPort, record.Target, expectedTargets[record.LocalPort])
		}
	}

	if _, err := manager.AddRule(Rule{
		Name: "overlap",
		Mappings: []RuleMapping{{
			LocalPort:  localRange[1],
			TargetHost: "127.0.0.1",
			TargetPort: targetRange[0],
		}},
	}); err == nil || !strings.Contains(err.Error(), "已被流量转发") {
		t.Fatalf("重叠端口新增规则 error = %v", err)
	}

	current, exists := manager.Rule(1)
	if !exists {
		t.Fatal("多映射规则不存在")
	}
	current.Disabled = true
	if _, _, _, err := manager.UpdateRule(1, current); err != nil {
		t.Fatalf("停用多映射规则失败: %v", err)
	}
	assertPortClosed(t, localRange[0])
	assertPortClosed(t, localRange[1])
	assertPortClosed(t, singlePort)

	current.Disabled = false
	if _, _, _, err := manager.UpdateRule(1, current); err != nil {
		t.Fatalf("启用多映射规则失败: %v", err)
	}
	verifyForwarding(t, localRange[0], []byte("range re-enabled"))

	if _, exists, err := manager.RemoveRule(1); err != nil || !exists {
		t.Fatalf("删除多映射规则失败: exists=%v err=%v", exists, err)
	}
	assertPortClosed(t, localRange[0])
	assertPortClosed(t, localRange[1])
	assertPortClosed(t, singlePort)
}

func TestManagerAddsAndRemovesRules(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 3)
	adminPort := ports[0]
	firstPort := ports[1]
	secondPort := ports[2]

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.Start(Config{AdminPort: adminPort, Rules: []Rule{}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	if _, err := manager.AddRule(Rule{
		LocalPort: firstPort,
		Target:    target.Addr().String(),
	}); err != nil {
		t.Fatalf("manager.AddRule() error = %v", err)
	}
	verifyForwarding(t, firstPort, []byte("dynamic rule"))

	activeClient, err := net.DialTimeout("tcp", localAddress(firstPort), time.Second)
	if err != nil {
		t.Fatalf("连接动态转发端口失败: %v", err)
	}
	defer activeClient.Close()

	removed, exists, err := manager.RemoveRule(firstPort)
	if err != nil {
		t.Fatalf("manager.RemoveRule() error = %v", err)
	}
	if !exists || len(removed.Mappings) != 1 || rulePrimaryLocalPort(removed) != firstPort {
		t.Fatalf("removed rule = %#v, exists = %v", removed, exists)
	}

	listener, err := net.Listen(listenNetwork, listenAddress(firstPort))
	if err != nil {
		t.Fatalf("删除规则后端口未释放: %v", err)
	}
	listener.Close()

	if _, err := manager.AddRule(Rule{
		LocalPort: secondPort,
		Target:    target.Addr().String(),
	}); err != nil {
		t.Fatalf("删除后新增规则失败: %v", err)
	}
	snapshot := manager.Snapshot()
	if len(snapshot) != 1 || rulePrimaryLocalPort(snapshot[0]) != secondPort {
		t.Fatalf("manager.Snapshot() = %#v", snapshot)
	}
}

func TestManagerCloseTerminatesActiveConnection(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	config := Config{
		AdminPort: ports[0],
		Rules: []Rule{{
			LocalPort: ports[1],
			Target:    target.Addr().String(),
		}},
	}
	if err := manager.Start(config); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}

	connection, err := net.DialTimeout("tcp", localAddress(ports[1]), time.Second)
	if err != nil {
		t.Fatalf("连接转发端口失败: %v", err)
	}
	defer connection.Close()

	closed := make(chan error, 1)
	go func() {
		closed <- manager.Close()
	}()

	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("manager.Close() error = %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("manager.Close() 未关闭活动连接")
	}
}

func TestManagerDisablesAndEnablesRule(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	rule := Rule{
		Name:      "toggle",
		LocalPort: ports[1],
		Target:    target.Addr().String(),
		Disabled:  true,
	}
	if err := manager.Start(Config{AdminPort: ports[0], Rules: []Rule{rule}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	assertPortClosed(t, ports[1])
	snapshot := manager.Snapshot()
	if len(snapshot) != 1 || !snapshot[0].Disabled {
		t.Fatalf("初始停用规则快照 = %#v", snapshot)
	}

	rule.Disabled = false
	previous, updated, exists, err := manager.UpdateRule(ports[1], rule)
	if err != nil || !exists {
		t.Fatalf("启用规则失败: exists = %v, err = %v", exists, err)
	}
	if !previous.Disabled || updated.Disabled {
		t.Fatalf("启用前后规则 = %#v -> %#v", previous, updated)
	}
	verifyForwarding(t, ports[1], []byte("enabled rule"))

	rule.Disabled = true
	previous, updated, exists, err = manager.UpdateRule(ports[1], rule)
	if err != nil || !exists {
		t.Fatalf("停用规则失败: exists = %v, err = %v", exists, err)
	}
	if previous.Disabled || !updated.Disabled {
		t.Fatalf("停用前后规则 = %#v -> %#v", previous, updated)
	}
	assertPortClosed(t, ports[1])
}

func TestManagerUpdatesRuleProperties(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 3)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	original := Rule{
		Name:      "original",
		LocalPort: ports[1],
		Target:    target.Addr().String(),
	}
	if err := manager.Start(Config{AdminPort: ports[0], Rules: []Rule{original}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	updatedRule := Rule{
		Name:      "renamed",
		LocalPort: ports[2],
		Target:    target.Addr().String(),
	}
	previous, updated, exists, err := manager.UpdateRule(ports[1], updatedRule)
	if err != nil || !exists {
		t.Fatalf("manager.UpdateRule() error = %v, exists = %v", err, exists)
	}
	if previous.Name != original.Name || updated.Name != updatedRule.Name || rulePrimaryLocalPort(updated) != ports[2] {
		t.Fatalf("修改前后规则 = %#v -> %#v", previous, updated)
	}

	connection, err := net.DialTimeout("tcp", localAddress(ports[1]), 300*time.Millisecond)
	if err == nil {
		connection.Close()
		t.Fatal("修改本地端口后旧端口仍可连接")
	}
	verifyForwarding(t, ports[2], []byte("updated rule"))

	snapshot := manager.Snapshot()
	if len(snapshot) != 1 || snapshot[0].Name != updatedRule.Name || rulePrimaryLocalPort(snapshot[0]) != ports[2] {
		t.Fatalf("修改后的规则快照 = %#v", snapshot)
	}
}

func TestManagerRestoresRuleWhenUpdateFails(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 3)
	occupied, err := net.Listen(listenNetwork, listenAddress(ports[2]))
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	original := Rule{
		Name:      "original",
		LocalPort: ports[1],
		Target:    target.Addr().String(),
	}
	if err := manager.Start(Config{AdminPort: ports[0], Rules: []Rule{original}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	updated := original
	updated.LocalPort = ports[2]
	if _, _, _, err := manager.UpdateRule(ports[1], updated); err == nil {
		t.Fatal("修改到已占用端口应失败")
	}

	snapshot := manager.Snapshot()
	expected, err := NormalizeRule(original)
	if err != nil {
		t.Fatal(err)
	}
	expected.ID = snapshot[0].ID
	expected.UID = snapshot[0].UID
	if len(snapshot) != 1 || !reflect.DeepEqual(snapshot[0], expected) {
		t.Fatalf("修改失败后规则快照 = %#v, want %#v", snapshot, original)
	}
	verifyForwarding(t, ports[1], []byte("restored rule"))
}

func TestManagerProtectionBlocksAndRecordsConnections(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	config := Config{
		AdminPort: ports[0],
		Rules: []Rule{{
			Name:              "protected",
			LocalPort:         ports[1],
			Target:            target.Addr().String(),
			ProtectionRuleIDs: []int{1},
		}},
		ProtectionRules: []ProtectionRule{{
			Conditions: []ProtectionCondition{{Type: ProtectionConditionIP, Value: "127.0.0.0/8"}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
		}},
	}
	if err := manager.Start(config); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	connection, err := net.DialTimeout("tcp", localAddress(ports[1]), time.Second)
	if err != nil {
		t.Fatalf("连接被防护规则拦截的端口失败: %v", err)
	}
	if err := connection.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if received, readErr := connection.Read(make([]byte, 1)); readErr == nil || received > 0 {
		connection.Close()
		t.Fatal("被防护规则拦截的连接不应收到数据")
	}
	connection.Close()

	records := waitForRecords(t, manager, 1)
	if records[0].Result != RecordResultBlocked || !strings.Contains(records[0].Detail, "拒绝") {
		t.Fatalf("拦截记录 = %#v", records[0])
	}

	if _, err := manager.SetProtectionRules([]ProtectionRule{}); err == nil {
		t.Fatal("删除被转发规则引用的防护规则应失败")
	}
	current, exists := manager.Rule(ports[1])
	if !exists {
		t.Fatal("转发规则不存在")
	}
	current.ProtectionRuleIDs = nil
	if _, _, _, err := manager.UpdateRule(ports[1], current); err != nil {
		t.Fatalf("移除防护规则引用失败: %v", err)
	}
	payload := []byte("allowed after protection update")
	verifyForwarding(t, ports[1], payload)

	records = waitForRecords(t, manager, 2)
	if records[0].Result != RecordResultSuccess {
		t.Fatalf("成功转发记录 = %#v", records[0])
	}
	if records[0].Upload != int64(len(payload)) || records[0].Download != int64(len("received:")+len(payload)) {
		t.Fatalf("转发流量统计 = %#v", records[0])
	}
}

func TestManagerEnforcesRateLimit(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	config := Config{
		AdminPort: ports[0],
		Rules: []Rule{{
			Name:              "limited",
			LocalPort:         ports[1],
			Target:            target.Addr().String(),
			ProtectionRuleIDs: []int{1},
		}},
		ProtectionRules: []ProtectionRule{{
			Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
			OnMatch: ProtectionBranch{
				Behavior:  ProtectionBehaviorRateLimit,
				RateLimit: &ProtectionRateLimit{WindowSeconds: 60, MaxAttempts: 1},
			},
			OnMiss: ProtectionBranch{Behavior: ProtectionBehaviorPass},
		}},
	}
	if err := manager.Start(config); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	verifyForwarding(t, ports[1], []byte("first connection"))
	waitForRecords(t, manager, 1)

	second, err := net.DialTimeout("tcp", localAddress(ports[1]), time.Second)
	if err == nil {
		if err := second.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if received, readErr := second.Read(make([]byte, 1)); readErr == nil || received > 0 {
			second.Close()
			t.Fatal("超过频率限制的连接不应收到数据")
		}
		second.Close()
	}

	records := waitForRecords(t, manager, 2)
	if records[0].Result != RecordResultBlocked || !strings.Contains(records[0].Detail, "频率限制") {
		t.Fatalf("频率限制拦截记录 = %#v", records[0])
	}
}

func TestManagerRegionRulesFailClosedUntilGeoIPLoaded(t *testing.T) {
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	config := Config{
		AdminPort: 9090,
		Rules:     []Rule{},
		ProtectionRules: []ProtectionRule{{
			ID:         1,
			Name:       "地区拒绝",
			Conditions: []ProtectionCondition{{Type: ProtectionConditionRegion, Value: "CN"}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
		}},
	}
	if err := manager.Start(config); err != nil {
		t.Fatalf("未加载 GeoIP 时启动不应失败: %v", err)
	}
	defer manager.Close()

	clientIP := net.ParseIP("203.0.113.10")
	address := &net.TCPAddr{IP: clientIP}
	if allowed, reason := manager.authorize([]int{1}, address); allowed || !strings.Contains(reason, "GeoIP") {
		t.Fatalf("无 GeoIP 时地区条件应拒绝访问: allowed=%v reason=%q", allowed, reason)
	}
	if _, err := manager.SetProtectionRules(append(manager.GetProtectionRules(), ProtectionRule{
		ID:         2,
		Name:       "后加地区规则",
		Conditions: []ProtectionCondition{{Type: ProtectionConditionRegion, Value: "US"}},
		OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
		OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
	})); err != nil {
		t.Fatalf("无 GeoIP 时新增地区规则不应失败: %v", err)
	}

	manager.SetGeoIP(fakeGeoLocator{clientIP.String(): {Country: "CN"}})
	if allowed, reason := manager.authorize([]int{1}, address); allowed || !strings.Contains(reason, "命中后拒绝") {
		t.Fatalf("后台加载中国 GeoIP 后地区规则应生效: allowed=%v reason=%q", allowed, reason)
	}
	manager.SetGeoIP(fakeGeoLocator{clientIP.String(): {Country: "US"}})
	if allowed, reason := manager.authorize([]int{1}, address); !allowed {
		t.Fatalf("动态替换 GeoIP 后地区规则应按新数据匹配: %q", reason)
	}
}

func TestManagerClientIPAllowedByRegions(t *testing.T) {
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	publicIP := "203.0.113.10"

	if manager.ClientIPAllowedByRegions(publicIP, []string{"CN"}, true) {
		t.Fatal("GeoIP 未就绪时公网地址应拒绝")
	}
	manager.SetGeoIP(fakeGeoLocator{
		publicIP: geoip.Location{
			Country:         "CN",
			Subdivision:     "GD",
			SubdivisionName: "Guangdong",
			City:            "Shenzhen",
		},
	})
	if !manager.ClientIPAllowedByRegions(publicIP, []string{"CN:GD"}, false) {
		t.Fatal("符合允许省份的公网地址应放行")
	}
	if manager.ClientIPAllowedByRegions(publicIP, []string{"CN:Zhejiang", "US"}, false) {
		t.Fatal("不在允许地区的公网地址应拒绝")
	}
	remoteLANIP := "172.31.254.254"
	if !manager.ClientIPAllowedByRegions(remoteLANIP, nil, true) {
		t.Fatal("开启局域网放行时内网地址应放行")
	}
	if manager.ClientIPAllowedByRegions(remoteLANIP, nil, false) {
		t.Fatal("关闭局域网放行时内网地址应拒绝")
	}
	if !manager.ClientIPAllowedByRegions("127.0.0.1", []string{"US"}, false) ||
		!manager.ClientIPAllowedByRegions("::1", []string{"US"}, false) {
		t.Fatal("本机回环地址应始终放行")
	}
	for _, address := range localInterfaceTestAddresses(t) {
		if !manager.ClientIPAllowedByRegions(address, []string{"US"}, false) {
			t.Fatalf("本机网卡地址 %s 应始终放行", address)
		}
	}
	if manager.ClientIPAllowedByRegions("not-an-ip", []string{"CN"}, true) {
		t.Fatal("无效来源地址应拒绝")
	}
}

func localInterfaceTestAddresses(t *testing.T) []string {
	t.Helper()
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("读取本机网卡地址失败: %v", err)
	}
	result := make([]string, 0, len(addresses))
	for _, address := range addresses {
		var ip net.IP
		switch value := address.(type) {
		case *net.IPNet:
			ip = value.IP
		case *net.IPAddr:
			ip = value.IP
		}
		if ip == nil || ip.IsUnspecified() {
			continue
		}
		result = append(result, ip.String())
	}
	if len(result) == 0 {
		t.Fatal("未找到可测试的本机网卡地址")
	}
	return result
}

func TestManagerRejectsUnknownProtectionReference(t *testing.T) {
	ports := reservePorts(t, 2)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.Start(Config{AdminPort: ports[0], Rules: []Rule{}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	if _, err := manager.AddRule(Rule{LocalPort: ports[1], Target: "127.0.0.1:9000", ProtectionRuleIDs: []int{7}}); err == nil || !strings.Contains(err.Error(), "防护规则 7 不存在") {
		t.Fatalf("新增引用不存在防护规则的规则 error = %v", err)
	}

	if _, err := manager.AddRule(Rule{
		LocalPort:         ports[1],
		Target:            "127.0.0.1:9000",
		ProtectionRuleIDs: []int{BuiltinBlacklistRuleID},
	}); err != nil {
		t.Fatalf("manager.AddRule() 引用内置黑名单 error = %v", err)
	}
	if _, _, _, err := manager.UpdateRule(ports[1], Rule{LocalPort: ports[1], Target: "127.0.0.1:9000", ProtectionRuleIDs: []int{7}}); err == nil || !strings.Contains(err.Error(), "防护规则 7 不存在") {
		t.Fatalf("修改引用不存在防护规则的规则 error = %v", err)
	}
}

func TestManagerCreatesAndUpdatesActiveRecord(t *testing.T) {
	target, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	accepted := make(chan net.Conn, 1)
	acceptErrors := make(chan error, 1)
	go func() {
		connection, acceptErr := target.Accept()
		if acceptErr != nil {
			acceptErrors <- acceptErr
			return
		}
		accepted <- connection
	}()

	ports := reservePorts(t, 2)
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	manager.logs.flushInterval = 25 * time.Millisecond
	if err := manager.Start(Config{AdminPort: ports[0], Rules: []Rule{{Name: "live", LocalPort: ports[1], Target: target.Addr().String()}}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	client, err := net.DialTimeout("tcp", localAddress(ports[1]), time.Second)
	if err != nil {
		t.Fatalf("连接转发端口失败: %v", err)
	}
	defer client.Close()

	var targetConnection net.Conn
	select {
	case targetConnection = <-accepted:
		defer targetConnection.Close()
	case acceptErr := <-acceptErrors:
		t.Fatalf("目标服务接受连接失败: %v", acceptErr)
	case <-time.After(2 * time.Second):
		t.Fatal("等待目标连接超时")
	}

	activeRecord := waitForActiveRecord(t, manager, 1, 0, 0)
	if activeRecord.ID == 0 || activeRecord.RuleName != "live" {
		t.Fatalf("连接建立后应立即写入进行中记录: %#v", activeRecord)
	}

	go func() {
		payload := make([]byte, len("hello"))
		if _, readErr := io.ReadFull(targetConnection, payload); readErr == nil {
			_, _ = targetConnection.Write([]byte("world!"))
		}
		_, _ = io.Copy(io.Discard, targetConnection)
		targetConnection.Close()
	}()
	if err := client.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("hello")); err != nil {
		t.Fatalf("写入转发数据失败: %v", err)
	}
	if _, err := io.ReadFull(client, make([]byte, len("world!"))); err != nil {
		t.Fatalf("读取转发数据失败: %v", err)
	}

	updated := waitForActiveRecord(t, manager, activeRecord.ID, int64(len("hello")), int64(len("world!")))
	if updated.DurationMS <= 0 || updated.Result != RecordResultActive {
		t.Fatalf("进行中记录未持续更新: %#v", updated)
	}

	client.Close()
	records := waitForRecords(t, manager, 1)
	if records[0].ID != activeRecord.ID || records[0].Result != RecordResultSuccess || records[0].Upload != int64(len("hello")) || records[0].Download != int64(len("world!")) {
		t.Fatalf("连接结束后的最终记录 = %#v", records[0])
	}
}

func TestManagerPersistsRecordsAcrossRestart(t *testing.T) {
	target := startHalfCloseServer(t)
	ports := reservePorts(t, 2)
	databasePath := filepath.Join(t.TempDir(), "records.db")

	database, err := OpenRecordDatabase(databasePath)
	if err != nil {
		t.Fatalf("OpenRecordDatabase() error = %v", err)
	}
	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.SetRecordDatabase(database); err != nil {
		t.Fatalf("SetRecordDatabase() error = %v", err)
	}
	if err := manager.Start(Config{AdminPort: ports[0], Rules: []Rule{{Name: "persisted", LocalPort: ports[1], Target: target.Addr().String()}}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	verifyForwarding(t, ports[1], []byte("persist me"))
	waitForRecords(t, manager, 1)
	if err := manager.Close(); err != nil {
		t.Fatalf("manager.Close() error = %v", err)
	}
	if err := database.Close(); err != nil {
		t.Fatalf("database.Close() error = %v", err)
	}

	reopenedDatabase, err := OpenRecordDatabase(databasePath)
	if err != nil {
		t.Fatalf("重启后 OpenRecordDatabase() error = %v", err)
	}
	defer reopenedDatabase.Close()
	reopened := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := reopened.SetRecordDatabase(reopenedDatabase); err != nil {
		t.Fatalf("重启后 SetRecordDatabase() error = %v", err)
	}
	defer reopened.Close()
	page, err := reopened.QueryRecords(ForwardRecordQuery{Page: 1, PageSize: 10})
	if err != nil {
		t.Fatalf("重启后 QueryRecords() error = %v", err)
	}
	if len(page.Records) != 1 || page.Records[0].RuleName != "persisted" || page.Records[0].Result != RecordResultSuccess {
		t.Fatalf("重启后恢复的转发记录 = %#v", page.Records)
	}
}

func waitForRecords(t *testing.T, manager *Manager, count int) []ForwardRecord {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		records := manager.Records()
		completed := make([]ForwardRecord, 0, len(records))
		for _, record := range records {
			if record.Result != RecordResultActive {
				completed = append(completed, record)
			}
		}
		if len(completed) >= count {
			return completed
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待 %d 条转发记录超时，当前记录 = %#v", count, manager.Records())
	return nil
}

func waitForActiveRecord(t *testing.T, manager *Manager, id uint64, expectedUpload int64, expectedDownload int64) ForwardRecord {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, record := range manager.Records() {
			if record.ID != id || record.Result != RecordResultActive {
				continue
			}
			if record.Upload >= expectedUpload && record.Download >= expectedDownload && record.DurationMS > 0 {
				return record
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("等待进行中的转发记录更新超时，当前记录 = %#v", manager.Records())
	return ForwardRecord{}
}

func assertPortClosed(t *testing.T, port int) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", localAddress(port), 300*time.Millisecond)
	if err == nil {
		connection.Close()
		t.Fatalf("端口 %d 仍可连接", port)
	}
}

func verifyForwarding(t *testing.T, localPort int, payload []byte) {
	t.Helper()
	connection, err := net.DialTimeout("tcp", localAddress(localPort), time.Second)
	if err != nil {
		t.Fatalf("连接转发端口失败: %v", err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}

	if _, err := connection.Write(payload); err != nil {
		t.Fatalf("写入数据失败: %v", err)
	}
	if err := connection.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("关闭写入端失败: %v", err)
	}

	response, err := io.ReadAll(connection)
	if err != nil {
		t.Fatalf("读取响应失败: %v", err)
	}
	want := append([]byte("received:"), payload...)
	if !bytes.Equal(response, want) {
		t.Fatalf("response = %q, want %q", response, want)
	}
}

func reservePorts(t *testing.T, count int) []int {
	t.Helper()
	listeners := make([]net.Listener, 0, count)
	ports := make([]int, 0, count)
	for range count {
		listener, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		listeners = append(listeners, listener)
		ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
	}
	for _, listener := range listeners {
		if err := listener.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return ports
}

func reserveContiguousPorts(t *testing.T, count int) []int {
	t.Helper()
	for attempt := 0; attempt < 100; attempt++ {
		first, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		base := first.Addr().(*net.TCPAddr).Port
		listeners := []net.Listener{first}
		for offset := 1; offset < count; offset++ {
			listener, listenErr := net.Listen("tcp4", net.JoinHostPort("0.0.0.0", strconv.Itoa(base+offset)))
			if listenErr != nil {
				break
			}
			listeners = append(listeners, listener)
		}
		ports := make([]int, 0, len(listeners))
		for _, listener := range listeners {
			ports = append(ports, listener.Addr().(*net.TCPAddr).Port)
			_ = listener.Close()
		}
		if len(ports) == count {
			return ports
		}
	}
	t.Fatalf("无法分配 %d 个连续端口", count)
	return nil
}

func startHalfCloseServer(t *testing.T) net.Listener {
	return startHalfCloseServerAt(t, "127.0.0.1:0")
}

func startHalfCloseServerAtPort(t *testing.T, port int) net.Listener {
	return startHalfCloseServerAt(t, net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

func startHalfCloseServerAt(t *testing.T, address string) net.Listener {
	t.Helper()
	listener, err := net.Listen("tcp4", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		listener.Close()
	})

	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer connection.Close()
				data, err := io.ReadAll(connection)
				if err != nil {
					return
				}
				connection.Write(append([]byte("received:"), data...))
			}()
		}
	}()
	return listener
}

func localAddress(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}

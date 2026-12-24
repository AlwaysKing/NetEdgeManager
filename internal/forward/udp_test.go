package forward

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"strconv"
	"testing"
	"time"
)

func TestManagerForwardsUDPAndRecordsTraffic(t *testing.T) {
	target := startUDPEchoServerAt(t, 0)
	targetPort := target.LocalAddr().(*net.UDPAddr).Port
	localPort := reserveUDPPorts(t, 1)[0]
	adminPort := reserveDifferentTCPPort(t, localPort)

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	manager.udpIdleTimeout = 80 * time.Millisecond
	if err := manager.Start(Config{
		AdminPort: adminPort,
		Rules: []Rule{{
			Name: "udp-rule",
			Mappings: []RuleMapping{{
				Protocol:   protocolUDP,
				LocalPort:  localPort,
				TargetHost: "127.0.0.1",
				TargetPort: targetPort,
			}},
		}},
	}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	payload := []byte("udp payload")
	response := verifyUDPForwarding(t, localPort, payload)
	records := waitForRecords(t, manager, 1)
	record := records[0]
	if record.Protocol != protocolUDP ||
		record.Upload != int64(len(payload)) ||
		record.Download != int64(len(response)) ||
		record.Result != RecordResultSuccess {
		t.Fatalf("UDP 转发记录 = %#v", record)
	}
}

func TestManagerForwardsUDPToIPv6Target(t *testing.T) {
	target, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("当前环境不支持 IPv6 回环监听: %v", err)
	}
	t.Cleanup(func() {
		_ = target.Close()
	})
	go serveUDPEcho(target)

	targetPort := target.LocalAddr().(*net.UDPAddr).Port
	localPort := reserveUDPPorts(t, 1)[0]
	adminPort := reserveDifferentTCPPort(t, localPort)

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.Start(Config{
		AdminPort: adminPort,
		Rules: []Rule{{
			Name: "udp-ipv6-target",
			Mappings: []RuleMapping{{
				Protocol:   protocolUDP,
				LocalPort:  localPort,
				TargetHost: net.IPv6loopback.String(),
				TargetPort: targetPort,
			}},
		}},
	}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	verifyUDPForwarding(t, localPort, []byte("ipv6 target"))
}

func TestManagerAllMappingStartsTCPAndUDPOnSamePort(t *testing.T) {
	targetPort := startDualProtocolEchoServer(t)
	localPort := reserveDualProtocolPort(t)
	adminPort := reserveDifferentTCPPort(t, localPort)

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	manager.udpIdleTimeout = 80 * time.Millisecond
	if err := manager.Start(Config{
		AdminPort: adminPort,
		Rules: []Rule{{
			Name: "all-rule",
			Mappings: []RuleMapping{{
				Protocol:   protocolAll,
				LocalPort:  localPort,
				TargetHost: "127.0.0.1",
				TargetPort: targetPort,
			}},
		}},
	}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	verifyForwarding(t, localPort, []byte("tcp all"))
	verifyUDPForwarding(t, localPort, []byte("udp all"))

	records := waitForRecords(t, manager, 2)
	protocols := map[string]int{}
	for _, record := range records {
		protocols[record.Protocol]++
	}
	if protocols[protocolTCP] != 1 || protocols[protocolUDP] != 1 {
		t.Fatalf("全部协议映射的记录 = %#v", records)
	}
}

func TestManagerAllowsTCPAndUDPRulesOnSamePort(t *testing.T) {
	targetPort := startDualProtocolEchoServer(t)
	localPort := reserveDualProtocolPort(t)
	adminPort := reserveDifferentTCPPort(t, localPort)

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	manager.udpIdleTimeout = 80 * time.Millisecond
	if err := manager.Start(Config{AdminPort: adminPort, Rules: []Rule{}}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	if _, err := manager.AddRule(Rule{
		Name: "tcp-rule",
		Mappings: []RuleMapping{{
			Protocol:   protocolTCP,
			LocalPort:  localPort,
			TargetHost: "127.0.0.1",
			TargetPort: targetPort,
		}},
	}); err != nil {
		t.Fatalf("添加 TCP 规则失败: %v", err)
	}
	if _, err := manager.AddRule(Rule{
		Name: "udp-rule",
		Mappings: []RuleMapping{{
			Protocol:   protocolUDP,
			LocalPort:  localPort,
			TargetHost: "127.0.0.1",
			TargetPort: targetPort,
		}},
	}); err != nil {
		t.Fatalf("添加同端口 UDP 规则失败: %v", err)
	}

	verifyForwarding(t, localPort, []byte("tcp separate"))
	verifyUDPForwarding(t, localPort, []byte("udp separate"))

	if _, err := manager.AddRule(Rule{
		Name: "all-conflict",
		Mappings: []RuleMapping{{
			Protocol:   protocolAll,
			LocalPort:  localPort,
			TargetHost: "127.0.0.1",
			TargetPort: targetPort,
		}},
	}); err == nil {
		t.Fatal("同一本地端口再添加全部协议规则应发生冲突")
	}
}

func TestManagerUDPProtectionBlocksSession(t *testing.T) {
	target := startUDPEchoServerAt(t, 0)
	targetPort := target.LocalAddr().(*net.UDPAddr).Port
	localPort := reserveUDPPorts(t, 1)[0]
	adminPort := reserveDifferentTCPPort(t, localPort)

	manager := NewManager(slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err := manager.Start(Config{
		AdminPort: adminPort,
		ProtectionRules: []ProtectionRule{{
			ID:         1,
			Conditions: []ProtectionCondition{{Type: ProtectionConditionAll}},
			OnMatch:    ProtectionBranch{Behavior: ProtectionBehaviorDeny},
			OnMiss:     ProtectionBranch{Behavior: ProtectionBehaviorPass},
		}},
		Rules: []Rule{{
			Name:              "blocked-udp",
			ProtectionRuleIDs: []int{1},
			Mappings: []RuleMapping{{
				Protocol:   protocolUDP,
				LocalPort:  localPort,
				TargetHost: "127.0.0.1",
				TargetPort: targetPort,
			}},
		}},
	}); err != nil {
		t.Fatalf("manager.Start() error = %v", err)
	}
	defer manager.Close()

	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort})
	if err != nil {
		t.Fatalf("连接 UDP 转发端口失败: %v", err)
	}
	defer client.Close()
	if err := client.SetReadDeadline(time.Now().Add(150 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write([]byte("blocked")); err != nil {
		t.Fatalf("写入 UDP 数据失败: %v", err)
	}
	if _, err := client.Read(make([]byte, 64)); err == nil {
		t.Fatal("被拦截的 UDP 会话不应收到响应")
	}

	records := waitForRecords(t, manager, 1)
	if records[0].Protocol != protocolUDP || records[0].Result != RecordResultBlocked {
		t.Fatalf("UDP 拦截记录 = %#v", records[0])
	}
}

func verifyUDPForwarding(t *testing.T, localPort int, payload []byte) []byte {
	t.Helper()
	client, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: localPort})
	if err != nil {
		t.Fatalf("连接 UDP 转发端口失败: %v", err)
	}
	defer client.Close()
	if err := client.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("写入 UDP 数据失败: %v", err)
	}
	buffer := make([]byte, 65535)
	size, err := client.Read(buffer)
	if err != nil {
		t.Fatalf("读取 UDP 响应失败: %v", err)
	}
	response := append([]byte(nil), buffer[:size]...)
	want := append([]byte("received:"), payload...)
	if !bytes.Equal(response, want) {
		t.Fatalf("UDP response = %q, want %q", response, want)
	}
	return response
}

func startUDPEchoServerAt(t *testing.T, port int) *net.UDPConn {
	t.Helper()
	connection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatalf("启动 UDP 回显服务失败: %v", err)
	}
	t.Cleanup(func() {
		_ = connection.Close()
	})
	go serveUDPEcho(connection)
	return connection
}

func serveUDPEcho(connection *net.UDPConn) {
	buffer := make([]byte, maxUDPPacketSize)
	for {
		size, clientAddress, err := connection.ReadFromUDP(buffer)
		if err != nil {
			return
		}
		response := append([]byte("received:"), buffer[:size]...)
		if _, err := connection.WriteToUDP(response, clientAddress); err != nil {
			return
		}
	}
}

func startDualProtocolEchoServer(t *testing.T) int {
	t.Helper()
	for range 100 {
		tcpListener, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcpListener.Addr().(*net.TCPAddr).Port
		udpConnection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
		if err != nil {
			_ = tcpListener.Close()
			continue
		}
		t.Cleanup(func() {
			_ = tcpListener.Close()
			_ = udpConnection.Close()
		})
		go serveTCPEcho(tcpListener)
		go serveUDPEcho(udpConnection)
		return port
	}
	t.Fatal("无法分配同时支持 TCP 和 UDP 的目标端口")
	return 0
}

func serveTCPEcho(listener net.Listener) {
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
			_, _ = connection.Write(append([]byte("received:"), data...))
		}()
	}
}

func reserveUDPPorts(t *testing.T, count int) []int {
	t.Helper()
	ports := make([]int, 0, count)
	connections := make([]*net.UDPConn, 0, count)
	for range count {
		connection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			t.Fatal(err)
		}
		connections = append(connections, connection)
		ports = append(ports, connection.LocalAddr().(*net.UDPAddr).Port)
	}
	for _, connection := range connections {
		if err := connection.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return ports
}

func reserveDualProtocolPort(t *testing.T) int {
	t.Helper()
	for range 100 {
		tcpListener, err := net.Listen("tcp4", "0.0.0.0:0")
		if err != nil {
			t.Fatal(err)
		}
		port := tcpListener.Addr().(*net.TCPAddr).Port
		udpConnection, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
		if err != nil {
			_ = tcpListener.Close()
			continue
		}
		_ = tcpListener.Close()
		_ = udpConnection.Close()
		return port
	}
	t.Fatal("无法分配同时空闲的 TCP/UDP 端口")
	return 0
}

func reserveDifferentTCPPort(t *testing.T, excluded int) int {
	t.Helper()
	for range 100 {
		port := reservePorts(t, 1)[0]
		if port != excluded {
			return port
		}
	}
	t.Fatalf("无法分配不同于 %s 的 TCP 端口", strconv.Itoa(excluded))
	return 0
}

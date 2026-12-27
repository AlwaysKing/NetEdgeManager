package forward

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"
	"time"
)

const (
	maxUDPPacketSize          = 65535
	udpSessionQueueSize       = 64
	udpBlockedCleanupInterval = 5 * time.Second
	maxUDPBlockedClients      = 4096
)

type udpSession struct {
	clientAddress net.Addr
	startedAt     time.Time
	packets       chan []byte
	activity      chan struct{}
	readErr       chan error

	upload   atomic.Int64
	download atomic.Int64
}

func (runner *ruleRunner) startUDP(parent context.Context) error {
	address := listenAddress(runner.listenPort)
	packetConn, err := net.ListenPacket(udpListenNetwork, address)
	if err != nil {
		return fmt.Errorf("流量转发 %q 监听 UDP %s 失败: %w", runner.rule.Name, address, err)
	}

	runner.ctx, runner.cancel = context.WithCancel(parent)
	runner.packetConn = packetConn
	runner.serveWG.Add(1)
	go runner.serveUDP()
	runner.logger.Info("流量转发已启动", "rule", runner.rule.Name, "protocol", "UDP", "listen", address, "target", runner.targetAddress)
	return nil
}

func (runner *ruleRunner) serveUDP() {
	defer runner.serveWG.Done()

	buffer := make([]byte, maxUDPPacketSize)
	var lastBlockedCleanup time.Time
	for {
		size, clientAddress, err := runner.packetConn.ReadFrom(buffer)
		if err != nil {
			if errors.Is(err, net.ErrClosed) || runner.ctx.Err() != nil {
				return
			}
			if netErr, ok := err.(net.Error); ok && netErr.Temporary() {
				runner.logger.Warn("读取 UDP 数据报失败，稍后重试", "rule", runner.rule.Name, "error", err)
				time.Sleep(acceptRetryDelay)
				continue
			}
			runner.logger.Error("UDP 监听已停止", "rule", runner.rule.Name, "listen", listenAddress(runner.listenPort), "error", err)
			return
		}

		now := time.Now()
		if lastBlockedCleanup.IsZero() || now.Sub(lastBlockedCleanup) >= udpBlockedCleanupInterval {
			runner.pruneUDPBlocked(now)
			lastBlockedCleanup = now
		}

		payload := make([]byte, size)
		copy(payload, buffer[:size])
		runner.dispatchUDPPacket(clientAddress, payload, now)
	}
}

func (runner *ruleRunner) dispatchUDPPacket(clientAddress net.Addr, payload []byte, now time.Time) {
	if udpAddress, ok := clientAddress.(*net.UDPAddr); ok {
		addressCopy := *udpAddress
		clientAddress = &addressCopy
	}
	key := clientAddress.String()

	runner.udpMu.Lock()
	if blockedUntil, blocked := runner.udpBlocked[key]; blocked {
		if now.Before(blockedUntil) {
			runner.udpMu.Unlock()
			return
		}
		delete(runner.udpBlocked, key)
	}
	session := runner.udpSessions[key]
	runner.udpMu.Unlock()

	if session == nil {
		allowed, reason := runner.manager.authorize(runner.rule.ProtectionRuleIDs, clientAddress)
		if !allowed {
			runner.recordBlockedUDP(clientAddress, now, reason)
			runner.markUDPBlocked(key, now.Add(runner.sessionIdleTimeout()), now)
			runner.logger.Warn("UDP 会话被防护规则拦截", "rule", runner.rule.Name, "client", key, "reason", reason)
			return
		}

		session = runner.addUDPSession(key, clientAddress, now)
		if session == nil {
			runner.logger.Debug("UDP 会话数已达上限，丢弃数据报", "rule", runner.rule.Name, "client", key, "limit", runner.sessionLimit())
			return
		}
	}

	select {
	case session.packets <- payload:
	default:
		runner.logger.Debug("UDP 会话发送队列已满，丢弃数据报", "rule", runner.rule.Name, "client", key)
	}
}

func (runner *ruleRunner) addUDPSession(key string, clientAddress net.Addr, startedAt time.Time) *udpSession {
	runner.udpMu.Lock()
	defer runner.udpMu.Unlock()
	if session := runner.udpSessions[key]; session != nil {
		return session
	}
	if len(runner.udpSessions) >= runner.sessionLimit() {
		return nil
	}

	session := &udpSession{
		clientAddress: clientAddress,
		startedAt:     startedAt,
		packets:       make(chan []byte, udpSessionQueueSize),
		activity:      make(chan struct{}, 1),
		readErr:       make(chan error, 1),
	}
	runner.udpSessions[key] = session
	runner.connWG.Add(1)
	go runner.runUDPSession(session)
	return session
}

func (runner *ruleRunner) runUDPSession(session *udpSession) {
	defer runner.connWG.Done()
	defer runner.removeUDPSession(session)

	recordID := runner.manager.logs.AddActive(ForwardRecord{
		StartedAt: session.startedAt,
		Protocol:  protocolUDP,
		RuleKey:   ForwardRuleKey(runner.rule.UID),
		RuleID:    runner.rule.ID,
		RuleName:  runner.rule.Name,
		LocalPort: runner.listenPort,
		Client:    session.clientAddress.String(),
		Target:    runner.targetAddress,
		Result:    RecordResultActive,
	}, &session.upload, &session.download)
	finishRecord := func(result string, detail string) {
		runner.manager.logs.Finish(recordID, result, detail)
	}

	if runner.ctx.Err() != nil {
		finishRecord(RecordResultClosed, "流量转发已停止")
		return
	}
	upstream, err := runner.dialer.DialContext(runner.ctx, udpDialNetwork, runner.targetAddress)
	if err != nil {
		if runner.ctx.Err() != nil {
			finishRecord(RecordResultClosed, "流量转发已停止")
			return
		}
		runner.logger.Warn("连接 UDP 目标地址失败", "rule", runner.rule.Name, "client", session.clientAddress.String(), "target", runner.targetAddress, "error", err)
		finishRecord(RecordResultFailed, err.Error())
		return
	}
	if !runner.trackConnection(upstream) {
		_ = upstream.Close()
		finishRecord(RecordResultClosed, "流量转发已停止")
		return
	}
	defer runner.untrackConnection(upstream)

	responsesDone := make(chan struct{})
	go func() {
		defer close(responsesDone)
		runner.readUDPResponses(session, upstream)
	}()

	result, detail := runner.exchangeUDPSession(session, upstream)
	_ = upstream.Close()
	<-responsesDone
	if runner.ctx.Err() != nil {
		result = RecordResultClosed
		detail = "流量转发已停止"
	}
	finishRecord(result, detail)
}

func (runner *ruleRunner) exchangeUDPSession(session *udpSession, upstream net.Conn) (string, string) {
	timeout := runner.sessionIdleTimeout()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	resetTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(timeout)
	}

	for {
		select {
		case payload := <-session.packets:
			written, err := upstream.Write(payload)
			if written > 0 {
				session.upload.Add(int64(written))
			}
			if err != nil {
				if runner.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return RecordResultClosed, "流量转发已停止"
				}
				return RecordResultFailed, err.Error()
			}
			resetTimer()
		case <-session.activity:
			resetTimer()
		case err := <-session.readErr:
			if runner.ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return RecordResultClosed, "流量转发已停止"
			}
			return RecordResultFailed, err.Error()
		case <-timer.C:
			return RecordResultSuccess, ""
		case <-runner.ctx.Done():
			return RecordResultClosed, "流量转发已停止"
		}
	}
}

func (runner *ruleRunner) readUDPResponses(session *udpSession, upstream net.Conn) {
	buffer := make([]byte, maxUDPPacketSize)
	for {
		size, err := upstream.Read(buffer)
		if size > 0 || err == nil {
			written, writeErr := runner.packetConn.WriteTo(buffer[:size], session.clientAddress)
			if written > 0 {
				session.download.Add(int64(written))
			}
			select {
			case session.activity <- struct{}{}:
			default:
			}
			if writeErr != nil {
				session.readErr <- writeErr
				return
			}
		}
		if err != nil {
			session.readErr <- err
			return
		}
	}
}

func (runner *ruleRunner) recordBlockedUDP(clientAddress net.Addr, startedAt time.Time, reason string) {
	runner.manager.logs.AddCompleted(ForwardRecord{
		StartedAt: startedAt,
		Protocol:  protocolUDP,
		RuleKey:   ForwardRuleKey(runner.rule.UID),
		RuleID:    runner.rule.ID,
		RuleName:  runner.rule.Name,
		LocalPort: runner.listenPort,
		Client:    clientAddress.String(),
		Target:    runner.targetAddress,
		Result:    RecordResultBlocked,
		Detail:    reason,
	})
}

func (runner *ruleRunner) removeUDPSession(session *udpSession) {
	key := session.clientAddress.String()
	runner.udpMu.Lock()
	if runner.udpSessions[key] == session {
		delete(runner.udpSessions, key)
	}
	runner.udpMu.Unlock()
}

func (runner *ruleRunner) pruneUDPBlocked(now time.Time) {
	runner.udpMu.Lock()
	defer runner.udpMu.Unlock()
	runner.pruneUDPBlockedLocked(now)
}

func (runner *ruleRunner) pruneUDPBlockedLocked(now time.Time) {
	for key, blockedUntil := range runner.udpBlocked {
		if !now.Before(blockedUntil) {
			delete(runner.udpBlocked, key)
		}
	}
}

func (runner *ruleRunner) markUDPBlocked(key string, blockedUntil time.Time, now time.Time) {
	runner.udpMu.Lock()
	defer runner.udpMu.Unlock()
	runner.pruneUDPBlockedLocked(now)
	if _, exists := runner.udpBlocked[key]; exists || len(runner.udpBlocked) < maxUDPBlockedClients {
		runner.udpBlocked[key] = blockedUntil
	}
}

func (runner *ruleRunner) sessionIdleTimeout() time.Duration {
	if runner.manager.udpIdleTimeout > 0 {
		return runner.manager.udpIdleTimeout
	}
	return defaultUDPSessionIdleTimeout
}

func (runner *ruleRunner) sessionLimit() int {
	if runner.manager.maxUDPSessions > 0 {
		return runner.manager.maxUDPSessions
	}
	return defaultMaxUDPSessionsPerRule
}

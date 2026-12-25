package myssh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type PingRequest struct {
	Id     string      `json:"id"`
	Config ProxyConfig `json:"config"`
}

type PingResult struct {
	Id        string `json:"id"`
	Ok        bool   `json:"ok"`
	LatencyMs int64  `json:"latencyMs"`
	Error     string `json:"error"`
	ErrorType string `json:"errorType"` // timeout|connrefused|auth|hostkey|tcpforward|tls|dns|http|other|""

	// 分段计时。冷连接时 LatencyMs = HandshakeMs + HttpMs；复用活动会话时
	// HandshakeMs = -1（未测），LatencyMs = HttpMs，避免把历史 SSH 建连成本
	// 混入已经建立连接后的稳态时延。
	//
	// 加字段是向后兼容的：pingNodes 返回的是 JSON 字符串而非 gomobile 结构体，
	// 老版本客户端解析时忽略未知键即可，**无需重新生成 AAR**。
	HandshakeMs   int64 `json:"handshakeMs"`   // TCP 建连 + SSH 握手；复用活动会话时为 -1（未测）
	HttpMs        int64 `json:"httpMs"`        // 隧道内 HTTP 往返（多次采样的中位数）
	ReusedSession bool  `json:"reusedSession"` // true 表示复用 AutoSSH 活动会话，未重新 SSH 握手
}

type pingBatch struct {
	cancel context.CancelFunc
}

var (
	pingBatchMu          sync.Mutex
	pingBatches          = make(map[string]*pingBatch)
	cancelledPingBatches = make(map[string]time.Time)
	pingBatchSeq         atomic.Uint64
)

func nextPingBatchID() string {
	return fmt.Sprintf("legacy-%d", pingBatchSeq.Add(1))
}

// registerPingBatch replaces only a previous batch with the same caller-owned ID.
func registerPingBatch(id string, cancel context.CancelFunc) *pingBatch {
	batch := &pingBatch{cancel: cancel}
	now := time.Now()
	pingBatchMu.Lock()
	pruneCancelledPingBatchesLocked(now)
	previous := pingBatches[id]
	pingBatches[id] = batch
	cancelBeforeRegister := cancelledPingBatches[id].After(now)
	delete(cancelledPingBatches, id)
	pingBatchMu.Unlock()
	if previous != nil {
		previous.cancel()
	}
	if cancelBeforeRegister {
		cancel()
	}
	return batch
}

// pruneCancelledPingBatchesLocked bounds tombstones used to close the small race
// where a caller cancels just before its synchronous PingNodes call registers.
func pruneCancelledPingBatchesLocked(now time.Time) {
	for id, expiresAt := range cancelledPingBatches {
		if !now.Before(expiresAt) {
			delete(cancelledPingBatches, id)
		}
	}
	for len(cancelledPingBatches) > 256 {
		var oldestID string
		var oldest time.Time
		for id, expiresAt := range cancelledPingBatches {
			if oldest.IsZero() || expiresAt.Before(oldest) {
				oldestID, oldest = id, expiresAt
			}
		}
		delete(cancelledPingBatches, oldestID)
	}
}

func unregisterPingBatch(id string, batch *pingBatch) {
	pingBatchMu.Lock()
	if pingBatches[id] == batch {
		delete(pingBatches, id)
	}
	pingBatchMu.Unlock()
}

// CancelPing cancels every active latency batch for backwards compatibility.
func CancelPing() {
	pingBatchMu.Lock()
	active := make([]*pingBatch, 0, len(pingBatches))
	for id, batch := range pingBatches {
		active = append(active, batch)
		delete(pingBatches, id)
	}
	clear(cancelledPingBatches)
	pingBatchMu.Unlock()
	for _, batch := range active {
		batch.cancel()
	}
}

// CancelPingBatch cancels only the batch registered under batchID.
func CancelPingBatch(batchID string) {
	pingBatchMu.Lock()
	batch := pingBatches[batchID]
	delete(pingBatches, batchID)
	if batch == nil && strings.TrimSpace(batchID) != "" {
		now := time.Now()
		pruneCancelledPingBatchesLocked(now)
		cancelledPingBatches[batchID] = now.Add(time.Minute)
		pruneCancelledPingBatchesLocked(now)
	}
	pingBatchMu.Unlock()
	if batch != nil {
		batch.cancel()
	}
}

func pingNodes(profilesJson string, targetUrl string, timeoutMs int) string {
	return pingNodesWithBatchId(profilesJson, targetUrl, timeoutMs, nextPingBatchID())
}

// pingNodesWithBatchId allows a caller to cancel its own synchronous probe without
// affecting unrelated manual, scheduled, or MCP latency batches.
func pingNodesWithBatchId(profilesJson string, targetUrl string, timeoutMs int, batchID string) string {
	if strings.TrimSpace(batchID) == "" {
		batchID = nextPingBatchID()
	}
	var reqs []PingRequest
	if err := json.Unmarshal([]byte(profilesJson), &reqs); err != nil {
		zlog.Errorf("[Latency] json unmarshal failed: %v", err)
		return "[]"
	}

	if timeoutMs <= 0 {
		timeoutMs = 8000
	}
	if strings.TrimSpace(targetUrl) == "" {
		targetUrl = "http://cp.cloudflare.com/generate_204"
	}

	zlog.Infof("[Latency] ping batch start: target=%s, timeout=%dms, count=%d", targetUrl, timeoutMs, len(reqs))

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	batch := registerPingBatch(batchID, cancel)
	defer func() {
		cancel()
		unregisterPingBatch(batchID, batch)
	}()

	resCh := make(chan PingResult, len(reqs))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)

	for _, req := range reqs {
		wg.Add(1)
		go func(r PingRequest) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				resCh <- PingResult{Id: r.Id, Ok: false, Error: ctx.Err().Error(), ErrorType: "timeout"}
				return
			}

			latency, handshakeMs, httpMs, reusedSession, err := testSingleNodeTrueLatency(ctx, r.Config, targetUrl, time.Duration(timeoutMs)*time.Millisecond)
			if err != nil {
				zlog.Errorf("[Latency] node %s failed: %v", r.Id, err)
				resCh <- PingResult{Id: r.Id, Ok: false, Error: err.Error(), ErrorType: classifyPingError(err)}
				return
			}
			if reusedSession {
				zlog.Infof("[Latency] node %s success: %d ms (reused active SSH session; http %d ms)", r.Id, latency, httpMs)
			} else {
				zlog.Infof("[Latency] node %s success: %d ms (cold handshake %d ms + http %d ms)", r.Id, latency, handshakeMs, httpMs)
			}
			resCh <- PingResult{Id: r.Id, Ok: true, LatencyMs: latency, HandshakeMs: handshakeMs, HttpMs: httpMs, ReusedSession: reusedSession}
		}(req)
	}

	wg.Wait()
	close(resCh)

	var resps []PingResult
	for resp := range resCh {
		resps = append(resps, resp)
	}

	out, _ := json.Marshal(resps)
	return string(out)
}

// activeSSHClientForConfig lends the current AutoSSH client only to an exact
// matching node configuration. Client and config are published/cleared together
// under mu, so a probe cannot accidentally borrow another node's session.
func activeSSHClientForConfig(cfg ProxyConfig) (*ssh.Client, bool) {
	mu.Lock()
	defer mu.Unlock()
	if sshClient == nil || !reflect.DeepEqual(activeSSHConfig, cfg) {
		return nil, false
	}
	return sshClient, true
}

func activeSSHClientIsCurrent(client *ssh.Client, cfg ProxyConfig) bool {
	mu.Lock()
	defer mu.Unlock()
	return client != nil && sshClient == client && reflect.DeepEqual(activeSSHConfig, cfg)
}

// testSingleNodeTrueLatency prefers the already-established AutoSSH session.
// A reused session has no SSH handshake to measure: HandshakeMs is -1 and
// LatencyMs is the steady-state tunnel HTTP RTT. Other nodes retain cold dialing.
func testSingleNodeTrueLatency(ctx context.Context, cfg ProxyConfig, targetUrl string, timeout time.Duration) (int64, int64, int64, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	if client, ok := activeSSHClientForConfig(cfg); ok {
		httpMs, err := probeSSHClientLatency(ctx, client, targetUrl, timeout)
		if err == nil {
			return httpMs, -1, httpMs, true, nil
		}
		// If AutoSSH retired this exact client while the probe was in flight,
		// the error is a session-lifecycle race, not evidence that the node is
		// unreachable. Try a replacement session once before falling back to
		// an independent cold dial.
		if activeSSHClientIsCurrent(client, cfg) {
			return 0, -1, 0, true, err
		}
		if replacement, available := activeSSHClientForConfig(cfg); available && replacement != client {
			if replacementMs, replacementErr := probeSSHClientLatency(ctx, replacement, targetUrl, timeout); replacementErr == nil {
				return replacementMs, -1, replacementMs, true, nil
			} else if activeSSHClientIsCurrent(replacement, cfg) {
				return 0, -1, 0, true, replacementErr
			}
		}
		zlog.Warnf("[Latency] borrowed SSH session was retired during probe; retrying with a fresh connection: %v", err)
	}

	start := time.Now()
	client, conn, err := DialNode(ctx, cfg, true)
	if err != nil {
		return 0, 0, 0, false, err
	}
	handshakeMs := time.Since(start).Milliseconds()
	defer conn.Close()
	defer client.Close()

	httpMs, err := probeSSHClientLatency(ctx, client, targetUrl, timeout)
	if err != nil {
		return 0, handshakeMs, 0, false, err
	}
	return handshakeMs + httpMs, handshakeMs, httpMs, false, nil
}

// probeSSHClientLatency owns only its HTTP transport and direct-tcpip channels.
// It must never close the SSH client because the caller may borrow AutoSSH.
func probeSSHClientLatency(ctx context.Context, client *ssh.Client, targetUrl string, timeout time.Duration) (int64, error) {
	targetUrl = ensureHTTPScheme(targetUrl)
	transport := newSSHLatencyHTTPTransport(client, timeout)
	defer transport.CloseIdleConnections()

	httpClient := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: timeout,
	}
	samples, err := collectProbeSamples(httpClient, ctx, targetUrl)
	if err != nil {
		return 0, err
	}
	return medianInt64(samples), nil
}

// probeSamples 是隧道内 HTTP 的采样次数：取中位数而非单次，首包的冷启动开销
// 与偶发的重传尖峰都会被滤掉。
const probeSamples = 3

// collectProbeSamples 连发 probeSamples 次探测请求，返回每次的 HTTP 往返毫秒数。
// 首包失败说明隧道根本不通，如实上报；后续样本失败只可能是预算耗尽或链路抖动，
// 丢弃后按已采到的样本收尾——否则「可用但慢」的节点会因为多采几次而被误判成
// 超时不可用。
func collectProbeSamples(client *http.Client, ctx context.Context, targetUrl string) ([]int64, error) {
	samples := make([]int64, 0, probeSamples)
	for i := 0; i < probeSamples; i++ {
		ms, err := probeOnceTimed(client, ctx, targetUrl)
		if err != nil {
			if len(samples) == 0 {
				return nil, err
			}
			break
		}
		samples = append(samples, ms)
	}
	return samples, nil
}

// newProbeRequest 构造一条探测请求。User-Agent 保持浏览器样式，避免部分站点
// （Cloudflare 等）对裸 Go client 返回非 2xx 的降级页而让探测误报节点不可用。
func newProbeRequest(ctx context.Context, targetUrl string) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", targetUrl, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Stun/Ping")
	return req, nil
}

// probeOnceTimed 经隧道发一条请求并校验状态码，返回隧道内 HTTP 往返毫秒数。
func probeOnceTimed(client *http.Client, ctx context.Context, targetUrl string) (int64, error) {
	req, err := newProbeRequest(ctx, targetUrl)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("http err: %w", err)
	}
	defer drainProbeResponse(resp)
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return 0, fmt.Errorf("status %d", resp.StatusCode)
	}
	return time.Since(start).Milliseconds(), nil
}

// drainProbeResponse 读空并关闭响应体，让底层连接回到空闲池供后续采样复用。
// 不读空的话连接会被直接关闭，每个样本又得重付建连开销，测出的就不是稳态往返。
// 读取总量由 http.Client.Timeout 兜底，无需再限流。
func drainProbeResponse(resp *http.Response) {
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
}

// medianInt64 取中位数；返回 0 样本时保持 0（调用方只在采样成功后使用）。
func medianInt64(samples []int64) int64 {
	if len(samples) == 0 {
		return 0
	}
	s := append([]int64(nil), samples...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	return s[len(s)/2]
}

func classifyPingError(err error) string {
	if err == nil {
		return ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline"), strings.Contains(msg, "context canceled"):
		return "timeout"
	case strings.Contains(msg, "connection refused"), strings.Contains(msg, "connect: "):
		return "connrefused"
	case strings.Contains(msg, "unable to authenticate"), strings.Contains(msg, "auth failed"), strings.Contains(msg, "password"), strings.Contains(msg, "private key"):
		return "auth"
	case strings.Contains(msg, "host key") && strings.Contains(msg, "mismatch"):
		return "hostkey"
	case strings.Contains(msg, "administratively prohibited"), strings.Contains(msg, "forwarding"):
		return "tcpforward"
	case strings.Contains(msg, "x509"), strings.Contains(msg, "certificate"), strings.Contains(msg, "tls"):
		return "tls"
	case strings.Contains(msg, "no such host"), strings.Contains(msg, "lookup"), strings.Contains(msg, "dns"):
		return "dns"
	case strings.Contains(msg, "status "):
		return "http"
	default:
		return "other"
	}
}

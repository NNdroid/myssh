package myssh

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// probeRTT 是可编程的 RoundTripper：按调用次序返回预设错误，其余返回 204。
type probeRTT struct {
	trips int
	errs  []error
}

func (p *probeRTT) RoundTrip(*http.Request) (*http.Response, error) {
	i := p.trips
	p.trips++
	if i < len(p.errs) && p.errs[i] != nil {
		return nil, p.errs[i]
	}
	return &http.Response{StatusCode: 204, Body: http.NoBody, Proto: "HTTP/1.1"}, nil
}

// TestMedianInt64 中位数要滤掉冷启动首包与偶发的重传尖峰。
func TestMedianInt64(t *testing.T) {
	cases := []struct {
		name string
		in   []int64
		want int64
	}{
		{"empty", nil, 0},
		{"single", []int64{300}, 300},
		{"cold_first_packet_filtered", []int64{1513, 320, 310}, 320},
		{"equal", []int64{300, 300, 300}, 300},
		{"late_spike_filtered", []int64{300, 900, 500}, 500},
		{"even_upper_median", []int64{300, 900}, 900},
	}
	for _, tc := range cases {
		if got := medianInt64(tc.in); got != tc.want {
			t.Errorf("%s: medianInt64(%v) = %d, want %d", tc.name, tc.in, got, tc.want)
		}
	}

	// 采样结果直接来自调用方，排序前必须拷贝，不能改写原切片。
	in := []int64{300, 900, 500}
	medianInt64(in)
	if !reflect.DeepEqual(in, []int64{300, 900, 500}) {
		t.Errorf("medianInt64 mutated its input: %v", in)
	}
}

// TestCollectProbeSamples 采样必须容忍后续失败：首包失败说明隧道根本不通，
// 如实上报；后续样本失败（预算耗尽或链路抖动）只截断采样。这条不变量保证
// 「可用但慢」的节点不会因为多采几次就被误判成超时不可用。
func TestCollectProbeSamples(t *testing.T) {
	ctx := context.Background()
	newClient := func(rt *probeRTT) *http.Client { return &http.Client{Transport: rt} }

	rt := &probeRTT{}
	s, err := collectProbeSamples(newClient(rt), ctx, "http://x/")
	if err != nil || len(s) != probeSamples || rt.trips != probeSamples {
		t.Fatalf("all ok: samples=%v err=%v trips=%d", s, err, rt.trips)
	}

	rt = &probeRTT{errs: []error{errors.New("boom")}}
	_, err = collectProbeSamples(newClient(rt), ctx, "http://x/")
	if err == nil {
		t.Fatal("first-sample failure must be reported")
	} else if rt.trips != 1 {
		t.Fatalf("first-sample failure: want 1 trip, got %d", rt.trips)
	}

	rt = &probeRTT{errs: []error{nil, errors.New("deadline")}}
	s, err = collectProbeSamples(newClient(rt), ctx, "http://x/")
	if err != nil || len(s) != 1 || rt.trips != 2 {
		t.Fatalf("late failure truncates: samples=%v err=%v trips=%d", s, err, rt.trips)
	}

	rt = &probeRTT{errs: []error{nil, errors.New("d"), errors.New("d")}}
	s, err = collectProbeSamples(newClient(rt), ctx, "http://x/")
	if err != nil || len(s) != 1 || rt.trips != 2 {
		t.Fatalf("stop at first late failure: samples=%v err=%v trips=%d", s, err, rt.trips)
	}

	rt = &probeRTT{errs: []error{nil, nil, errors.New("d")}}
	s, err = collectProbeSamples(newClient(rt), ctx, "http://x/")
	if err != nil || len(s) != 2 || rt.trips != 3 {
		t.Fatalf("two samples survive: samples=%v err=%v trips=%d", s, err, rt.trips)
	}
}

// TestActiveSSHClientForConfig only lends the current AutoSSH client to an
// identical node configuration. A different profile must use its own dial path.
func TestActiveSSHClientForConfig(t *testing.T) {
	mu.Lock()
	oldClient, oldConfig := sshClient, activeSSHConfig
	mu.Unlock()
	defer func() {
		mu.Lock()
		sshClient, activeSSHConfig = oldClient, oldConfig
		mu.Unlock()
	}()

	client := &ssh.Client{}
	active := ProxyConfig{
		SshAddr:          "edge.example:22",
		User:             "probe",
		TunnelType:       "xhttp",
		ProxyAddr:        "https://cdn.example",
		DnsTunnelServers: []string{"1.1.1.1:53", "8.8.8.8:53"},
	}
	mu.Lock()
	sshClient, activeSSHConfig = client, active
	mu.Unlock()

	got, ok := activeSSHClientForConfig(active)
	if !ok || got != client {
		t.Fatalf("matching config should reuse active SSH client: got=%p ok=%v", got, ok)
	}

	changed := active
	changed.DnsTunnelServers = []string{"9.9.9.9:53"}
	if got, ok := activeSSHClientForConfig(changed); ok || got != nil {
		t.Fatalf("different tunnel config must not borrow active SSH client: got=%p ok=%v", got, ok)
	}

	changed = active
	changed.Pass = "different-secret"
	if got, ok := activeSSHClientForConfig(changed); ok || got != nil {
		t.Fatalf("different SSH credentials must not borrow active SSH client: got=%p ok=%v", got, ok)
	}
}

// TestSSHHTTPTransportKeepsProbeSamplesOnOneTCPConnection guards the
// steady-state measurement path: the three HTTP samples should share the
// target connection instead of opening a fresh direct-tcpip channel each time.
func TestSSHHTTPTransportKeepsProbeSamplesOnOneTCPConnection(t *testing.T) {
	transport := newSSHLatencyHTTPTransport(&ssh.Client{}, 2*time.Second)
	defer transport.CloseIdleConnections()
	if transport.DisableKeepAlives {
		t.Fatal("latency transport must keep HTTP connections alive across samples")
	}
	oneShot := newSSHHTTPTransport(&ssh.Client{}, 2*time.Second)
	defer oneShot.CloseIdleConnections()
	if !oneShot.DisableKeepAlives {
		t.Fatal("speed-test transport must preserve one-shot HTTP connection behavior")
	}
}

// TestPingBatchCancellationIsScoped verifies cancelling one caller-owned batch
// does not cancel another concurrently active batch.
func TestPingBatchCancellationIsScoped(t *testing.T) {
	ctxA, cancelA := context.WithCancel(context.Background())
	ctxB, cancelB := context.WithCancel(context.Background())
	defer cancelA()
	defer cancelB()

	batchA := registerPingBatch("test-a", cancelA)
	batchB := registerPingBatch("test-b", cancelB)
	_ = batchA
	_ = batchB

	CancelPingBatch("test-a")
	if ctxA.Err() == nil {
		t.Fatal("target batch should be canceled")
	}
	if ctxB.Err() != nil {
		t.Fatal("unrelated batch must remain active")
	}
	unregisterPingBatch("test-b", batchB)
}

// TestCancelPingBatchBeforeRegistrationClosesStartStopRace verifies a stop
// arriving just before PingNodesWithBatchId registers is not lost.
func TestCancelPingBatchBeforeRegistrationClosesStartStopRace(t *testing.T) {
	CancelPingBatch("test-before-register")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	batch := registerPingBatch("test-before-register", cancel)
	defer unregisterPingBatch("test-before-register", batch)
	if ctx.Err() == nil {
		t.Fatal("pre-registration cancellation must cancel the next matching batch")
	}
}


// TestRetireActiveSSHClientWithdrawsOnlyTheExpectedSession verifies a retired
// client is no longer handed to latency probes, and a stale owner cannot clear
// a newer AutoSSH session.
func TestRetireActiveSSHClientWithdrawsOnlyTheExpectedSession(t *testing.T) {
	mu.Lock()
	oldClient, oldConfig := sshClient, activeSSHConfig
	mu.Unlock()
	defer func() {
		mu.Lock()
		sshClient, activeSSHConfig = oldClient, oldConfig
		mu.Unlock()
	}()

	cfg := ProxyConfig{SshAddr: "edge.example:22", User: "probe"}
	first := &ssh.Client{}
	second := &ssh.Client{}

	mu.Lock()
	sshClient, activeSSHConfig = first, cfg
	mu.Unlock()

	if !activeSSHClientIsCurrent(first, cfg) {
		t.Fatal("published client should be current")
	}
	if !retireActiveSSHClient(first) {
		t.Fatal("expected current client to be retired")
	}
	if activeSSHClientIsCurrent(first, cfg) {
		t.Fatal("retired client must no longer be current")
	}
	if got, ok := activeSSHClientForConfig(cfg); ok || got != nil {
		t.Fatalf("retired client must not be lent to probes: got=%p ok=%v", got, ok)
	}

	mu.Lock()
	sshClient, activeSSHConfig = second, cfg
	mu.Unlock()
	if retireActiveSSHClient(first) {
		t.Fatal("stale owner must not retire a replacement client")
	}
	if got, ok := activeSSHClientForConfig(cfg); !ok || got != second {
		t.Fatalf("replacement session should remain published: got=%p ok=%v", got, ok)
	}
}

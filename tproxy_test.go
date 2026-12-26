package myssh

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestTProxyConfigValidationAndJSONTags(t *testing.T) {
	valid := ProxyConfig{
		TproxyEnabled: true,
		TproxyAddr:    "127.0.0.1:12345",
		TproxyMark:    255,
		TproxyTable:   100,
		TproxyMode:    "lan",
	}
	if err := validatePerformanceConfig(valid); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}

	b, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`"tproxy_enabled":true`,
		`"tproxy_addr":"127.0.0.1:12345"`,
		`"tproxy_mark":255`,
		`"tproxy_table":100`,
		`"tproxy_mode":"lan"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("marshalled ProxyConfig missing %q: %s", want, s)
		}
	}

	for _, bad := range []ProxyConfig{
		{TproxyMark: -1},
		{TproxyTable: -1},
		{TproxyMode: "invalid"},
		{TproxyAddr: "not-a-hostport"},
	} {
		err := validatePerformanceConfig(bad)
		if err == nil || !strings.Contains(err.Error(), "must be ") {
			t.Errorf("expected permanent config error for %+v, got: %v", bad, err)
		}
	}
}

func TestBuildTProxyRulesModesAndValues(t *testing.T) {
	for _, mode := range []string{"all", "lan", "local"} {
		rules, err := BuildTProxyRules(ProxyConfig{
			TproxyAddr:  "0.0.0.0:15360",
			TproxyMark:  66,
			TproxyTable: 200,
			TproxyMode:  mode,
		})
		if err != nil {
			t.Fatalf("mode=%s unexpected error: %v", mode, err)
		}
		if rules.Port != 15360 || rules.Mark != 66 || rules.Table != 200 || rules.Mode != mode {
			t.Fatalf("unexpected rule metadata: %+v", rules)
		}
		if !strings.Contains(rules.NftSetup, "fwmark 66 table 200") || !strings.Contains(rules.NftSetup, "tproxy to :15360") {
			t.Fatalf("mode=%s nftSetup missing mark/port: %s", mode, rules.NftSetup)
		}
		if !strings.Contains(rules.IptSetup, "--on-port 15360") || !strings.Contains(rules.IptSetup, "--tproxy-mark 66/66") {
			t.Fatalf("mode=%s iptSetup missing mark/port: %s", mode, rules.IptSetup)
		}
		if mode == "lan" && strings.Contains(rules.NftSetup, "chain output") {
			t.Fatalf("lan mode should not include output chain")
		}
		if mode != "lan" && !strings.Contains(rules.NftSetup, "chain output") {
			t.Fatalf("%s mode should include output chain", mode)
		}
	}
}

func TestEffectiveTProxyMark(t *testing.T) {
	globalTProxyMark.Store(0)
	if got := effectiveTProxyMark(ProxyConfig{}); got != 0 {
		t.Fatalf("expected 0 when disabled, got %d", got)
	}
	if got := effectiveTProxyMark(ProxyConfig{TproxyEnabled: true}); got != defaultTProxyMark {
		t.Fatalf("expected default mark %d, got %d", defaultTProxyMark, got)
	}
	if got := effectiveTProxyMark(ProxyConfig{TproxyEnabled: true, TproxyMark: 42}); got != 42 {
		t.Fatalf("expected mark 42, got %d", got)
	}
	globalTProxyMark.Store(99)
	defer globalTProxyMark.Store(0)
	if got := effectiveTProxyMark(ProxyConfig{}); got != 99 {
		t.Fatalf("expected global mark 99, got %d", got)
	}
}

func TestGetTProxyStatusJSON(t *testing.T) {
	raw := GetTProxyStatusJSON()
	var st TProxyStatus
	if err := json.Unmarshal([]byte(raw), &st); err != nil {
		t.Fatalf("unmarshal status JSON: %v (%s)", err, raw)
	}
	if st.OS == "" || st.ListenAddr == "" || st.Mark == 0 || st.Table == 0 {
		t.Fatalf("unexpected default status: %+v", st)
	}
}

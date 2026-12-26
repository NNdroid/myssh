package main

import (
	"encoding/json"
	"myssh"
	"testing"
)

func TestSettingsTProxyRoundTrip(t *testing.T) {
	newTestDB(t)
	s, err := GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	s.TproxyEnabled = true
	s.TproxyAddr = "0.0.0.0:15360"
	s.TproxyMark = 123
	s.TproxyTable = 105
	s.TproxyMode = "lan"
	if err := UpdateSettings(*s); err != nil {
		t.Fatalf("UpdateSettings: %v", err)
	}
	got, err := GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if !got.TproxyEnabled || got.TproxyAddr != "0.0.0.0:15360" || got.TproxyMark != 123 || got.TproxyTable != 105 || got.TproxyMode != "lan" {
		t.Fatalf("round trip mismatch: %+v", got)
	}

	id, err := AddProfile(Profile{Name: "tp-test", SshAddr: "127.0.0.1:22"})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := BuildProxyConfigJSON(id)
	if err != nil {
		t.Fatal(err)
	}
	var cfg myssh.ProxyConfig
	if err := json.Unmarshal([]byte(encoded), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.TproxyEnabled || cfg.TproxyAddr != "0.0.0.0:15360" || cfg.TproxyMark != 123 || cfg.TproxyTable != 105 || cfg.TproxyMode != "lan" {
		t.Fatalf("ProxyConfig missing TProxy settings: %+v", cfg)
	}

	bad := *s
	bad.TproxyMode = "bogus"
	if err := UpdateSettings(bad); err == nil {
		t.Fatal("expected error for invalid tproxy_mode")
	}
}

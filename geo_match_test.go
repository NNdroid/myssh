package myssh

import (
	"encoding/json"
	"reflect"
	"testing"
)

func TestGetGeoMatchJSONReportsOnlyMatchingConfiguredTags(t *testing.T) {
	sitePath := writeRuleFile(t, "geosite.dat", buildGeoList(t, []string{"site-a", "site-b"}))
	ipPath := writeRuleFile(t, "geoip.dat", buildGeoIPList(t, []string{"CN", "private"}))

	previous := globalConfig.Load()
	globalConfig.Store(&GlobalConfig{
		GeoSiteFilePath: sitePath,
		GeoIPFilePath:   ipPath,
		DirectSiteTags:  []string{"site-a", "site-b"},
		DirectIPTags:    []string{"cn"},
	})
	t.Cleanup(func() { globalConfig.Store(previous) })

	decode := func(host string) geoMatchExport {
		t.Helper()
		var got geoMatchExport
		if err := json.Unmarshal([]byte(GetGeoMatchJSON(host)), &got); err != nil {
			t.Fatalf("GetGeoMatchJSON(%q) returned invalid JSON: %v", host, err)
		}
		return got
	}

	domain := decode("api.example-site-a.com")
	if !reflect.DeepEqual(domain.GeoSiteTags, []string{"site-a"}) {
		t.Fatalf("GeoSite tags = %v, want [site-a]", domain.GeoSiteTags)
	}
	if len(domain.GeoIPTags) != 0 {
		t.Fatalf("domain without cached IP must not invent GeoIP matches: %v", domain.GeoIPTags)
	}

	ip := decode("10.1.2.3")
	if !reflect.DeepEqual(ip.GeoIPTags, []string{"cn"}) {
		t.Fatalf("GeoIP tags = %v, want [cn]", ip.GeoIPTags)
	}
	if ip.ResolvedIP != "10.1.2.3" {
		t.Fatalf("resolved_ip = %q, want 10.1.2.3", ip.ResolvedIP)
	}

	miss := decode("8.8.8.8")
	if len(miss.GeoIPTags) != 0 || len(miss.GeoSiteTags) != 0 {
		t.Fatalf("unmatched IP must return no tags: %+v", miss)
	}
}

func TestGetGeoMatchJSONDoesNotResolveDomains(t *testing.T) {
	previous := globalConfig.Load()
	globalConfig.Store(&GlobalConfig{
		GeoSiteFilePath: "missing-geosite.dat",
		GeoIPFilePath:   "missing-geoip.dat",
		DirectSiteTags:  []string{"cn"},
		DirectIPTags:    []string{"cn"},
	})
	t.Cleanup(func() { globalConfig.Store(previous) })

	var got geoMatchExport
	if err := json.Unmarshal([]byte(GetGeoMatchJSON("unresolvable.invalid")), &got); err != nil {
		t.Fatal(err)
	}
	if got.ResolvedIP != "" || len(got.GeoIPTags) != 0 {
		t.Fatalf("lookup must not perform DNS or invent an IP: %+v", got)
	}
}

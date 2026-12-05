package myssh

import "testing"

func TestOutboundRouteLabel(t *testing.T) {
	tests := []struct {
		name  string
		route []bool
		want  string
	}{
		{name: "legacy caller remains unknown"},
		{name: "direct", route: []bool{true}, want: "direct"},
		{name: "proxy", route: []bool{false}, want: "proxy"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := outboundRouteLabel(tt.route); got != tt.want {
				t.Fatalf("outboundRouteLabel(%v) = %q, want %q", tt.route, got, tt.want)
			}
		})
	}
}

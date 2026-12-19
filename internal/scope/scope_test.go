package scope

import (
	"reflect"
	"testing"
)

func TestNewNormalizesAndDeduplicatesEntries(t *testing.T) {
	got := New([]string{" HTTPS://Example.COM:8443/path ", "*.Lab.local, 10.0.0.1"}, true)
	want := []string{"example.com", "*.lab.local", "10.0.0.1"}
	if !reflect.DeepEqual(got.Entries, want) || !got.Authorized {
		t.Fatalf("New() = %#v, want entries %#v and authorized", got, want)
	}
}

func TestRequireEnforcesAuthorizationAndMatchesScope(t *testing.T) {
	tests := []struct {
		name     string
		scope    *Scope
		target   string
		wantHost string
		wantErr  bool
	}{
		{"empty", New(nil, true), "example.com", "", true},
		{"unconfirmed", New([]string{"example.com"}, false), "example.com", "", true},
		{"exact host and port", New([]string{"example.com"}, true), "https://EXAMPLE.com:443/a", "example.com", false},
		{"wildcard subdomain", New([]string{"*.example.com"}, true), "api.example.com", "api.example.com", false},
		{"wildcard excludes apex", New([]string{"*.example.com"}, true), "example.com", "", true},
		{"CIDR", New([]string{"192.0.2.0/24"}, true), "192.0.2.42", "192.0.2.42", false},
		{"out of range", New([]string{"192.0.2.0/24"}, true), "192.0.3.1", "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, err := tt.scope.Require(tt.target)
			if (err != nil) != tt.wantErr || host != tt.wantHost {
				t.Fatalf("Require(%q) = (%q, %v), want (%q, err=%v)", tt.target, host, err, tt.wantHost, tt.wantErr)
			}
		})
	}
}

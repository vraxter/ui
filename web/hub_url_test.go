package web

import "testing"

func TestDeriveHubWebURL(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"https://hub.vraxter.io/registry", "https://hub.vraxter.io"},
		{"https://hub.corp.local:8443/registry/", "https://hub.corp.local:8443"},
		{"http://10.0.5.12:8080/registry", "http://10.0.5.12:8080"},
		{"file:///srv/vraxter/hub/registry", ""},
		{"", defaultHubWebURL},
	}
	for _, tc := range cases {
		if got := deriveHubWebURL(tc.in); got != tc.want {
			t.Fatalf("deriveHubWebURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

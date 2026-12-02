package main

import "testing"

func TestNormalizeAddr(t *testing.T) {
	t.Parallel()
	cases := []struct {
		raw     string
		hasMTLS bool
		want    string
	}{
		{"unix:///run/vraxter.sock", false, "unix:///run/vraxter.sock"},
		{"mtls://127.0.0.1:8443", true, "mtls://127.0.0.1:8443"},
		{"/run/vraxter.sock", false, "unix:///run/vraxter.sock"},
		{`C:\vraxter\vraxterd.sock`, false, "unix:///C:/vraxter/vraxterd.sock"},
		{"127.0.0.1:8443", true, "mtls://127.0.0.1:8443"},
		{"127.0.0.1:8443", false, "mtls://127.0.0.1:8443"},
	}
	for _, tc := range cases {
		if got := normalizeAddr(tc.raw, tc.hasMTLS); got != tc.want {
			t.Errorf("normalizeAddr(%q, %v) = %q, want %q", tc.raw, tc.hasMTLS, got, tc.want)
		}
	}
}

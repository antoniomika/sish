package utils

import "testing"

func TestParseAddress(t *testing.T) {
	tests := []struct {
		name      string
		addresses string
		host      string
		port      string
	}{
		{"plain", "127.0.0.1:2222", "127.0.0.1", "2222"},
		{"network prefix", "tcp6://[::1]:2222", "::1", "2222"},
		{"two plain addresses", "127.0.0.1:2222,127.0.0.1:2223", "127.0.0.1", "2222"},
		{"two addresses with a network prefix", "tcp6://[::1]:2222,tcp4://127.0.0.1:2223", "::1", "2222"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			host, port, err := ParseAddress(test.addresses)
			if err != nil {
				t.Fatalf("ParseAddress(%q): %v", test.addresses, err)
			}
			if host != test.host || port != test.port {
				t.Errorf("ParseAddress(%q) = (%q, %q), want (%q, %q)", test.addresses, host, port, test.host, test.port)
			}
		})
	}
}

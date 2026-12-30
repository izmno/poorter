package fetch

import (
	"net"
	"testing"
)

func TestSpecialUseAddresses(t *testing.T) {
	refused := []string{
		"0.0.0.0",
		"0.1.2.3",
		"10.0.0.1",
		"100.64.0.1",
		"127.0.0.1",
		"127.1.2.3",
		"169.254.169.254",
		"169.254.0.1",
		"172.16.0.1",
		"172.31.255.255",
		"192.0.0.1",
		"192.0.2.1",
		"192.88.99.1",
		"192.168.1.1",
		"198.18.0.1",
		"198.51.100.1",
		"203.0.113.1",
		"224.0.0.1",
		"239.255.255.255",
		"240.0.0.1",
		"255.255.255.255",
		"::",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:192.168.0.1",
		"::127.0.0.1",
		"64:ff9b::10.0.0.1",
		"100::1",
		"2001::1",
		"2001:2::1",
		"2001:db8::1",
		"2001:10::1",
		"2002::1",
		"fc00::1",
		"fd12:3456:789a::1",
		"fe80::1",
		"ff02::1",
		"fec0::1",
	}
	for _, raw := range refused {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("parse %s", raw)
		}
		if !specialUse(ip) {
			t.Errorf("%s was treated as public", raw)
		}
	}

	allowed := []string{
		"1.1.1.1",
		"8.8.8.8",
		"9.9.9.9",
		"::ffff:1.1.1.1",
		"2001:4860:4860::8888",
		"2606:4700:4700::1111",
	}
	for _, raw := range allowed {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("parse %s", raw)
		}
		if specialUse(ip) {
			t.Errorf("%s was treated as special-use", raw)
		}
	}
}

func TestSpecialUseRejectsNil(t *testing.T) {
	if !specialUse(nil) {
		t.Fatal("nil address was treated as public")
	}
}

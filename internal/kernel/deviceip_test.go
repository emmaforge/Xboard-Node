package kernel

import "testing"

func TestNormalizeDeviceIP(t *testing.T) {
	cases := []struct{ in, want string }{
		{"1.2.3.4", "1.2.3.4"},
		{" 1.2.3.4 ", "1.2.3.4"},
		{"2001:db8:abcd:1234:5678:9abc:def0:1234", "2001:db8:abcd:1234::"},
		{"2001:db8:abcd:1234:ffff:ffff:ffff:ffff", "2001:db8:abcd:1234::"},
		{"2001:db8:abcd:1234::1", "2001:db8:abcd:1234::"},
		{"::1", "::"},
		{"::ffff:1.2.3.4", "1.2.3.4"},
		{"not-an-ip", "not-an-ip"},
		{"", ""},
	}
	for _, c := range cases {
		if got := NormalizeDeviceIP(c.in); got != c.want {
			t.Errorf("NormalizeDeviceIP(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	// Two addresses in the same /64 must collapse to the same device key,
	// while addresses in different /64s must stay distinct.
	a := NormalizeDeviceIP("2001:db8:1:2:aaaa::1")
	b := NormalizeDeviceIP("2001:db8:1:2:bbbb::2")
	c := NormalizeDeviceIP("2001:db8:1:3::1")
	if a != b {
		t.Errorf("same /64 addresses gave different keys: %q vs %q", a, b)
	}
	if a == c {
		t.Errorf("different /64 addresses collapsed to the same key: %q", a)
	}
}

func TestDualStackDeviceCount(t *testing.T) {
	cases := []struct {
		ips  []string
		want int
	}{
		{nil, 0},
		{[]string{"198.51.100.1"}, 1},
		{[]string{"2001:db8:1:2::"}, 1},
		// One dual-stack device.
		{[]string{"198.51.100.1", "2001:db8:1:2::"}, 1},
		// Three devices, one dual-stack.
		{[]string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "2001:db8:1:2::"}, 3},
		// Two dual-stack devices.
		{[]string{"198.51.100.1", "198.51.100.2", "2001:db8:1:2::", "2001:db8:3:4::"}, 2},
		// Single-stack sharing gets no discount.
		{[]string{"198.51.100.1", "198.51.100.2", "198.51.100.3"}, 3},
		{[]string{"2001:db8:1::", "2001:db8:2::", "2001:db8:3::"}, 3},
	}
	for _, c := range cases {
		set := make(map[string]bool, len(c.ips))
		for _, ip := range c.ips {
			set[ip] = true
		}
		if got := DualStackDeviceCount(set); got != c.want {
			t.Errorf("DualStackDeviceCount(%v) = %d, want %d", c.ips, got, c.want)
		}
	}
	// Admission: limit 1, a v4 device online; its v6 side is admitted,
	// a second v4 device is not.
	online := map[string]bool{"198.51.100.1": true}
	if !DualStackAdmits(online, "2001:db8:1:2::", 1) {
		t.Error("dual-stack v6 side should be admitted at limit 1")
	}
	if DualStackAdmits(online, "198.51.100.2", 1) {
		t.Error("second v4 device should be rejected at limit 1")
	}
}

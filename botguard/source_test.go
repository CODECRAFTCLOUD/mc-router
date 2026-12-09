package botguard

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestSourceCanonicalises(t *testing.T) {
	cases := []struct {
		addr    string
		trusted bool
		key     string
		ok      bool
	}{
		{"1.2.3.4", true, "1.2.3.4", true},
		{"::ffff:1.2.3.4", true, "1.2.3.4", true},
		{"2001:db8:1:2:3:4:5:6", true, "2001:db8:1:2::/64", true},
		{"10.0.0.1", true, "", false},
		{"192.168.1.1", true, "", false},
		{"127.0.0.1", true, "", false},
		{"::1", true, "", false},
		{"fe80::1", true, "", false},
		{"169.254.1.1", true, "", false},
		{"::", true, "", false},
		{"0.0.0.0", true, "", false},
		{"fd00::1", true, "", false},
		{"1.2.3.4", false, "", false},
		{"2001:db8:1:2:3:4:5:6", false, "", false},
	}
	for _, c := range cases {
		key, ok := Source(netip.MustParseAddr(c.addr), c.trusted)
		assert.Equal(t, c.key, key, c.addr)
		assert.Equal(t, c.ok, ok, c.addr)
	}
	key, ok := Source(netip.Addr{}, true)
	assert.Equal(t, "", key)
	assert.False(t, ok, "invalid address")
}

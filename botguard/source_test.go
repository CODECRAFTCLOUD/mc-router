package botguard

import (
	"encoding/json"
	"net/netip"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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

// TestSourceVectors runs Source over the API's vectors (contract C5): the file
// is a byte-identical copy of apps/api/src/modules/lobby/source-vectors.json
// in the uniz repo, every row a trusted address.
func TestSourceVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/source_vectors.json")
	require.NoError(t, err)
	var rows []struct {
		Addr string `json:"addr"`
		Key  string `json:"key"`
		OK   bool   `json:"ok"`
	}
	require.NoError(t, json.Unmarshal(b, &rows))
	require.NotEmpty(t, rows)
	for _, r := range rows {
		addr, _ := netip.ParseAddr(r.Addr) // an unparsable address is the zero Addr
		key, ok := Source(addr, true)
		assert.Equal(t, r.OK, ok, r.Addr)
		if r.OK {
			assert.Equal(t, r.Key, key, r.Addr)
		}
	}
}

package nethernet

import (
	"context"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

const lobbySvcName = "uniz-lobby-velocity"

func lobbyWatch(t *testing.T, objs ...*core.Service) (*fake.Clientset, *RouteTable, *LobbyTable) {
	t.Helper()
	client := fake.NewClientset()
	for _, o := range objs {
		_, err := client.CoreV1().Services(b1Namespace).Create(context.Background(), o, metav1.CreateOptions{})
		require.NoError(t, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	rt, lt := NewRouteTable(), &LobbyTable{}
	require.NoError(t, WatchServices(ctx, client, b1Namespace, rt, lt, lobbySvcName))
	return client, rt, lt
}

// R25, R5-m7: the lobby Service is found by name, its pod IPs are the ready
// endpoints only, and it is never a route.
func TestLobbyServiceReadyPodsOnly(t *testing.T) {
	// Even with a serverName annotation the lobby Service never becomes a route.
	client, rt, lt := lobbyWatch(t, b1Service(lobbySvcName, b1Published(),
		core.ServicePort{Name: "minecraft", Port: 25565}, core.ServicePort{Name: "geyser", Port: 19132}))
	yes, no := true, false
	ready := b1Endpoint("10.244.5.8", &yes)
	gone := b1Endpoint("10.244.5.9", &no)
	gone.Conditions.Terminating = &yes
	b1CreateSlice(t, client, b1Slice(lobbySvcName+"-1", lobbySvcName, ready, gone))

	want := []netip.Addr{netip.MustParseAddr("10.244.5.8")}
	b1Eventually(t, func() bool { lb, _ := lt.Waiting(); return assert.ObjectsAreEqual(want, lb.PodIPs) }, "ready pods only")
	lb, ok := lt.Waiting()
	require.True(t, ok)
	assert.Equal(t, netip.MustParseAddrPort("10.96.1.7:25565"), lb.Java)
	assert.Equal(t, netip.MustParseAddrPort("10.96.1.7:19132"), lb.Signal)
	assert.Equal(t, 0, rt.count(), "the lobby Service is never in the route table")
	_, ok = rt.ByHost("survival.uniz.host")
	assert.False(t, ok)
}

func TestLobbyServiceNeedsBothPorts(t *testing.T) {
	_, _, lt := lobbyWatch(t, b1Service(lobbySvcName, nil, core.ServicePort{Name: "minecraft", Port: 25565}))
	_, ok := lt.Waiting()
	assert.False(t, ok, "no geyser port: no waiting lobby")
}

func TestLobbyServiceDeletedClearsTheLobby(t *testing.T) {
	client, _, lt := lobbyWatch(t, b1Service(lobbySvcName, nil,
		core.ServicePort{Name: "minecraft", Port: 25565}, core.ServicePort{Name: "geyser", Port: 19132}))
	_, ok := lt.Waiting()
	require.True(t, ok)
	require.NoError(t, client.CoreV1().Services(b1Namespace).Delete(context.Background(), lobbySvcName, metav1.DeleteOptions{}))
	b1Eventually(t, func() bool { _, ok := lt.Waiting(); return !ok }, "a deleted lobby Service clears the lobby")
}

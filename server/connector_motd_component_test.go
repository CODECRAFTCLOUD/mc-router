package server

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"testing"
	"time"

	"github.com/itzg/mc-router/mcproto"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
)

const testComponent = `{"text":"","extra":[{"text":"x","color":"#c96442"}]}`

// statusDescription drives one status ping at the given protocol against an
// asleep route whose plain MOTDs are asleep/loading and whose components are set
// by setComponents; loading marks a wake in progress. It returns the description.
func statusDescription(t *testing.T, protocol int32, asleep, loading string, wakeInProgress bool, asleepComponent, loadingComponent string) map[string]any {
	t.Helper()
	routes := NewRoutes(t.Context())
	downScaler := NewDownScaler(false, 5*time.Second)
	routes.WithDownScaler(downScaler)
	routes.CreateMapping("mc.example.com", "127.0.0.1:0", TestingScalingTarget("127.0.0.1:0"), noopWaker, nil, asleep, loading)
	routes.SetMOTDComponents("mc.example.com", asleepComponent, loadingComponent)

	c := NewConnector(t.Context(), routes, downScaler, discardMetricsBuilder{}.BuildConnectorMetrics(), false, false, nil, false)
	if wakeInProgress {
		c.wakingServers.Increment("mc.example.com")
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go c.acceptConnections(ln, 0)

	conn, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, writeTestPacket(conn, 0x00, func(w io.Writer) {
		_ = mcproto.WriteVarInt(w, protocol)
		_ = mcproto.WriteString(w, "mc.example.com")
		_, _ = w.Write([]byte{0x63, 0xdd})
		_ = mcproto.WriteVarInt(w, 1)
	}))
	require.NoError(t, writeTestPacket(conn, 0x00, nil))

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	frame, err := mcproto.ReadFrame(bufio.NewReader(conn), conn.RemoteAddr())
	require.NoError(t, err)
	r := bytes.NewReader(frame.Payload)
	_, err = mcproto.ReadVarInt(r)
	require.NoError(t, err)
	s, err := mcproto.ReadString(r)
	require.NoError(t, err)
	var status struct {
		Description map[string]any `json:"description"`
	}
	require.NoError(t, json.Unmarshal([]byte(s), &status))
	return status.Description
}

func parsedComponent(t *testing.T) map[string]any {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(testComponent), &m))
	return m
}

func TestStatusUsesComponentForModernClient(t *testing.T) {
	t.Run("asleep", func(t *testing.T) {
		got := statusDescription(t, 767, "§aold", "", false, testComponent, "")
		assert.Equal(t, parsedComponent(t), got)
	})
	t.Run("loading", func(t *testing.T) {
		got := statusDescription(t, 767, "§aold", "§eload", true, "", testComponent)
		assert.Equal(t, parsedComponent(t), got)
	})
	t.Run("loading without its own text falls back to the asleep pair", func(t *testing.T) {
		got := statusDescription(t, 767, "§aold", "", true, testComponent, "")
		assert.Equal(t, parsedComponent(t), got)
	})
}

func TestStatusUsesLegacyForOldClient(t *testing.T) {
	t.Run("asleep", func(t *testing.T) {
		got := statusDescription(t, 340, "§aold", "", false, testComponent, "")
		assert.Equal(t, map[string]any{"text": "§aold"}, got)
	})
	t.Run("loading", func(t *testing.T) {
		got := statusDescription(t, 340, "§aold", "§eload", true, "", testComponent)
		assert.Equal(t, map[string]any{"text": "§eload"}, got)
	})
	t.Run("734 is still legacy", func(t *testing.T) {
		got := statusDescription(t, 734, "§aold", "", false, testComponent, "")
		assert.Equal(t, map[string]any{"text": "§aold"}, got)
	})
}

func TestStatusWithoutComponentUnchanged(t *testing.T) {
	t.Run("asleep", func(t *testing.T) {
		got := statusDescription(t, 767, "§aold", "", false, "", "")
		assert.Equal(t, map[string]any{"text": "§aold"}, got)
	})
	t.Run("loading", func(t *testing.T) {
		got := statusDescription(t, 767, "§aold", "§eload", true, "", "")
		assert.Equal(t, map[string]any{"text": "§eload"}, got)
	})
	t.Run("a component without its plain text is ignored", func(t *testing.T) {
		got := statusDescription(t, 767, "§aold", "", true, "", testComponent)
		assert.Equal(t, map[string]any{"text": "§aold"}, got)
	})
}

func componentService(t *testing.T, asleepComponent, loadingComponent string) *v1.Service {
	t.Helper()
	svc := &v1.Service{}
	svc.Name, svc.Namespace = "mc-example", "default"
	svc.Spec.ClusterIP = "10.0.0.5"
	svc.Annotations = map[string]string{
		AnnotationExternalServerName:            "mc.example.com",
		AnnotationAutoScaleUp:                   "true",
		AnnotationAutoScaleAsleepMOTD:           "§aold",
		AnnotationAutoScaleLoadingMOTD:          "§eload",
		AnnotationAutoScaleAsleepMOTDComponent:  asleepComponent,
		AnnotationAutoScaleLoadingMOTDComponent: loadingComponent,
	}
	return svc
}

func TestK8s_motdComponentAnnotations(t *testing.T) {
	routes := NewRoutes(t.Context())
	w := &K8sWatcher{routesHandler: routes}
	w.handleAdd(componentService(t, testComponent, `{"text":"L"}`))
	assert.Equal(t, testComponent, routes.GetAsleepMOTDComponent("mc.example.com"))
	assert.Equal(t, `{"text":"L"}`, routes.GetLoadingMOTDComponent("mc.example.com"))

	// Moving to a customer text empties the component (the API writes "").
	w.handleUpdate(componentService(t, testComponent, `{"text":"L"}`), componentService(t, "", ""))
	assert.Equal(t, "", routes.GetAsleepMOTDComponent("mc.example.com"))
	assert.Equal(t, "", routes.GetLoadingMOTDComponent("mc.example.com"))
}

func TestInvalidComponentFallsBack(t *testing.T) {
	hook := logrustest.NewGlobal()
	defer hook.Reset()

	routes := NewRoutes(t.Context())
	w := &K8sWatcher{routesHandler: routes}
	w.handleAdd(componentService(t, "{not json", ""))
	assert.Equal(t, "", routes.GetAsleepMOTDComponent("mc.example.com"), "an invalid component is treated as absent")

	warnings := 0
	for _, e := range hook.AllEntries() {
		if e.Level.String() == "warning" && e.Data["annotation"] == AnnotationAutoScaleAsleepMOTDComponent {
			warnings++
		}
	}
	assert.Equal(t, 1, warnings)

	// The status then serves the legacy text, as with no component.
	got := statusDescription(t, 767, "§aold", "", false, routes.GetAsleepMOTDComponent("mc.example.com"), "")
	assert.Equal(t, map[string]any{"text": "§aold"}, got)
}

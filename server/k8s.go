package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pkg/errors"
	"github.com/sirupsen/logrus"
	apps "k8s.io/api/apps/v1"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

const (
	AnnotationExternalServerName   = "mc-router.itzg.me/externalServerName"
	AnnotationDefaultServer        = "mc-router.itzg.me/defaultServer"
	AnnotationAutoScaleUp          = "mc-router.itzg.me/autoScaleUp"
	AnnotationAutoScaleDown        = "mc-router.itzg.me/autoScaleDown"
	AnnotationProxyServerName      = "mc-router.itzg.me/proxyServerName"
	AnnotationAutoScaleAsleepMOTD  = "mc-router.itzg.me/autoScaleAsleepMOTD"
	AnnotationAutoScaleLoadingMOTD = "mc-router.itzg.me/autoScaleLoadingMOTD"
	AnnotationAutoScaleWaitTimeout = "mc-router.itzg.me/autoScaleWaitTimeout"
	// uniz fork: the JSON text component form of the asleep / loading MOTD, served
	// to 1.16+ clients in place of the plain annotation ("" or absent = none).
	AnnotationAutoScaleAsleepMOTDComponent  = "mc-router.itzg.me/autoScaleAsleepMOTDComponent"
	AnnotationAutoScaleLoadingMOTDComponent = "mc-router.itzg.me/autoScaleLoadingMOTDComponent"
	// wake-ux (uniz fork): per-server kick-on-wake message + wake allowlist.
	AnnotationWakeMessage          = "mc-router.itzg.me/wakeMessage"
	AnnotationAutoScaleUpAllowList = "mc-router.itzg.me/autoScaleUpAllowList"
	// AnnotationKnownGoodMint (uniz fork): "true" on the Services of funded
	// servers, whose long sessions mint known-good sources.
	AnnotationKnownGoodMint = "uniz.host/knownGoodMint"
	// AnnotationWaitingLobby (uniz fork): "on" or "maintenance" on the Service of
	// a server whose joins may go to the waiting lobby; any other value is absent.
	AnnotationWaitingLobby = "uniz.host/waitingLobby"
	// AnnotationLobbyHost (uniz fork): the server's lobby name
	// (<slug>.lobby.uniz.host), one more host of the same route.
	AnnotationLobbyHost = "uniz.host/lobbyHost"
)

// K8sWatcher is a RouteFinder that can find routes from kubernetes services.
// It also watches for stateful sets to auto-scale up/down, if enabled.
type K8sWatcher struct {
	sync.RWMutex
	config        *rest.Config
	autoScaleUp   bool
	autoScaleDown bool
	namespace     string
	// The key in mappings is a Service, and the value the StatefulSet name
	mappings      map[string]string
	routesHandler RoutesHandler
	clientset     *kubernetes.Clientset
	synced        []cache.InformerSynced
	lobbies       *Lobbies // nil: no lobby Services are looked for
}

// WithLobbies makes the Service informer also keep l's lobby Services.
func (w *K8sWatcher) WithLobbies(l *Lobbies) *K8sWatcher {
	w.lobbies = l
	return w
}

// HasSynced reports whether the informers' first lists have been delivered.
func (w *K8sWatcher) HasSynced() bool {
	for _, synced := range w.synced {
		if !synced() {
			return false
		}
	}
	return true
}

func NewK8sWatcherInCluster() (*K8sWatcher, error) {
	config, err := rest.InClusterConfig()
	if err != nil {
		return nil, errors.Wrap(err, "Unable to load in-cluster config")
	}

	return &K8sWatcher{
		config: config,
	}, nil
}

func NewK8sWatcherWithConfig(kubeConfigFile string) (*K8sWatcher, error) {
	config, err := clientcmd.BuildConfigFromFlags("", kubeConfigFile)
	if err != nil {
		return nil, errors.Wrap(err, "Could not load kube config file")
	}

	return &K8sWatcher{
		config: config,
	}, nil
}

func (w *K8sWatcher) WithAutoScale(autoScaleUp bool, autoScaleDown bool) *K8sWatcher {
	w.autoScaleUp = autoScaleUp
	w.autoScaleDown = autoScaleDown
	return w
}

func (w *K8sWatcher) WithNamespace(namespace string) *K8sWatcher {
	w.namespace = namespace
	return w
}

func (w *K8sWatcher) String() string {
	return "k8s"
}

func (w *K8sWatcher) Start(ctx context.Context, handler RoutesHandler) error {
	w.routesHandler = handler
	clientset, err := kubernetes.NewForConfig(w.config)
	if err != nil {
		return errors.Wrap(err, "Could not create kube clientset")
	}
	w.clientset = clientset

	_, serviceController := cache.NewInformerWithOptions(cache.InformerOptions{
		ListerWatcher: cache.NewListWatchFromClient(
			clientset.CoreV1().RESTClient(),
			string(core.ResourceServices),
			w.namespace,
			fields.Everything(),
		),
		ObjectType: &core.Service{},
		Handler: cache.ResourceEventHandlerFuncs{
			AddFunc:    w.handleAdd,
			DeleteFunc: w.handleDelete,
			UpdateFunc: w.handleUpdate,
		},
	})
	logrus.Debug("Starting service informer")
	go serviceController.RunWithContext(ctx)
	w.synced = append(w.synced, serviceController.HasSynced)

	w.mappings = make(map[string]string)
	if w.autoScaleUp || w.autoScaleDown {
		_, statefulSetController := cache.NewInformerWithOptions(cache.InformerOptions{
			ListerWatcher: cache.NewListWatchFromClient(
				clientset.AppsV1().RESTClient(),
				"statefulSets",
				w.namespace,
				fields.Everything(),
			),
			ObjectType: &apps.StatefulSet{},
			Handler: cache.ResourceEventHandlerFuncs{
				AddFunc:    w.handleAddStatefulSet(),
				DeleteFunc: w.handleDeleteStatefulSet(),
				UpdateFunc: w.handleUpdateStatefulSet(),
			},
		})

		logrus.Debug("Starting stateful set informer")
		go statefulSetController.RunWithContext(ctx)
		w.synced = append(w.synced, statefulSetController.HasSynced)
	}

	logrus.Info("Monitoring Kubernetes for Minecraft services")
	return nil
}

func (w *K8sWatcher) handleAddStatefulSet() func(obj any) {
	return func(obj any) {
		statefulSet, ok := obj.(*apps.StatefulSet)
		if !ok {
			return
		}
		logrus.WithField("statefulSet", infoForSts(statefulSet)).
			Debug("ADD")
		w.RLock()
		defer w.RUnlock()
		w.mappings[statefulSet.Spec.ServiceName] = statefulSet.Name
	}
}

func (w *K8sWatcher) handleUpdateStatefulSet() func(oldObj any, newObj any) {
	return func(oldObj, newObj any) {
		oldStatefulSet, ok := oldObj.(*apps.StatefulSet)
		if !ok {
			return
		}
		newStatefulSet, ok := newObj.(*apps.StatefulSet)
		if !ok {
			return
		}
		logrus.WithFields(logrus.Fields{"old": infoForSts(oldStatefulSet), "new": infoForSts(newStatefulSet)}).
			Debug("UPDATE")
		w.RLock()
		defer w.RUnlock()
		delete(w.mappings, oldStatefulSet.Spec.ServiceName)
		w.mappings[newStatefulSet.Spec.ServiceName] = newStatefulSet.Name
	}
}

func infoForSts(sts *apps.StatefulSet) string {
	return fmt.Sprintf("statefulSet{name=%s, replicas=%d, readyReplicas=%d, currentReplicas=%d, serviceName=%s}",
		sts.Name,
		sts.Status.Replicas,
		sts.Status.ReadyReplicas,
		sts.Status.CurrentReplicas,
		sts.Spec.ServiceName,
	)
}

func (w *K8sWatcher) handleDeleteStatefulSet() func(obj any) {
	return func(obj any) {
		statefulSet, ok := obj.(*apps.StatefulSet)
		if !ok {
			return
		}
		logrus.WithField("statefulSet", infoForSts(statefulSet)).
			Debug("DELETE")
		w.RLock()
		defer w.RUnlock()
		delete(w.mappings, statefulSet.Spec.ServiceName)
	}
}

// oldObj and newObj are expected to be *v1.Service
func (w *K8sWatcher) handleUpdate(oldObj any, newObj any) {
	if w.lobbies != nil {
		w.lobbies.observe(newObj)
	}
	newServices := w.extractRoutableServices(newObj)

	// Build a set of new service names for quick lookup
	newNames := make(map[string]struct{}, len(newServices))
	for _, rs := range newServices {
		if rs.externalServiceName != "" {
			newNames[rs.externalServiceName] = struct{}{}
		}
	}

	// Remove routes whose server address is no longer present in the new object
	for _, oldRS := range w.extractRoutableServices(oldObj) {
		logrus.WithFields(logrus.Fields{"old": oldRS}).Debug("UPDATE")
		if oldRS.externalServiceName != "" {
			if _, stillPresent := newNames[oldRS.externalServiceName]; !stillPresent {
				w.routesHandler.RemoveMapping(oldRS.externalServiceName)
			}
		}
	}

	// Update or create routes for new addresses; use UpdateMapping (no timer bounce)
	for _, newRS := range newServices {
		logrus.WithFields(logrus.Fields{"new": newRS}).Debug("UPDATE")
		if newRS.externalServiceName != "" {
			w.routesHandler.UpdateMapping(newRS.externalServiceName, newRS.containerEndpoint, newRS.scalingTarget, newRS.autoScaleUp, newRS.autoScaleDown, newRS.autoScaleAsleepMOTD, newRS.autoScaleLoadingMOTD)
			w.routesHandler.SetWakeConfig(newRS.externalServiceName, newRS.wakeMessage, newRS.wakeAllowlist)
			w.routesHandler.SetKnownGoodMint(newRS.externalServiceName, newRS.knownGoodMint)
			w.routesHandler.SetLobby(newRS.externalServiceName, newRS.waitingLobby, newRS.lobbyName)
		} else {
			w.routesHandler.SetDefaultRoute(newRS.containerEndpoint, newRS.scalingTarget, newRS.autoScaleUp, newRS.autoScaleDown, newRS.autoScaleAsleepMOTD, newRS.autoScaleLoadingMOTD)
		}
		w.routesHandler.SetMOTDComponents(newRS.externalServiceName, newRS.asleepMOTDComponent, newRS.loadingMOTDComponent)
	}
}

// obj is expected to be a *v1.Service
func (w *K8sWatcher) handleDelete(obj any) {
	if w.lobbies != nil {
		w.lobbies.forget(obj)
	}
	routableServices := w.extractRoutableServices(obj)
	for _, routableService := range routableServices {
		if routableService != nil {
			logrus.WithField("routableService", routableService).Debug("DELETE")

			if routableService.externalServiceName != "" {
				w.routesHandler.RemoveMapping(routableService.externalServiceName)
			} else {
				w.routesHandler.RemoveDefaultRoute()
			}
		}
	}
}

// obj is expected to be a *v1.Service
func (w *K8sWatcher) handleAdd(obj any) {
	if w.lobbies != nil {
		w.lobbies.observe(obj)
	}
	routableServices := w.extractRoutableServices(obj)
	for _, routableService := range routableServices {
		if routableService != nil {
			logrus.WithField("routableService", routableService).Debug("ADD")

			if routableService.externalServiceName != "" {
				w.routesHandler.CreateMapping(routableService.externalServiceName, routableService.containerEndpoint, routableService.scalingTarget, routableService.autoScaleUp, routableService.autoScaleDown, routableService.autoScaleAsleepMOTD, routableService.autoScaleLoadingMOTD)
				w.routesHandler.SetWakeConfig(routableService.externalServiceName, routableService.wakeMessage, routableService.wakeAllowlist)
				w.routesHandler.SetKnownGoodMint(routableService.externalServiceName, routableService.knownGoodMint)
				w.routesHandler.SetLobby(routableService.externalServiceName, routableService.waitingLobby, routableService.lobbyName)
			} else {
				w.routesHandler.SetDefaultRoute(routableService.containerEndpoint, routableService.scalingTarget, routableService.autoScaleUp, routableService.autoScaleDown, routableService.autoScaleAsleepMOTD, routableService.autoScaleLoadingMOTD)
			}
			w.routesHandler.SetMOTDComponents(routableService.externalServiceName, routableService.asleepMOTDComponent, routableService.loadingMOTDComponent)
		}
	}
}

type routableService struct {
	externalServiceName  string
	containerEndpoint    string
	scalingTarget        ScalingTarget
	autoScaleUp          WakerFunc
	autoScaleDown        SleeperFunc
	autoScaleAsleepMOTD  string
	autoScaleLoadingMOTD string
	asleepMOTDComponent  string
	loadingMOTDComponent string
	wakeMessage          string
	wakeAllowlist        []string
	knownGoodMint        bool
	waitingLobby         string // "on" | "maintenance" | ""
	lobbyName            bool   // this host is the server's lobby name
}

func (r *routableService) String() string {
	return fmt.Sprintf("routableService{externalName=%s, endpoint=%s, scalingTarget=%s, autoScaleUp=%t, autoScaleDown=%t}",
		r.externalServiceName, r.containerEndpoint, r.scalingTarget, r.autoScaleUp != nil, r.autoScaleDown != nil)
}

// obj is expected to be a *v1.Service
func (w *K8sWatcher) extractRoutableServices(obj any) []*routableService {
	service, ok := obj.(*core.Service)
	if !ok {
		return nil
	}

	routableServices := make([]*routableService, 0)
	if externalServiceName, exists := service.Annotations[AnnotationExternalServerName]; exists {
		serviceNames := SplitExternalHosts(externalServiceName)
		for _, serviceName := range serviceNames {
			routableServices = append(routableServices, w.buildDetails(service, serviceName))
		}
		// the lobby name is one more host of the same route, so it gets the
		// wake config, the mint flag and the MOTDs like every other host
		if lobbyHost := strings.TrimSpace(service.Annotations[AnnotationLobbyHost]); lobbyHost != "" {
			rs := w.buildDetails(service, lobbyHost)
			rs.lobbyName = true
			routableServices = append(routableServices, rs)
		}
		return routableServices
	} else if _, exists := service.Annotations[AnnotationDefaultServer]; exists {
		return []*routableService{w.buildDetails(service, "")}
	}

	return nil
}

func (w *K8sWatcher) buildDetails(service *core.Service, externalServiceName string) *routableService {
	clusterIp := service.Spec.ClusterIP
	if service.Spec.Type == core.ServiceTypeExternalName {
		clusterIp = service.Spec.ExternalName
	}
	mcRouterPort := ""
	mcPort := ""
	for _, p := range service.Spec.Ports {
		if p.Name == "mc-router" {
			mcRouterPort = strconv.Itoa(int(p.Port))
		}
		if p.Name == "minecraft" {
			mcPort = strconv.Itoa(int(p.Port))
		}
	}
	port := "25565"
	if len(mcRouterPort) > 0 {
		port = mcRouterPort
	} else if len(mcPort) > 0 {
		port = mcPort
	}
	endpoint := net.JoinHostPort(clusterIp, port)

	routingEndpoint := endpoint

	if proxyServerName, exists := service.Annotations[AnnotationProxyServerName]; exists && proxyServerName != "" {
		// Ensure the proxy address has a port
		if _, _, err := net.SplitHostPort(proxyServerName); err != nil {
			proxyServerName = net.JoinHostPort(proxyServerName, "25565")
		}
		routingEndpoint = proxyServerName
		// scalingTarget remains the service endpoint (already set above)
	}
	scalingTarget := NewK8sScalingTarget(service.Namespace, service.Name)

	autoScaleAsleepMOTD := ""
	autoScaleLoadingMOTD := ""
	waitTimeout := 60 * time.Second

	if asleepMOTD, exists := service.Annotations[AnnotationAutoScaleAsleepMOTD]; exists && asleepMOTD != "" {
		autoScaleAsleepMOTD = asleepMOTD
	}

	if loadingMOTD, exists := service.Annotations[AnnotationAutoScaleLoadingMOTD]; exists && loadingMOTD != "" {
		autoScaleLoadingMOTD = loadingMOTD
	}

	if timeoutStr, exists := service.Annotations[AnnotationAutoScaleWaitTimeout]; exists && timeoutStr != "" {
		if parsedTimeout, err := time.ParseDuration(timeoutStr); err == nil && parsedTimeout > 0 {
			waitTimeout = parsedTimeout
		} else {
			logrus.WithError(err).WithField("annotation", AnnotationAutoScaleWaitTimeout).WithField("value", timeoutStr).Warn("Invalid wait timeout annotation, falling back to default 60s")
		}
	}

	wakeMessage := ""
	if v, exists := service.Annotations[AnnotationWakeMessage]; exists && v != "" {
		wakeMessage = v
	}
	var wakeAllowlist []string
	if v, exists := service.Annotations[AnnotationAutoScaleUpAllowList]; exists && v != "" {
		for _, name := range strings.Split(v, ",") {
			if name = strings.TrimSpace(name); name != "" {
				wakeAllowlist = append(wakeAllowlist, name)
			}
		}
	}

	wakerFunc := w.buildScaleFunction(service, 0, 1)
	rs := &routableService{
		externalServiceName:  externalServiceName,
		containerEndpoint:    routingEndpoint,
		scalingTarget:        scalingTarget,
		autoScaleUp:          buildK8sWaker(routingEndpoint, wakerFunc, waitTimeout),
		autoScaleDown:        w.buildScaleFunction(service, 1, 0),
		autoScaleAsleepMOTD:  autoScaleAsleepMOTD,
		autoScaleLoadingMOTD: autoScaleLoadingMOTD,
		asleepMOTDComponent:  motdComponent(service, AnnotationAutoScaleAsleepMOTDComponent, autoScaleAsleepMOTD),
		loadingMOTDComponent: motdComponent(service, AnnotationAutoScaleLoadingMOTDComponent, autoScaleLoadingMOTD),
		wakeMessage:          wakeMessage,
		wakeAllowlist:        wakeAllowlist,
		knownGoodMint:        service.Annotations[AnnotationKnownGoodMint] == "true",
	}
	if v := service.Annotations[AnnotationWaitingLobby]; v == "on" || v == "maintenance" {
		rs.waitingLobby = v
	}
	return rs
}

// motdComponent returns the component annotation when it is a JSON object, the
// only form a status description takes, whose text is the plain MOTD without
// its § codes. Anything else is treated as absent: a component beside a
// different plain text is stale (an API without the component writer patched
// only the plain key) and the plain text, maybe a customer's, wins.
func motdComponent(service *core.Service, annotation string, plain string) string {
	v := service.Annotations[annotation]
	if v == "" {
		return ""
	}
	var obj map[string]any
	if err := json.Unmarshal([]byte(v), &obj); err != nil {
		logrus.WithError(err).WithField("service", service.Name).WithField("annotation", annotation).
			Warn("Invalid MOTD component annotation, serving the plain MOTD")
		return ""
	}
	if text, _ := plainChat(v); text != stripCodes(plain) {
		logrus.WithField("service", service.Name).WithField("annotation", annotation).
			Info("MOTD component does not match the plain MOTD, serving the plain MOTD")
		return ""
	}
	return v
}

func buildK8sWaker(endpoint string, scaleUp SleeperFunc, waitTimeout time.Duration) WakerFunc {
	if scaleUp == nil {
		return nil
	}
	return func(ctx context.Context) (string, error) {
		// The connector already holds the StartScaling lock before calling the waker,
		// so we go straight to scaling up without a redundant StartScaling check.
		logrus.
			WithField("endpoint", endpoint).
			Debug("Scaling up K8s StatefulSet replicas to 1")
		if err := scaleUp(ctx); err != nil {
			return "", err
		}

		logrus.
			WithField("endpoint", endpoint).
			WithField("waitTimeout", waitTimeout).
			Debug("Waiting for K8s backend to become reachable")

		return waitForBackend(ctx, endpoint, waitTimeout)
	}
}

// buildScaleFunction generates a SleeperFunc to scale StatefulSets based on specified criteria and service annotations.
// Will return nil if the service should not be auto-scaled due config or annotation.
func (w *K8sWatcher) buildScaleFunction(service *core.Service, from int32, to int32) SleeperFunc {
	// Currently, annotations can only be used to opt out of auto-scaling.
	// However, this logic is prepared also for opt-in, as it returns a `SleeperFunc` when flags are false but annotations are set to `enabled`.
	if from <= to {
		enabled, exists := service.Annotations[AnnotationAutoScaleUp]
		if exists {
			enabledBool, err := strconv.ParseBool(strings.TrimSpace(enabled))
			if err != nil {
				logrus.WithFields(logrus.Fields{"service": service.Name}).
					WithError(err).
					Warnf("invalid value for %s annotation - disabling service auto-scale-up", AnnotationAutoScaleUp)
				return nil
			}

			if !enabledBool {
				return nil
			}
		} else {
			if !w.autoScaleUp {
				return nil
			}
		}
	}
	if from >= to {
		enabled, exists := service.Annotations[AnnotationAutoScaleDown]
		if exists {
			enabledBool, err := strconv.ParseBool(strings.TrimSpace(enabled))
			if err != nil {
				logrus.WithFields(logrus.Fields{"service": service.Name}).
					WithError(err).
					Warnf("invalid value for %s annotation - disabling service auto-scale-down", AnnotationAutoScaleDown)
				return nil
			}

			if !enabledBool {
				return nil
			}
		} else {
			if !w.autoScaleDown {
				return nil
			}
		}

	}

	logrus.WithField("service", service.Name).
		WithField("from", from).
		WithField("to", to).
		Debug("Service auto-scale enabled")
	return func(ctx context.Context) error {
		serviceName := service.Name
		if statefulSetName, exists := w.mappings[serviceName]; exists {
			logrus.
				WithField("service", serviceName).
				WithField("from", from).
				WithField("to", to).
				WithField("statefulSet", statefulSetName).
				Debug("Scaling StatefulSet")

			// Get current replicas to check if scaling is needed
			if scale, err := w.clientset.AppsV1().StatefulSets(service.Namespace).GetScale(ctx, statefulSetName, meta.GetOptions{}); err == nil {
				replicas := scale.Status.Replicas
				logrus.WithFields(logrus.Fields{
					"service":     serviceName,
					"statefulSet": statefulSetName,
					"replicas":    replicas,
				}).Debug("StatefulSet of Service Replicas")

				if replicas == from {
					// Use Patch instead of Update to avoid optimistic concurrency errors
					// This doesn't require resourceVersion and is atomic
					patchData := fmt.Sprintf(`{"spec":{"replicas":%d}}`, to)
					_, err := w.clientset.AppsV1().StatefulSets(service.Namespace).Patch(
						ctx,
						statefulSetName,
						types.StrategicMergePatchType,
						[]byte(patchData),
						meta.PatchOptions{},
					)
					if err == nil {
						logrus.WithFields(logrus.Fields{
							"service":     serviceName,
							"statefulSet": statefulSetName,
							"replicas":    replicas,
						}).Infof("StatefulSet Replicas Autoscaled from %d to %d", from, to)
						return nil
					}

					// Fallback to UpdateScale if Patch fails due to RBAC permissions
					// This maintains backward compatibility with existing RBAC configurations
					if strings.Contains(err.Error(), "forbidden") {
						logrus.WithFields(logrus.Fields{
							"service":     serviceName,
							"statefulSet": statefulSetName,
						}).Warn("Patch operation forbidden - falling back to UpdateScale. Consider updating RBAC to allow 'patch' verb for better concurrency handling")

						scale.Spec.Replicas = to
						if _, updateErr := w.clientset.AppsV1().StatefulSets(service.Namespace).UpdateScale(
							ctx,
							statefulSetName,
							scale,
							meta.UpdateOptions{},
						); updateErr == nil {
							logrus.WithFields(logrus.Fields{
								"service":     serviceName,
								"statefulSet": statefulSetName,
								"replicas":    replicas,
							}).Infof("StatefulSet Replicas Autoscaled from %d to %d (via UpdateScale fallback)", from, to)
							return nil
						} else {
							return errors.Wrapf(updateErr, "UpdateScale fallback for Replicas=%d failed for StatefulSet: %s", to, statefulSetName)
						}
					}

					return errors.Wrapf(err, "Patch for Replicas=%d failed for StatefulSet: %s", to, statefulSetName)
				}
				// Replicas already at desired state
				return nil
			} else {
				return fmt.Errorf("GetScale failed for StatefulSet %s: %w", statefulSetName, err)
			}
		}
		logrus.WithField("service", serviceName).Warn("Service has no StatefulSet associated - skipping scaling")
		return nil
	}
}

type K8sScalingTarget struct {
	ScalingIndicator
	namespace   string
	serviceName string
}

func NewK8sScalingTarget(namespace string, serviceName string) *K8sScalingTarget {
	return &K8sScalingTarget{
		ScalingIndicator: ScalingIndicator{scaling: &atomic.Bool{}},
		namespace:        namespace,
		serviceName:      serviceName,
	}
}

func (t *K8sScalingTarget) String() string {
	if t == nil {
		return ""
	}
	return fmt.Sprintf("k8s{serviceName=%s, namespace=%s}", t.serviceName, t.namespace)
}

func (t *K8sScalingTarget) ScalingKey() string {
	return t.namespace + ":" + t.serviceName
}

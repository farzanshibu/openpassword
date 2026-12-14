// Command operator syncs OpenPassword secrets into Kubernetes Secrets through an opw connect server
// (see docs/infrastructure.md). It does no cryptography: the Connect server decrypts.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"flag"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metrics "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	opw "github.com/farzanshibu/openpassword/integrations/go"
	"github.com/farzanshibu/openpassword/integrations/kubernetes/api/v1alpha1"
	"github.com/farzanshibu/openpassword/integrations/kubernetes/internal/controller"
)

func main() {
	connectURL := flag.String("connect-url", "", "address of the opw connect server (required)")
	caFile := flag.String("connect-ca-file", "", "certificate authority of a TLS proxy in front of Connect")
	namespaces := flag.String("watch-namespaces", "", "comma-separated namespaces; empty watches the whole cluster")
	probes := flag.String("health-probe-bind-address", ":8081", "address of /healthz and /readyz")
	plainHTTP := flag.Bool("connect-allow-http", false, "allow an http:// connect-url that isn't a Service of the cluster (*.svc)")
	flag.Parse()
	ctrl.SetLogger(zap.New())
	if err := run(*connectURL, *caFile, *namespaces, *probes, *plainHTTP); err != nil {
		ctrl.Log.Error(err, "operator stopped")
		os.Exit(1)
	}
}

// inCluster: the address of a Service, which stays on the cluster's network.
func inCluster(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.TrimSuffix(u.Hostname(), ".")
	return strings.HasSuffix(host, ".svc") || strings.HasSuffix(host, ".svc.cluster.local")
}

func run(connectURL, caFile, namespaces, probes string, plainHTTP bool) error {
	plainHTTP = plainHTTP || inCluster(connectURL)
	// fail at start, not in every resource's status
	var clientOptions []opw.Option
	if plainHTTP {
		clientOptions = append(clientOptions, opw.WithPlainHTTP())
	}
	if _, err := opw.New(connectURL, "opwc_check", clientOptions...); err != nil {
		return fmt.Errorf("--connect-url: %w", err)
	}
	// a proxy from the environment would see secrets sent over plain HTTP
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return fmt.Errorf("no certificate in %s", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}

	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		return err
	}
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		return err
	}
	var cacheOptions cache.Options
	if namespaces != "" {
		cacheOptions.DefaultNamespaces = map[string]cache.Config{}
		for _, n := range strings.Split(namespaces, ",") {
			cacheOptions.DefaultNamespaces[strings.TrimSpace(n)] = cache.Config{}
		}
	}
	mgr, err := ctrl.NewManager(ctrl.GetConfigOrDie(), ctrl.Options{
		Scheme: scheme,
		Cache:  cacheOptions,
		// Secrets are read one by one: the operator has no list or watch permission on them, and keeps none in memory
		Client:                 client.Options{Cache: &client.CacheOptions{DisableFor: []client.Object{&corev1.Secret{}}}},
		Metrics:                metrics.Options{BindAddress: "0"},
		HealthProbeBindAddress: probes,
	})
	if err != nil {
		return err
	}
	r := &controller.Reconciler{Client: mgr.GetClient(), ConnectURL: connectURL, PlainHTTP: plainHTTP, HTTPClient: &http.Client{Transport: transport, Timeout: 30 * time.Second}}
	if err := r.SetupWithManager(mgr); err != nil {
		return err
	}
	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return err
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return err
	}
	return mgr.Start(ctrl.SetupSignalHandler())
}

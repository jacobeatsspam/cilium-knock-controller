package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"cilium-knock-controller/internal/controller"
	"cilium-knock-controller/internal/knock"
	"cilium-knock-controller/internal/policy"
	"k8s.io/apimachinery/pkg/util/validation"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

var version = "dev"
var commit = "unknown"

func run(ctx context.Context) error {
	if len(os.Args) == 2 && os.Args[1] == "--version" {
		fmt.Printf("cilium-knock-controller %s (commit %s)\n", version, commit)
		return nil
	}
	if len(os.Args) == 2 && os.Args[1] == "--healthcheck" {
		client := http.Client{Timeout: 3 * time.Second}
		resp, err := client.Get("http://127.0.0.1:8080/healthz")
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			return fmt.Errorf("healthz returned HTTP %d", resp.StatusCode)
		}
		return nil
	}
	if len(os.Args) != 1 {
		return errors.New("usage: controller [--healthcheck | --version]")
	}
	var config *rest.Config
	var err error
	if path := os.Getenv("KUBECONFIG"); path != "" {
		config, err = clientcmd.BuildConfigFromFlags("", path)
	} else {
		config, err = rest.InClusterConfig()
	}
	if err != nil {
		return err
	}
	config.Timeout = 5 * time.Second
	config.QPS, config.Burst = 25, 50
	client, err := dynamic.NewForConfig(config)
	if err != nil {
		return err
	}
	podNamespace := os.Getenv("POD_NAMESPACE")
	if len(validation.IsDNS1123Label(podNamespace)) != 0 {
		return errors.New("POD_NAMESPACE must name the namespace containing knock-grants")
	}
	publisher, err := policy.New(client, os.Getenv("GATEWAY_CLASS"), os.Getenv("KNOCK_ALWAYS_ALLOWED_CIDRS"))
	if err != nil {
		return err
	}
	control := controller.New(client, podNamespace, publisher)
	watchConfig := rest.CopyConfig(config)
	watchConfig.Timeout = 0
	watchClient, err := dynamic.NewForConfig(watchConfig)
	if err != nil {
		return err
	}
	var hops []netip.Prefix
	if raw := os.Getenv("KNOCK_TRUSTED_GATEWAY_IPS"); raw != "" {
		for _, value := range strings.Split(raw, ",") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
			if err != nil {
				return fmt.Errorf("KNOCK_TRUSTED_GATEWAY_IPS: %w", err)
			}
			hops = append(hops, prefix)
		}
	}
	handler, err := knock.NewHandler(control, knock.ProxyConfig{
		Secret:       os.Getenv("KNOCK_PROXY_SECRET"),
		GatewayCIDRs: hops,
		XFFMode:      os.Getenv("KNOCK_XFF_MODE"),
	}, os.Getenv("KNOCK_REDIRECT_URLS"), os.Getenv("KNOCK_GRANT_DURATIONS"))
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.Handle("/", handler)
	serving := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}
	mux.HandleFunc("GET /healthz", serving)
	mux.HandleFunc("GET /readyz", serving)
	server := &http.Server{
		Addr: ":8080", Handler: mux, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: time.Minute,
	}
	go control.WatchGrants(ctx, watchClient, podNamespace)
	go control.Run(ctx)
	stopped := make(chan error, 1)
	go func() { stopped <- server.ListenAndServe() }()
	select {
	case err := <-stopped:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	if err := run(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("controller stopped", "error", err)
		os.Exit(1)
	}
}

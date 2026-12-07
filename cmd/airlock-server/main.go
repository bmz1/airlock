package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"

	"github.com/bmz1/airlock/internal/api"
	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/mcpserver"
	"github.com/bmz1/airlock/internal/provider"
	"github.com/bmz1/airlock/internal/proxy"
	"github.com/bmz1/airlock/internal/reaper"
	"github.com/bmz1/airlock/internal/store"
)

func main() {
	insecureDev := flag.Bool("insecure-dev", false, "Allow running without AIRLOCK_API_KEY (local development only)")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger, *insecureDev); err != nil {
		logger.Error("airlock-server exited with error", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger, insecureDev bool) error {
	addr := cmp.Or(os.Getenv("AIRLOCK_ADDR"), "127.0.0.1:8088")
	dbPath := cmp.Or(os.Getenv("AIRLOCK_DB"), "./airlock.db")
	providerKind := cmp.Or(os.Getenv("AIRLOCK_PROVIDER"), "local")
	apiKey := os.Getenv("AIRLOCK_API_KEY")
	tenantKeys := parseTenantKeys(os.Getenv("AIRLOCK_TENANT_KEYS"))
	publicPreview := os.Getenv("AIRLOCK_PUBLIC_PREVIEW") == "true"
	enablePathPreview := os.Getenv("AIRLOCK_ENABLE_PATH_PREVIEW") == "true"
	localAllowPreview := os.Getenv("AIRLOCK_LOCAL_ALLOW_PREVIEW") == "true"
	previewDomain := cmp.Or(os.Getenv("AIRLOCK_PREVIEW_DOMAIN"), "preview.airlock.local")
	previewScheme := cmp.Or(os.Getenv("AIRLOCK_PREVIEW_SCHEME"), "http")
	allowedHosts := splitCSV(os.Getenv("AIRLOCK_ALLOWED_HOSTS"))
	allowedOrigins := splitCSV(os.Getenv("AIRLOCK_ALLOWED_ORIGINS"))

	maxActiveSandboxes := 0
	if rawMax := strings.TrimSpace(os.Getenv("AIRLOCK_MAX_ACTIVE_SANDBOXES")); rawMax != "" {
		n, err := strconv.Atoi(rawMax)
		if err != nil || n < 0 {
			return fmt.Errorf("invalid AIRLOCK_MAX_ACTIVE_SANDBOXES %q", rawMax)
		}
		maxActiveSandboxes = n
	}

	mountSTSDurationSec := 0
	if rawDur := strings.TrimSpace(os.Getenv("AIRLOCK_MOUNT_STS_DURATION_SEC")); rawDur != "" {
		n, err := strconv.Atoi(rawDur)
		if err != nil || n < 900 || n > provider.AWSMaxMicroVMDurationSec {
			return fmt.Errorf("invalid AIRLOCK_MOUNT_STS_DURATION_SEC %q (must be 900..%d)", rawDur, provider.AWSMaxMicroVMDurationSec)
		}
		mountSTSDurationSec = n
	}

	// Fail closed on authentication unless --insecure-dev is explicitly enabled in local mode.
	authCfg := api.AuthConfig{
		APIKey:     apiKey,
		TenantKeys: tenantKeys,
	}
	if authCfg.APIKey == "" && len(authCfg.TenantKeys) == 0 {
		switch {
		case insecureDev && providerKind == "local":
			authCfg.AllowUnauthenticated = true
			logger.Warn("running in --insecure-dev mode without authentication; NEVER expose beyond localhost")
		case providerKind == "local":
			ephemeralKey := "airlock_dev_" + rand.Text()
			authCfg.APIKey = ephemeralKey
			logger.Warn("AIRLOCK_API_KEY unset; generated ephemeral dev bearer token", "bearer_token", ephemeralKey)
		default:
			return errors.New("AIRLOCK_API_KEY or AIRLOCK_TENANT_KEYS is required (fail-closed)")
		}
	}

	// Default Host allowlist prevents DNS rebinding when AIRLOCK_ALLOWED_HOSTS is unset.
	if len(allowedHosts) == 0 {
		allowedHosts = defaultAllowedHosts(addr)
	}

	st, err := store.NewSQLiteStore(dbPath)
	if err != nil {
		return fmt.Errorf("initialize sqlite store: %w", err)
	}
	defer st.Close()

	var (
		prov      provider.Provider
		closeProv func()
	)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	switch providerKind {
	case "aws":
		awsCfg, err := awsconfig.LoadDefaultConfig(ctx)
		if err != nil {
			return fmt.Errorf("load AWS config: %w", err)
		}
		prov = provider.NewAWSMicroVMProvider(provider.AWSConfig{
			AWSConfig:               awsCfg,
			DefaultImageIdentifier:  os.Getenv("AIRLOCK_AWS_IMAGE"),
			ExecutionRoleARN:        os.Getenv("AIRLOCK_AWS_EXECUTION_ROLE_ARN"),
			MountAssumeRoleARN:      os.Getenv("AIRLOCK_MOUNT_ROLE_ARN"),
			MountSTSDurationSec:     mountSTSDurationSec,
			SnapshotBucket:          os.Getenv("AIRLOCK_SNAPSHOT_BUCKET"),
			EgressNetworkConnectors: splitCSV(os.Getenv("AIRLOCK_EGRESS_CONNECTORS")),
			AllowedS3FileSystems:    splitCSV(os.Getenv("AIRLOCK_ALLOWED_S3FILES_IDS")),
		})
		closeProv = func() {}
	case "local":
		lp, err := provider.NewLocalProvider(os.Getenv("AIRLOCK_LOCAL_DIR"), logger)
		if err != nil {
			return fmt.Errorf("start local provider: %w", err)
		}
		lp.SetAllowPreview(localAllowPreview)
		prov = lp
		closeProv = lp.Close
	default:
		return fmt.Errorf("unsupported AIRLOCK_PROVIDER %q (expected 'aws' or 'local')", providerKind)
	}
	defer closeProv()

	svc := core.NewSandboxService(st, prov, core.ServiceConfig{
		PreviewBaseDomain:  previewDomain,
		PreviewScheme:      previewScheme,
		DefaultImage:       os.Getenv("AIRLOCK_AWS_IMAGE"),
		AllowedImages:      splitCSV(os.Getenv("AIRLOCK_ALLOWED_IMAGES")),
		MaxActiveSandboxes: maxActiveSandboxes,
		Logger:             logger,
	})

	// Start background reaper and await its exit before closing the store on shutdown.
	rp := reaper.New(st, svc, 30*time.Second, logger)
	var bgWG sync.WaitGroup
	bgWG.Go(func() { rp.Run(ctx) })

	restSrv := api.NewServerWithAuth(svc, authCfg, logger)
	mcpHandler := api.RequireAuth(authCfg, mcpserver.NewStreamableHandler(svc, logger))
	previewProxy := proxy.NewPreviewProxy(svc, previewDomain, logger)

	previewAuthCfg := authCfg
	if publicPreview {
		previewAuthCfg = api.AuthConfig{AllowUnauthenticated: true}
	}

	root := http.NewServeMux()
	// Expose /healthz outside HostAndOriginGuard so ALB/ECS/K8s pod-IP health probes succeed.
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	root.Handle("/mcp", api.HostAndOriginGuard(allowedHosts, allowedOrigins, mcpHandler))
	if enablePathPreview {
		// Disabled by default to avoid same-origin XSS between preview apps and Control Plane APIs.
		pathPreviewHandler := api.RequireAuth(previewAuthCfg, http.HandlerFunc(previewProxy.ServePathProxy))
		root.Handle("/preview/{id}/{port}", pathPreviewHandler)
		root.Handle("/preview/{id}/{port}/{rest...}", pathPreviewHandler)
	}
	root.Handle("/", api.HostAndOriginGuard(allowedHosts, allowedOrigins, restSrv.Routes()))

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sbID, port, ok := previewProxy.MatchHost(r.Host); ok {
			hostHandler := api.RequireAuth(previewAuthCfg, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				previewProxy.ServeHostProxy(w, r, sbID, port)
			}))
			hostHandler.ServeHTTP(w, r)
			return
		}
		root.ServeHTTP(w, r)
	})

	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("airlock-server listening",
			"addr", addr,
			"provider", providerKind,
			"rest", "/v2/sandboxes",
			"mcp_streamable_http", "/mcp",
			"path_preview_enabled", enablePathPreview,
		)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("airlock-server shutting down")
	case err := <-errCh:
		runErr = err
		stop()
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	if err := httpSrv.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = fmt.Errorf("http shutdown: %w", err)
	}
	bgWG.Wait()
	return runErr
}

func defaultAllowedHosts(addr string) []string {
	hosts := []string{"localhost", "127.0.0.1", "::1"}
	if h, _, err := net.SplitHostPort(addr); err == nil {
		trimmed := strings.TrimSpace(h)
		if trimmed != "" && trimmed != "0.0.0.0" && trimmed != "::" {
			hosts = append(hosts, trimmed)
		}
	}
	return hosts
}

func parseTenantKeys(raw string) map[string]string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	out := make(map[string]string)
	for entry := range strings.SplitSeq(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		token, tenantID, ok := strings.Cut(entry, "=")
		token = strings.TrimSpace(token)
		tenantID = strings.TrimSpace(tenantID)
		if ok && token != "" && tenantID != "" {
			out[token] = tenantID
		}
	}
	return out
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	var out []string
	for p := range strings.SplitSeq(s, ",") {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

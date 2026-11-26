package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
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
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("airlock-server exited with error", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	addr := cmp.Or(os.Getenv("AIRLOCK_ADDR"), ":8088")
	dbPath := cmp.Or(os.Getenv("AIRLOCK_DB"), "./airlock.db")
	providerKind := cmp.Or(os.Getenv("AIRLOCK_PROVIDER"), "local")
	apiKey := os.Getenv("AIRLOCK_API_KEY")
	publicPreview := os.Getenv("AIRLOCK_PUBLIC_PREVIEW") == "true"
	previewDomain := cmp.Or(os.Getenv("AIRLOCK_PREVIEW_DOMAIN"), "preview.airlock.local")
	previewScheme := cmp.Or(os.Getenv("AIRLOCK_PREVIEW_SCHEME"), "http")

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
			SnapshotBucket:          os.Getenv("AIRLOCK_SNAPSHOT_BUCKET"),
			EgressNetworkConnectors: splitCSV(os.Getenv("AIRLOCK_EGRESS_CONNECTORS")),
			AllowedS3Buckets:        splitCSV(os.Getenv("AIRLOCK_ALLOWED_S3_BUCKETS")),
		})
		closeProv = func() {}
	case "local":
		lp, err := provider.NewLocalProvider(os.Getenv("AIRLOCK_LOCAL_DIR"), logger)
		if err != nil {
			return fmt.Errorf("start local provider: %w", err)
		}
		prov = lp
		closeProv = lp.Close
	default:
		return fmt.Errorf("unsupported AIRLOCK_PROVIDER %q (expected 'aws' or 'local')", providerKind)
	}
	defer closeProv()

	svc := core.NewSandboxService(st, prov, core.ServiceConfig{
		PreviewBaseDomain: previewDomain,
		PreviewScheme:     previewScheme,
		DefaultImage:      os.Getenv("AIRLOCK_AWS_IMAGE"),
		Logger:            logger,
	})

	// Start background reaper and await its exit before closing the store on shutdown.
	rp := reaper.New(st, svc, 30*time.Second, logger)
	var bgWG sync.WaitGroup
	bgWG.Go(func() { rp.Run(ctx) })

	restSrv := api.NewServer(svc, apiKey, logger)
	mcpHandler := api.RequireBearer(apiKey, mcpserver.NewStreamableHandler(svc, logger))
	previewProxy := proxy.NewPreviewProxy(svc, previewDomain, logger)

	previewAuthKey := apiKey
	if publicPreview {
		previewAuthKey = ""
	}
	pathPreviewHandler := api.RequireBearer(previewAuthKey, http.HandlerFunc(previewProxy.ServePathProxy))

	root := http.NewServeMux()
	root.Handle("/mcp", mcpHandler)
	root.Handle("/preview/{id}/{port}", pathPreviewHandler)
	root.Handle("/preview/{id}/{port}/{rest...}", pathPreviewHandler)
	root.Handle("/", restSrv.Routes())

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if sbID, port, ok := previewProxy.MatchHost(r.Host); ok {
			hostHandler := api.RequireBearer(previewAuthKey, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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

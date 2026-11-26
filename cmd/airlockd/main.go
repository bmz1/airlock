package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/bmz1/airlock/internal/guest"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if err := run(logger); err != nil {
		logger.Error("airlockd exited with error", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	dataAddr := cmp.Or(os.Getenv("AIRLOCK_DATA_ADDR"), ":8080")
	hookAddr := cmp.Or(os.Getenv("AIRLOCK_HOOK_ADDR"), ":9000")
	workspaceDir := cmp.Or(os.Getenv("AIRLOCK_WORKSPACE"), "/workspace")
	mountDir := cmp.Or(os.Getenv("AIRLOCK_MOUNT_DIR"), "/mnt/s3")
	sandboxUser := cmp.Or(os.Getenv("AIRLOCK_SANDBOX_USER"), "sandbox")
	daemonSecret := os.Getenv("AIRLOCK_DAEMON_SECRET")

	srv, err := guest.NewServer(guest.Config{
		WorkspaceDir: workspaceDir,
		BaseMountDir: mountDir,
		SandboxUser:  sandboxUser,
		DaemonSecret: daemonSecret,
		Logger:       logger,
	})
	if err != nil {
		return fmt.Errorf("init guest server: %w", err)
	}

	// Block the unprivileged sandbox UID from reaching airlockd's data (:8080) and hook (:9000) ports.
	if err := guest.InstallLoopbackGuard(sandboxUser, parseAddrPort(dataAddr, 8080), parseAddrPort(hookAddr, 9000)); err != nil {
		srv.Shutdown(context.Background())
		return fmt.Errorf("install local port guard: %w", err)
	}

	dataHTTP := &http.Server{
		Addr:              dataAddr,
		Handler:           srv.DataHandler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	hookHTTP := &http.Server{
		Addr:              hookAddr,
		Handler:           srv.HookHandler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 2)
	go func() {
		logger.Info("airlockd data server listening", "addr", dataAddr, "workspace", workspaceDir)
		if err := dataHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("data server: %w", err)
		}
	}()
	go func() {
		logger.Info("airlockd lifecycle hook server listening", "addr", hookAddr)
		if err := hookHTTP.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("hook server: %w", err)
		}
	}()

	var runErr error
	select {
	case <-ctx.Done():
		logger.Info("airlockd shutting down")
	case err := <-errCh:
		runErr = err
		stop()
	}

	// Drain HTTP servers first so no new commands/mounts start while tearing down.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := dataHTTP.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	if err := hookHTTP.Shutdown(shutdownCtx); err != nil && runErr == nil {
		runErr = err
	}
	srv.Shutdown(shutdownCtx)
	return runErr
}

func parseAddrPort(addr string, fallback int) int {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fallback
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return fallback
	}
	return p
}

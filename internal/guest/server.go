package guest

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"sync"

	"github.com/bmz1/airlock/internal/protocol"
)

const (
	maxJSONBodyBytes = 4 << 20   // 4 MiB
	maxTarBodyBytes  = 128 << 20 // 128 MiB
)

// Server hosts both the AWS Lambda MicroVM lifecycle hook router (:9000)
// and the authenticated data-plane daemon router (:8080).
type Server struct {
	logger       *slog.Logger
	workspaceDir string

	mu            sync.RWMutex
	sandboxID     string
	daemonSecret  string
	runSealed     bool
	runInProgress bool

	procs     *ProcessManager
	fs        *FSManager
	mounts    *MountManager
	snapshots *SnapshotManager
}

// Config configures an airlockd guest server.
type Config struct {
	WorkspaceDir string
	BaseMountDir string
	SandboxUser  string
	DaemonSecret string
	Logger       *slog.Logger
}

// NewServer constructs a guest Server instance confined to WorkspaceDir via os.Root.
func NewServer(cfg Config) (*Server, error) {
	wsDir := cmp.Or(cfg.WorkspaceDir, "/workspace")
	logger := cfg.Logger
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}

	fsMgr, err := NewFSManager(wsDir, cfg.SandboxUser)
	if err != nil {
		return nil, err
	}

	return &Server{
		logger:       logger,
		workspaceDir: fsMgr.workspaceDir,
		daemonSecret: cfg.DaemonSecret,
		procs:        NewProcessManager(fsMgr, cfg.SandboxUser),
		fs:           fsMgr,
		mounts:       NewMountManager(cfg.BaseMountDir, cfg.SandboxUser),
		snapshots:    NewSnapshotManager(fsMgr),
	}, nil
}

// HookHandler returns the HTTP handler for AWS Lambda MicroVM lifecycle hooks (:9000).
// IMPORTANT: Never include port 9000 in CreateMicrovmAuthToken allowedPorts.
func (s *Server) HookHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /aws/lambda-microvms/runtime/v1/ready", s.handleReady)
	mux.HandleFunc("POST /aws/lambda-microvms/runtime/v1/validate", s.handleReady)
	mux.HandleFunc("POST /aws/lambda-microvms/runtime/v1/run", s.handleRunHook)
	mux.HandleFunc("POST /aws/lambda-microvms/runtime/v1/suspend", s.handleSuspendHook)
	mux.HandleFunc("POST /aws/lambda-microvms/runtime/v1/resume", s.handleResumeHook)
	mux.HandleFunc("POST /aws/lambda-microvms/runtime/v1/terminate", s.handleTerminateHook)
	return mux
}

// DataHandler returns the HTTP handler for Control Plane -> airlockd operations (:8080).
func (s *Server) DataHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})

	authed := http.NewServeMux()
	// Command execution
	authed.HandleFunc("POST /cmd", s.handleExec)
	authed.HandleFunc("GET /cmd/{cmdId}", s.handleGetCmd)
	authed.HandleFunc("GET /cmd/{cmdId}/logs", s.handleStreamCmdLogs)
	authed.HandleFunc("POST /cmd/{cmdId}/kill", s.handleKillCmd)

	// Filesystem
	authed.HandleFunc("POST /fs/write", s.handleWriteTarGz)
	authed.HandleFunc("POST /fs/write-json", s.handleWriteJSON)
	authed.HandleFunc("POST /fs/read", s.handleReadFile)
	authed.HandleFunc("POST /fs/mkdir", s.handleMkdir)
	authed.HandleFunc("GET /fs/list", s.handleListDir)

	// S3 Files Mounts
	authed.HandleFunc("GET /mounts", s.handleListMounts)
	authed.HandleFunc("POST /mounts", s.handleMount)
	authed.HandleFunc("DELETE /mounts/{alias}", s.handleUnmount)

	// Snapshots
	authed.HandleFunc("POST /snapshot/upload", s.handleSnapshotUpload)
	authed.HandleFunc("POST /snapshot/restore", s.handleSnapshotRestore)

	mux.Handle("/", s.requireSecret(authed))
	return mux
}

func (s *Server) requireSecret(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		expected := s.daemonSecret
		s.mu.RUnlock()

		// Fail closed: reject requests until a non-empty daemon secret is configured.
		if expected == "" {
			writeError(w, http.StatusUnauthorized, "daemon secret not initialized")
			return
		}
		got := r.Header.Get(protocol.HeaderDaemonSecret)
		if subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleReady(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleRunHook(w http.ResponseWriter, r *http.Request) {
	var payload protocol.RunHookPayload
	if err := decodeJSONBody(w, r, &payload, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid run hook payload: "+err.Error())
		return
	}

	s.mu.Lock()
	if s.runSealed {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "run hook already completed")
		return
	}
	if s.runInProgress {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, "run hook already in progress")
		return
	}
	nextSecret := cmp.Or(payload.DaemonSecret, s.daemonSecret)
	if nextSecret == "" {
		s.mu.Unlock()
		writeError(w, http.StatusBadRequest, "daemonSecret is required")
		return
	}
	s.runInProgress = true
	s.mu.Unlock()

	// Complete all required initial mounts BEFORE sealing /run or publishing daemonSecret
	// so failed initialization remains retryable and :8080 stays gated until storage is ready.
	for _, m := range payload.Mounts {
		if _, err := s.mounts.Mount(r.Context(), m); err != nil {
			_ = s.mounts.UnmountAll(r.Context())
			s.mu.Lock()
			s.runInProgress = false
			s.mu.Unlock()
			s.logger.Error("initial s3files mount failed", "alias", m.Spec.Alias, "err", err)
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	s.mu.Lock()
	if payload.SandboxID != "" {
		s.sandboxID = payload.SandboxID
	}
	s.daemonSecret = nextSecret
	s.runSealed = true
	s.runInProgress = false
	s.mu.Unlock()

	s.logger.Info("microvm run hook completed", "sandboxId", payload.SandboxID)
	writeJSON(w, http.StatusOK, map[string]string{"status": "running"})
}

func (s *Server) handleSuspendHook(w http.ResponseWriter, r *http.Request) {
	if err := s.mounts.UnmountAll(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.logger.Info("microvm suspend hook completed")
	writeJSON(w, http.StatusOK, map[string]string{"status": "suspending"})
}

func (s *Server) handleResumeHook(w http.ResponseWriter, _ *http.Request) {
	s.logger.Info("microvm resume hook completed")
	writeJSON(w, http.StatusOK, map[string]string{"status": "resumed"})
}

func (s *Server) handleTerminateHook(w http.ResponseWriter, r *http.Request) {
	s.procs.KillAll()
	if err := s.mounts.UnmountAll(r.Context()); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.logger.Info("microvm terminate hook completed")
	writeJSON(w, http.StatusOK, map[string]string{"status": "terminating"})
}

func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	var req protocol.ExecRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	info, err := s.procs.Run(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleGetCmd(w http.ResponseWriter, r *http.Request) {
	info, ok := s.procs.Get(r.PathValue("cmdId"))
	if !ok {
		writeError(w, http.StatusNotFound, "command not found")
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleStreamCmdLogs(w http.ResponseWriter, r *http.Request) {
	history, ch, unsub, ok := s.procs.Subscribe(r.PathValue("cmdId"))
	if !ok {
		writeError(w, http.StatusNotFound, "command not found")
		return
	}
	defer unsub()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)

	for _, chunk := range history {
		if err := enc.Encode(chunk); err != nil {
			return
		}
	}
	if flusher != nil {
		flusher.Flush()
	}
	if ch == nil {
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case chunk, open := <-ch:
			if !open {
				return
			}
			if err := enc.Encode(chunk); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	}
}

func (s *Server) handleKillCmd(w http.ResponseWriter, r *http.Request) {
	if err := s.procs.Kill(r.PathValue("cmdId")); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "killed"})
}

func (s *Server) handleWriteTarGz(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTarBodyBytes)
	count, err := s.fs.WriteTarGz(r.Body, r.Header.Get("x-cwd"))
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"filesWritten": count})
}

func (s *Server) handleWriteJSON(w http.ResponseWriter, r *http.Request) {
	var req protocol.FileWriteJSONRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	count, err := s.fs.WriteJSONFiles(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"filesWritten": count})
}

func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request) {
	var req protocol.FileReadRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	data, err := s.fs.ReadFile(req)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeError(w, http.StatusNotFound, "file not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request) {
	var req protocol.MkdirRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	p, err := s.fs.Mkdir(req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": p})
}

func (s *Server) handleListDir(w http.ResponseWriter, r *http.Request) {
	resp, err := s.fs.ListDir(r.URL.Query().Get("path"))
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeError(w, http.StatusNotFound, "directory not found")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListMounts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"mounts": s.mounts.List()})
}

func (s *Server) handleMount(w http.ResponseWriter, r *http.Request) {
	var req protocol.MountWithCreds
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	info, err := s.mounts.Mount(r.Context(), req)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleUnmount(w http.ResponseWriter, r *http.Request) {
	if err := s.mounts.Unmount(r.Context(), r.PathValue("alias")); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unmounted"})
}

func (s *Server) handleSnapshotUpload(w http.ResponseWriter, r *http.Request) {
	var req protocol.SnapshotTransferRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	n, err := s.snapshots.Upload(r.Context(), req.PresignedURL, req.Subpath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.SnapshotTransferResponse{Bytes: n})
}

func (s *Server) handleSnapshotRestore(w http.ResponseWriter, r *http.Request) {
	var req protocol.SnapshotTransferRequest
	if err := decodeJSONBody(w, r, &req, maxJSONBodyBytes); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	n, err := s.snapshots.Restore(r.Context(), req.PresignedURL, req.Subpath)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, protocol.SnapshotTransferResponse{Bytes: n})
}

// Shutdown cleanly stops processes, unmounts volumes, and closes the workspace os.Root handle.
func (s *Server) Shutdown(ctx context.Context) {
	s.procs.KillAll()
	if err := s.mounts.UnmountAll(ctx); err != nil {
		s.logger.Error("shutdown unmount failed", "err", err)
	}
	_ = s.fs.Close()
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	err := json.NewDecoder(r.Body).Decode(dst)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/protocol"
	"github.com/bmz1/airlock/internal/store"
)

const (
	maxJSONBodyBytes = 4 << 20   // 4 MiB
	maxTarBodyBytes  = 128 << 20 // 128 MiB
)

// AuthConfig configures Bearer authentication (single API key or per-tenant keys).
// Fails closed when AllowUnauthenticated is false and no keys are configured.
type AuthConfig struct {
	APIKey               string
	TenantKeys           map[string]string // bearerToken -> tenantID
	AllowUnauthenticated bool
}

// Server exposes the Vercel Sandbox v2-inspired REST API using stdlib http.ServeMux.
type Server struct {
	svc    *core.SandboxService
	auth   AuthConfig
	logger *slog.Logger
}

// NewServer constructs an HTTP API server backed by SandboxService using a single API key (fail-closed).
func NewServer(svc *core.SandboxService, apiKey string, logger *slog.Logger) *Server {
	return NewServerWithAuth(svc, AuthConfig{APIKey: apiKey}, logger)
}

// NewServerWithAuth constructs an HTTP API server with full AuthConfig (single-key or multi-tenant).
func NewServerWithAuth(svc *core.SandboxService, auth AuthConfig, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	return &Server{svc: svc, auth: auth, logger: logger}
}

// RequireBearer enforces fail-closed constant-time Bearer token authentication.
func RequireBearer(apiKey string, next http.Handler) http.Handler {
	return RequireAuth(AuthConfig{APIKey: apiKey}, next)
}

// RequireAuth enforces fail-closed constant-time Bearer token auth across single or multi-tenant keys,
// attaching the matched tenant ID to the request context.
func RequireAuth(cfg AuthConfig, next http.Handler) http.Handler {
	if cfg.AllowUnauthenticated {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cfg.APIKey == "" && len(cfg.TenantKeys) == 0 {
			writeError(w, http.StatusUnauthorized, "server authentication is not configured")
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || token == "" {
			writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}

		matched := false
		matchedTenant := ""
		if cfg.APIKey != "" && subtle.ConstantTimeCompare([]byte(token), []byte(cfg.APIKey)) == 1 {
			matched = true
		}
		for key, tenantID := range cfg.TenantKeys {
			if key != "" && subtle.ConstantTimeCompare([]byte(token), []byte(key)) == 1 {
				matched = true
				matchedTenant = tenantID
			}
		}
		if !matched {
			writeError(w, http.StatusUnauthorized, "invalid or missing bearer token")
			return
		}
		if matchedTenant != "" {
			r = r.WithContext(core.WithTenant(r.Context(), matchedTenant))
		}
		next.ServeHTTP(w, r)
	})
}

// HostAndOriginGuard blocks cross-origin browser requests (via stdlib http.CrossOriginProtection)
// and rejects unexpected Host headers to prevent DNS rebinding against local or private deployments.
func HostAndOriginGuard(allowedHosts, trustedOrigins []string, next http.Handler) http.Handler {
	cop := http.NewCrossOriginProtection()
	for _, origin := range trustedOrigins {
		if trimmed := strings.TrimSpace(origin); trimmed != "" {
			_ = cop.AddTrustedOrigin(trimmed)
		}
	}
	allowedSet := make(map[string]struct{}, len(allowedHosts))
	for _, h := range allowedHosts {
		if norm := normalizeHost(h); norm != "" {
			allowedSet[norm] = struct{}{}
		}
	}

	protected := cop.Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(allowedSet) > 0 {
			reqHost := normalizeHost(r.Host)
			if _, ok := allowedSet[reqHost]; !ok {
				writeError(w, http.StatusForbidden, "host not allowed")
				return
			}
		}
		protected.ServeHTTP(w, r)
	})
}

func normalizeHost(raw string) string {
	h := strings.TrimSpace(raw)
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// Routes returns an http.Handler serving /healthz and /v2/*.
func (s *Server) Routes() http.Handler {
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})

	v2 := http.NewServeMux()

	// Sandboxes CRUD & lifecycle
	v2.HandleFunc("POST /v2/sandboxes", s.handleCreateSandbox)
	v2.HandleFunc("GET /v2/sandboxes", s.handleListSandboxes)
	v2.HandleFunc("GET /v2/sandboxes/snapshots", s.handleListSnapshots) // Vercel-compatible alias

	v2.HandleFunc("GET /v2/sandboxes/{id}", s.handleGetSandbox)
	v2.HandleFunc("DELETE /v2/sandboxes/{id}", s.handleTerminateSandbox)
	v2.HandleFunc("POST /v2/sandboxes/{id}/suspend", s.handleSuspendSandbox)
	v2.HandleFunc("POST /v2/sandboxes/{id}/resume", s.handleResumeSandbox)
	v2.HandleFunc("POST /v2/sandboxes/{id}/archive", s.handleArchiveSandbox)
	v2.HandleFunc("POST /v2/sandboxes/{id}/extend-timeout", s.handleExtendTimeout)
	v2.HandleFunc("POST /v2/sandboxes/{id}/snapshot", s.handleCreateSnapshot)

	// Session-scoped operations under /v2/sandboxes/{id}/...
	s.registerSessionRoutes(v2, "/v2/sandboxes/{id}")

	// Snapshots CRUD
	v2.HandleFunc("GET /v2/snapshots", s.handleListSnapshots)
	v2.HandleFunc("DELETE /v2/snapshots/{snapshotId}", s.handleDeleteSnapshot)

	// Vercel v2 session-scoped path alias mounted on root (strictly more specific than /v2/).
	sessionsMux := http.NewServeMux()
	s.registerSessionRoutes(sessionsMux, "/{id}")
	root.Handle("/v2/sandboxes/sessions/", RequireAuth(s.auth, http.StripPrefix("/v2/sandboxes/sessions", sessionsMux)))
	root.Handle("/v2/", RequireAuth(s.auth, v2))
	return s.recoverer(root)
}

func (s *Server) registerSessionRoutes(mux *http.ServeMux, prefix string) {
	// Commands
	mux.HandleFunc("POST "+prefix+"/cmd", s.handleRunCommand)
	mux.HandleFunc("GET "+prefix+"/cmd/{cmdId}", s.handleGetCommand)
	mux.HandleFunc("GET "+prefix+"/cmd/{cmdId}/logs", s.handleStreamLogs)
	mux.HandleFunc("POST "+prefix+"/cmd/{cmdId}/kill", s.handleKillCommand)

	// Filesystem
	mux.HandleFunc("POST "+prefix+"/fs/write", s.handleWriteTarGz)
	mux.HandleFunc("POST "+prefix+"/fs/write-json", s.handleWriteJSON)
	mux.HandleFunc("POST "+prefix+"/fs/read", s.handleReadFile)
	mux.HandleFunc("POST "+prefix+"/fs/mkdir", s.handleMkdir)
	mux.HandleFunc("GET "+prefix+"/fs/list", s.handleListDir)

	// Git
	mux.HandleFunc("POST "+prefix+"/git/clone", s.handleGitClone)
	mux.HandleFunc("GET "+prefix+"/git/status", s.handleGitStatus)
	mux.HandleFunc("GET "+prefix+"/git/diff", s.handleGitDiff)
	mux.HandleFunc("POST "+prefix+"/git/commit", s.handleGitCommit)
	mux.HandleFunc("POST "+prefix+"/git/push", s.handleGitPush)

	// S3 Mounts
	mux.HandleFunc("GET "+prefix+"/mounts", s.handleListMounts)
	mux.HandleFunc("POST "+prefix+"/mounts", s.handleMountS3)
	mux.HandleFunc("DELETE "+prefix+"/mounts/{alias}", s.handleUnmountS3)
}

func (s *Server) recoverer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("http handler panic recovered", "panic", rec, "method", r.Method, "path", r.URL.Path)
				writeError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleCreateSandbox(w http.ResponseWriter, r *http.Request) {
	var req core.CreateSandboxRequest
	if err := decodeJSONAllowEmpty(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	view, err := s.svc.CreateSandbox(r.Context(), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, view)
}

func (s *Server) handleListSandboxes(w http.ResponseWriter, r *http.Request) {
	status := store.SandboxStatus(r.URL.Query().Get("status"))
	list, err := s.svc.ListSandboxes(r.Context(), status)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sandboxes": list})
}

func (s *Server) handleGetSandbox(w http.ResponseWriter, r *http.Request) {
	view, err := s.svc.GetSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleTerminateSandbox(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.TerminateSandbox(r.Context(), r.PathValue("id")); err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "terminated"})
}

func (s *Server) handleSuspendSandbox(w http.ResponseWriter, r *http.Request) {
	view, err := s.svc.SuspendSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleResumeSandbox(w http.ResponseWriter, r *http.Request) {
	view, err := s.svc.ResumeSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleArchiveSandbox(w http.ResponseWriter, r *http.Request) {
	view, err := s.svc.ArchiveSandbox(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleExtendTimeout(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IdleTimeoutSec int `json:"idleTimeoutSec"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	view, err := s.svc.ExtendTimeout(r.Context(), r.PathValue("id"), req.IdleTimeoutSec)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) handleRunCommand(w http.ResponseWriter, r *http.Request) {
	var req protocol.ExecRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	info, err := s.svc.RunCommand(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleGetCommand(w http.ResponseWriter, r *http.Request) {
	info, err := s.svc.GetCommand(r.Context(), r.PathValue("id"), r.PathValue("cmdId"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleStreamLogs(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.StreamCommandLogs(r.Context(), r.PathValue("id"), r.PathValue("cmdId"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	defer resp.Body.Close()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 4096)
	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if _, writeErr := w.Write(buf[:n]); writeErr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if readErr != nil {
			return
		}
	}
}

func (s *Server) handleKillCommand(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.KillCommand(r.Context(), r.PathValue("id"), r.PathValue("cmdId")); err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "killed"})
}

func (s *Server) handleWriteTarGz(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxTarBodyBytes)
	if err := s.svc.WriteTarGz(r.Context(), r.PathValue("id"), r.Body, r.Header.Get("x-cwd")); err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleWriteJSON(w http.ResponseWriter, r *http.Request) {
	var req protocol.FileWriteJSONRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	n, err := s.svc.WriteFilesJSON(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int{"filesWritten": n})
}

func (s *Server) handleReadFile(w http.ResponseWriter, r *http.Request) {
	var req protocol.FileReadRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	data, err := s.svc.ReadFile(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handleMkdir(w http.ResponseWriter, r *http.Request) {
	var req protocol.MkdirRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	p, err := s.svc.Mkdir(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": p})
}

func (s *Server) handleListDir(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.ListDir(r.Context(), r.PathValue("id"), r.URL.Query().Get("path"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGitClone(w http.ResponseWriter, r *http.Request) {
	var req protocol.GitCloneRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	p, err := s.svc.GitClone(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"path": p})
}

func (s *Server) handleGitStatus(w http.ResponseWriter, r *http.Request) {
	resp, err := s.svc.GitStatus(r.Context(), r.PathValue("id"), r.URL.Query().Get("dir"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGitDiff(w http.ResponseWriter, r *http.Request) {
	diff, err := s.svc.GitDiff(r.Context(), r.PathValue("id"), r.URL.Query().Get("dir"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"diff": diff})
}

func (s *Server) handleGitCommit(w http.ResponseWriter, r *http.Request) {
	var req protocol.GitCommitRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	resp, err := s.svc.GitCommit(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleGitPush(w http.ResponseWriter, r *http.Request) {
	var req protocol.GitPushRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	out, err := s.svc.GitPush(r.Context(), r.PathValue("id"), req)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"output": out})
}

func (s *Server) handleListMounts(w http.ResponseWriter, r *http.Request) {
	mounts, err := s.svc.ListMounts(r.Context(), r.PathValue("id"))
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"mounts": mounts})
}

func (s *Server) handleMountS3(w http.ResponseWriter, r *http.Request) {
	var spec protocol.MountSpec
	if err := decodeJSON(w, r, &spec); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	info, err := s.svc.MountS3(r.Context(), r.PathValue("id"), spec)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleUnmountS3(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.UnmountS3(r.Context(), r.PathValue("id"), r.PathValue("alias")); err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "unmounted"})
}

func (s *Server) handleCreateSnapshot(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSONAllowEmpty(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json: "+err.Error())
		return
	}
	snap, err := s.svc.CreateSnapshot(r.Context(), r.PathValue("id"), req.Name)
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, snap)
}

func (s *Server) handleListSnapshots(w http.ResponseWriter, r *http.Request) {
	snaps, err := s.svc.ListSnapshots(r.Context())
	if err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": snaps})
}

func (s *Server) handleDeleteSnapshot(w http.ResponseWriter, r *http.Request) {
	if err := s.svc.DeleteSnapshot(r.Context(), r.PathValue("snapshotId")); err != nil {
		s.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	return json.NewDecoder(r.Body).Decode(dst)
}

func decodeJSONAllowEmpty(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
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

func (s *Server) writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, store.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, core.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, core.ErrForbidden):
		writeError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, core.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	default:
		s.logger.Error("internal service error", "err", err)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}

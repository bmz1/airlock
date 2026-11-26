package proxy

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/bmz1/airlock/internal/core"
	"github.com/bmz1/airlock/internal/store"
)

// TargetResolver resolves a sandbox preview port to its upstream URL and auth headers.
type TargetResolver interface {
	PreviewTarget(ctx context.Context, sandboxID string, port int) (string, http.Header, error)
}

type upstreamKey struct{}

type upstreamTarget struct {
	targetURL *url.URL
	path      string
	headers   http.Header
}

// PreviewProxy forwards public preview requests to declared sandbox ports,
// injecting AWS Lambda MicroVM JWE auth tokens and x-aws-proxy-port headers.
type PreviewProxy struct {
	resolver   TargetResolver
	baseDomain string
	rp         *httputil.ReverseProxy
	logger     *slog.Logger
}

// NewPreviewProxy constructs a PreviewProxy for hosts matching {port}-{sandboxId}.{baseDomain}.
func NewPreviewProxy(resolver TargetResolver, baseDomain string, logger *slog.Logger) *PreviewProxy {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	transport := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		IdleConnTimeout:       90 * time.Second,
	}

	p := &PreviewProxy{
		resolver:   resolver,
		baseDomain: strings.ToLower(strings.Trim(baseDomain, ".")),
		logger:     logger,
	}
	p.rp = &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1, // Support SSE and Vite/HMR streaming immediately.
		Rewrite: func(pr *httputil.ProxyRequest) {
			up, ok := pr.In.Context().Value(upstreamKey{}).(upstreamTarget)
			if !ok {
				return
			}
			pr.SetURL(up.targetURL)
			pr.Out.URL.Path = up.path
			pr.Out.URL.RawPath = ""
			pr.Out.Host = up.targetURL.Host

			// Strip Control Plane credentials so untrusted sandbox apps never receive
			// AIRLOCK_API_KEY, daemon secrets, or Control Plane cookies.
			pr.Out.Header.Del("Authorization")
			pr.Out.Header.Del("Proxy-Authorization")
			pr.Out.Header.Del("X-Airlock-Secret")
			pr.Out.Header.Del("X-Api-Key")
			pr.Out.Header.Del("Cookie")

			for k, vals := range up.headers {
				pr.Out.Header.Del(k)
				for _, v := range vals {
					pr.Out.Header.Add(k, v)
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			p.logger.Warn("preview proxy upstream error", "path", r.URL.Path, "err", err)
			http.Error(w, "upstream preview unavailable", http.StatusBadGateway)
		},
	}
	return p
}

// MatchHost checks if the incoming HTTP Host header targets a sandbox preview URL.
func (p *PreviewProxy) MatchHost(host string) (sandboxID string, port int, ok bool) {
	if p.baseDomain == "" {
		return "", 0, false
	}
	h := strings.TrimSpace(host)
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.TrimSuffix(h, "."))

	suffix := "." + p.baseDomain
	label, matched := strings.CutSuffix(h, suffix)
	if !matched || strings.Contains(label, ".") {
		return "", 0, false
	}

	portStr, sbID, hasDash := strings.Cut(label, "-")
	if !hasDash || portStr == "" || sbID == "" {
		return "", 0, false
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return "", 0, false
	}
	return sbID, portNum, true
}

// ServeHostProxy proxies a request whose Host matched {port}-{sandboxId}.{baseDomain}.
func (p *PreviewProxy) ServeHostProxy(w http.ResponseWriter, r *http.Request, sandboxID string, port int) {
	p.forward(w, r, sandboxID, port, r.URL.Path)
}

// ServePathProxy proxies /preview/{id}/{port} and /preview/{id}/{port}/{rest...}.
func (p *PreviewProxy) ServePathProxy(w http.ResponseWriter, r *http.Request) {
	sandboxID := r.PathValue("id")
	portNum, err := strconv.Atoi(r.PathValue("port"))
	if err != nil || portNum < 1 || portNum > 65535 {
		http.Error(w, "invalid port", http.StatusBadRequest)
		return
	}
	targetPath := "/" + strings.TrimPrefix(r.PathValue("rest"), "/")
	p.forward(w, r, sandboxID, portNum, targetPath)
}

func (p *PreviewProxy) forward(w http.ResponseWriter, r *http.Request, sandboxID string, port int, upstreamPath string) {
	endpoint, headers, err := p.resolver.PreviewTarget(r.Context(), sandboxID, port)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			http.Error(w, "sandbox not found", http.StatusNotFound)
		case errors.Is(err, core.ErrForbidden):
			http.Error(w, "port not exposed", http.StatusForbidden)
		default:
			http.Error(w, "preview target unavailable", http.StatusBadGateway)
		}
		return
	}
	targetURL, err := url.Parse(endpoint)
	if err != nil {
		http.Error(w, "invalid upstream endpoint", http.StatusBadGateway)
		return
	}

	ctx := context.WithValue(r.Context(), upstreamKey{}, upstreamTarget{
		targetURL: targetURL,
		path:      upstreamPath,
		headers:   headers,
	})
	p.rp.ServeHTTP(w, r.WithContext(ctx))
}

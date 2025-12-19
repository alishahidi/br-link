package gateway

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/alishahidi/br-link/internal/config"
	"github.com/alishahidi/br-link/internal/core"
	"github.com/alishahidi/br-link/internal/router"
	"github.com/alishahidi/br-link/pkg/logger"
)

// Gateway is a chain proxy gateway that allows URL-based proxying
// URLs like: http://127.0.0.1:2090/p/https/registry.docker.com/v2/...
type Gateway struct {
	config     *config.Config
	xray       *core.XrayCore
	router     *router.Router
	server     *http.Server
	httpClient *http.Client
	running    bool
	mu         sync.RWMutex
}

// URL patterns:
// /p/https/domain.com/path     -> https://domain.com/path
// /p/http/domain.com/path      -> http://domain.com/path
// /proxy?url=https://...       -> direct URL encoding
// /fetch/base64encodedurl      -> base64 encoded URL
var (
	pathProxyPattern = regexp.MustCompile(`^/p/(https?)/([^/]+)(/.*)?$`)
)

// New creates a new Gateway
func New(cfg *config.Config, xray *core.XrayCore, r *router.Router) *Gateway {
	return &Gateway{
		config: cfg,
		xray:   xray,
		router: r,
	}
}

// Start starts the gateway server
func (g *Gateway) Start() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.running {
		return fmt.Errorf("gateway already running")
	}

	// Create HTTP client that uses Xray for connections
	g.httpClient = &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				action := g.router.Route(addr)
				switch action {
				case router.ActionDirect:
					return net.DialTimeout(network, addr, 10*time.Second)
				case router.ActionBlock:
					return nil, fmt.Errorf("blocked")
				default:
					return g.xray.DialContext(ctx, network, addr)
				}
			},
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: false,
			},
			MaxIdleConns:        100,
			MaxIdleConnsPerHost: 10,
			IdleConnTimeout:     90 * time.Second,
		},
		Timeout: 60 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Allow redirects but limit them
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", g.handleRequest)

	addr := g.config.Server.Gateway
	g.server = &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  30 * time.Second,
		WriteTimeout: 120 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	g.running = true

	go func() {
		if err := g.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Error("Gateway server error: %v", err)
		}
	}()

	logger.Info("Chain Gateway started on %s", addr)
	logger.Info("  Usage: http://%s/p/https/example.com/path", addr)
	return nil
}

// Stop stops the gateway server
func (g *Gateway) Stop() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if !g.running {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := g.server.Shutdown(ctx); err != nil {
		return err
	}

	g.running = false
	logger.Info("Chain Gateway stopped")
	return nil
}

func (g *Gateway) handleRequest(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	// Handle different URL patterns
	switch {
	case strings.HasPrefix(path, "/p/"):
		g.handlePathProxy(w, r)
	case strings.HasPrefix(path, "/proxy"):
		g.handleQueryProxy(w, r)
	case path == "/pac" || path == "/pac.js":
		g.handlePAC(w, r)
	case path == "/health":
		g.handleHealth(w, r)
	case path == "/":
		g.handleHome(w, r)
	default:
		http.Error(w, "Not Found", http.StatusNotFound)
	}
}

// handlePathProxy handles /p/https/domain.com/path format
func (g *Gateway) handlePathProxy(w http.ResponseWriter, r *http.Request) {
	matches := pathProxyPattern.FindStringSubmatch(r.URL.Path)
	if matches == nil {
		http.Error(w, "Invalid URL format. Use: /p/https/domain.com/path", http.StatusBadRequest)
		return
	}

	scheme := matches[1]
	host := matches[2]
	path := matches[3]
	if path == "" {
		path = "/"
	}

	// Build target URL
	targetURL := fmt.Sprintf("%s://%s%s", scheme, host, path)
	if r.URL.RawQuery != "" {
		targetURL += "?" + r.URL.RawQuery
	}

	g.proxyRequest(w, r, targetURL)
}

// handleQueryProxy handles /proxy?url=... format
func (g *Gateway) handleQueryProxy(w http.ResponseWriter, r *http.Request) {
	targetURL := r.URL.Query().Get("url")
	if targetURL == "" {
		http.Error(w, "Missing 'url' parameter", http.StatusBadRequest)
		return
	}

	// Decode URL if needed
	decoded, err := url.QueryUnescape(targetURL)
	if err == nil {
		targetURL = decoded
	}

	g.proxyRequest(w, r, targetURL)
}

// proxyRequest proxies a request to the target URL
func (g *Gateway) proxyRequest(w http.ResponseWriter, r *http.Request, targetURL string) {
	logger.Access("GATEWAY %s %s", r.Method, targetURL)

	// Parse target URL
	parsedURL, err := url.Parse(targetURL)
	if err != nil {
		http.Error(w, fmt.Sprintf("Invalid URL: %v", err), http.StatusBadRequest)
		return
	}

	// Validate scheme
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		http.Error(w, "Only http and https schemes are supported", http.StatusBadRequest)
		return
	}

	// Create new request
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	proxyReq, err := http.NewRequestWithContext(ctx, r.Method, targetURL, r.Body)
	if err != nil {
		http.Error(w, fmt.Sprintf("Failed to create request: %v", err), http.StatusInternalServerError)
		return
	}

	// Copy headers from original request
	for key, values := range r.Header {
		// Skip hop-by-hop headers
		if isHopByHopHeader(key) {
			continue
		}
		for _, value := range values {
			proxyReq.Header.Add(key, value)
		}
	}

	// Set/override Host header
	proxyReq.Host = parsedURL.Host
	proxyReq.Header.Set("Host", parsedURL.Host)

	// Remove headers that might cause issues
	proxyReq.Header.Del("Accept-Encoding") // Let the target decide encoding

	// Execute request
	resp, err := g.httpClient.Do(proxyReq)
	if err != nil {
		logger.Error("Gateway request failed: %v", err)
		http.Error(w, fmt.Sprintf("Request failed: %v", err), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	// Copy response headers
	for key, values := range resp.Header {
		// Skip hop-by-hop headers
		if isHopByHopHeader(key) {
			continue
		}
		for _, value := range values {
			w.Header().Add(key, value)
		}
	}

	// Add CORS headers for browser usage
	w.Header().Set("Access-Control-Allow-Origin", "*")
	w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, HEAD")
	w.Header().Set("Access-Control-Allow-Headers", "*")

	// Handle OPTIONS preflight
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusOK)
		return
	}

	// Write status code
	w.WriteHeader(resp.StatusCode)

	// Copy response body
	io.Copy(w, resp.Body)
}

// handlePAC serves a PAC (Proxy Auto-Config) file
func (g *Gateway) handlePAC(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = g.config.Server.Gateway
	}

	pac := fmt.Sprintf(`function FindProxyForURL(url, host) {
    // Local addresses - direct
    if (isPlainHostName(host) ||
        shExpMatch(host, "*.local") ||
        isInNet(dnsResolve(host), "10.0.0.0", "255.0.0.0") ||
        isInNet(dnsResolve(host), "172.16.0.0", "255.240.0.0") ||
        isInNet(dnsResolve(host), "192.168.0.0", "255.255.0.0") ||
        isInNet(dnsResolve(host), "127.0.0.0", "255.0.0.0")) {
        return "DIRECT";
    }

    // Use HTTP proxy for everything else
    return "PROXY %s";
}`, strings.TrimPrefix(host, ":"))

	w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
	w.Write([]byte(pac))
}

// handleHealth returns health status
func (g *Gateway) handleHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"ok","service":"br-net-gateway"}`))
}

// handleHome shows usage information
func (g *Gateway) handleHome(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html")
	html := `<!DOCTYPE html>
<html>
<head>
    <title>BR-NET Chain Gateway</title>
    <style>
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 800px; margin: 50px auto; padding: 20px; }
        h1 { color: #333; }
        code { background: #f4f4f4; padding: 2px 8px; border-radius: 4px; }
        pre { background: #f4f4f4; padding: 15px; border-radius: 8px; overflow-x: auto; }
        .example { margin: 20px 0; }
        a { color: #0066cc; }
    </style>
</head>
<body>
    <h1>🌐 BR-NET Chain Gateway</h1>
    <p>Access any URL through this gateway proxy.</p>

    <h2>Usage</h2>

    <div class="example">
        <h3>Path Format (Recommended)</h3>
        <pre>http://` + r.Host + `/p/https/example.com/path</pre>
        <p>Examples:</p>
        <ul>
            <li><a href="/p/https/httpbin.org/ip">/p/https/httpbin.org/ip</a> - Check your IP</li>
            <li><a href="/p/https/registry-1.docker.io/v2/">/p/https/registry-1.docker.io/v2/</a> - Docker Registry</li>
            <li><a href="/p/https/api.github.com">/p/https/api.github.com</a> - GitHub API</li>
        </ul>
    </div>

    <div class="example">
        <h3>Query Format</h3>
        <pre>http://` + r.Host + `/proxy?url=https://example.com/path</pre>
    </div>

    <h2>Other Endpoints</h2>
    <ul>
        <li><a href="/pac">/pac</a> - PAC file for browser auto-config</li>
        <li><a href="/health">/health</a> - Health check</li>
    </ul>

    <h2>curl Example</h2>
    <pre>curl http://` + r.Host + `/p/https/httpbin.org/ip</pre>

    <h2>Docker Example</h2>
    <pre># Pull image through gateway
curl http://` + r.Host + `/p/https/registry-1.docker.io/v2/library/nginx/manifests/latest \
  -H "Accept: application/vnd.docker.distribution.manifest.v2+json"</pre>
</body>
</html>`
	w.Write([]byte(html))
}

// isHopByHopHeader checks if a header is hop-by-hop
func isHopByHopHeader(header string) bool {
	hopByHop := map[string]bool{
		"Connection":          true,
		"Keep-Alive":          true,
		"Proxy-Authenticate":  true,
		"Proxy-Authorization": true,
		"Te":                  true,
		"Trailers":            true,
		"Transfer-Encoding":   true,
		"Upgrade":             true,
	}
	return hopByHop[http.CanonicalHeaderKey(header)]
}

// GetAddr returns the listening address
func (g *Gateway) GetAddr() string {
	return g.config.Server.Gateway
}

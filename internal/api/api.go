package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"runtime"
	"sync"
	"time"

	"github.com/alishahidi/br-link/internal/config"
	"github.com/alishahidi/br-link/internal/core"
	"github.com/alishahidi/br-link/internal/router"
	"github.com/alishahidi/br-link/pkg/logger"
)

// API provides REST API and web dashboard
type API struct {
	config  *config.Config
	xray    *core.XrayCore
	router  *router.Router
	server  *http.Server
	running bool
	mu      sync.RWMutex

	// Server addresses for dashboard
	httpAddr    string
	socksAddr   string
	gatewayAddr string
	startTime   time.Time
}

// New creates a new API server
func New(cfg *config.Config, xray *core.XrayCore, r *router.Router) *API {
	return &API{
		config:    cfg,
		xray:      xray,
		router:    r,
		startTime: time.Now(),
	}
}

// SetAddresses sets the actual listening addresses
func (a *API) SetAddresses(httpAddr, socksAddr, gatewayAddr string) {
	a.httpAddr = httpAddr
	a.socksAddr = socksAddr
	a.gatewayAddr = gatewayAddr
}

// Start starts the API server
func (a *API) Start() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.running {
		return fmt.Errorf("API server already running")
	}

	mux := http.NewServeMux()

	// API endpoints
	mux.HandleFunc("/api/status", a.handleStatus)
	mux.HandleFunc("/api/stats", a.handleStats)
	mux.HandleFunc("/api/config", a.handleConfig)
	mux.HandleFunc("/api/routing/test", a.handleRoutingTest)
	mux.HandleFunc("/api/xray/restart", a.handleXrayRestart)
	mux.HandleFunc("/api/health", a.handleHealth)

	// Dashboard
	mux.HandleFunc("/", a.handleDashboard)

	addr := a.config.Server.API
	a.server = &http.Server{
		Addr:         addr,
		Handler:      a.corsMiddleware(mux),
		ReadTimeout:  10 * time.Second,
		WriteTimeout: 30 * time.Second,
	}

	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	a.running = true

	go func() {
		if err := a.server.Serve(listener); err != nil && err != http.ErrServerClosed {
			logger.Error("API server error: %v", err)
		}
	}()

	logger.Info("API/Dashboard started on %s", addr)
	return nil
}

// Stop stops the API server
func (a *API) Stop() error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if !a.running {
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := a.server.Shutdown(ctx); err != nil {
		return err
	}

	a.running = false
	logger.Info("API/Dashboard stopped")
	return nil
}

func (a *API) corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}

// Status response structure
type StatusResponse struct {
	Status      string         `json:"status"`
	Uptime      string         `json:"uptime"`
	XrayRunning bool           `json:"xray_running"`
	Proxies     ProxiesStatus  `json:"proxies"`
	System      SystemInfo     `json:"system"`
}

type ProxiesStatus struct {
	HTTP    string `json:"http"`
	SOCKS5  string `json:"socks5"`
	Gateway string `json:"gateway"`
	API     string `json:"api"`
}

type SystemInfo struct {
	GoVersion   string `json:"go_version"`
	NumCPU      int    `json:"num_cpu"`
	NumGoroutine int   `json:"num_goroutine"`
	MemoryMB    uint64 `json:"memory_mb"`
}

func (a *API) handleStatus(w http.ResponseWriter, r *http.Request) {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)

	status := StatusResponse{
		Status:      "running",
		Uptime:      time.Since(a.startTime).Round(time.Second).String(),
		XrayRunning: a.xray.IsRunning(),
		Proxies: ProxiesStatus{
			HTTP:    a.httpAddr,
			SOCKS5:  a.socksAddr,
			Gateway: a.gatewayAddr,
			API:     a.config.Server.API,
		},
		System: SystemInfo{
			GoVersion:    runtime.Version(),
			NumCPU:       runtime.NumCPU(),
			NumGoroutine: runtime.NumGoroutine(),
			MemoryMB:     m.Alloc / 1024 / 1024,
		},
	}

	a.jsonResponse(w, status)
}

// Stats response
type StatsResponse struct {
	TotalConnections  int64  `json:"total_connections"`
	ActiveConnections int64  `json:"active_connections"`
	BytesSent         int64  `json:"bytes_sent"`
	BytesReceived     int64  `json:"bytes_received"`
	BytesSentHuman    string `json:"bytes_sent_human"`
	BytesReceivedHuman string `json:"bytes_received_human"`
}

func (a *API) handleStats(w http.ResponseWriter, r *http.Request) {
	snapshot := a.xray.GetStats().Snapshot()

	response := StatsResponse{
		TotalConnections:   snapshot.TotalConnections,
		ActiveConnections:  snapshot.ActiveConnections,
		BytesSent:          snapshot.BytesSent,
		BytesReceived:      snapshot.BytesReceived,
		BytesSentHuman:     humanBytes(snapshot.BytesSent),
		BytesReceivedHuman: humanBytes(snapshot.BytesReceived),
	}

	a.jsonResponse(w, response)
}

func (a *API) handleConfig(w http.ResponseWriter, r *http.Request) {
	// Return sanitized config (without sensitive data)
	sanitized := map[string]interface{}{
		"server": map[string]string{
			"http_proxy":   a.config.Server.HTTPProxy,
			"socks5_proxy": a.config.Server.SOCKS5Proxy,
			"gateway":      a.config.Server.Gateway,
			"api":          a.config.Server.API,
		},
		"routing": map[string]interface{}{
			"direct_rules": len(a.config.Routing.Direct),
			"proxy_rules":  len(a.config.Routing.Proxy),
			"block_rules":  len(a.config.Routing.Block),
			"default":      a.config.Routing.Default,
		},
		"features": a.config.Features,
		"auth": map[string]bool{
			"enabled": a.config.Auth.Enabled,
		},
	}

	a.jsonResponse(w, sanitized)
}

type RoutingTestRequest struct {
	Host string `json:"host"`
}

type RoutingTestResponse struct {
	Host   string `json:"host"`
	Action string `json:"action"`
}

func (a *API) handleRoutingTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req RoutingTestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}

	action := a.router.Route(req.Host)

	a.jsonResponse(w, RoutingTestResponse{
		Host:   req.Host,
		Action: action.String(),
	})
}

func (a *API) handleXrayRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if err := a.xray.Restart(); err != nil {
		a.jsonResponse(w, map[string]interface{}{
			"success": false,
			"error":   err.Error(),
		})
		return
	}

	a.jsonResponse(w, map[string]interface{}{
		"success": true,
		"message": "Xray core restarted",
	})
}

func (a *API) handleHealth(w http.ResponseWriter, r *http.Request) {
	a.jsonResponse(w, map[string]string{
		"status":  "ok",
		"service": "br-net",
	})
}

func (a *API) handleDashboard(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write([]byte(dashboardHTML))
}

func (a *API) jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

const dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>BR-NET Dashboard</title>
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: #fff;
            min-height: 100vh;
            padding: 20px;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        h1 {
            text-align: center;
            margin-bottom: 30px;
            font-size: 2.5rem;
            background: linear-gradient(90deg, #00d4ff, #7c3aed);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; }
        .card {
            background: rgba(255,255,255,0.05);
            border-radius: 16px;
            padding: 24px;
            backdrop-filter: blur(10px);
            border: 1px solid rgba(255,255,255,0.1);
        }
        .card h2 {
            font-size: 1rem;
            color: #888;
            margin-bottom: 16px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        .stat {
            font-size: 2rem;
            font-weight: bold;
            color: #00d4ff;
        }
        .stat-label { color: #888; font-size: 0.9rem; margin-top: 4px; }
        .status-indicator {
            display: inline-flex;
            align-items: center;
            gap: 8px;
            padding: 8px 16px;
            border-radius: 20px;
            font-size: 0.9rem;
        }
        .status-running {
            background: rgba(0, 255, 136, 0.2);
            color: #00ff88;
        }
        .status-dot {
            width: 8px;
            height: 8px;
            border-radius: 50%;
            background: currentColor;
            animation: pulse 2s infinite;
        }
        @keyframes pulse {
            0%, 100% { opacity: 1; }
            50% { opacity: 0.5; }
        }
        .proxy-list { list-style: none; }
        .proxy-list li {
            display: flex;
            justify-content: space-between;
            padding: 12px 0;
            border-bottom: 1px solid rgba(255,255,255,0.1);
        }
        .proxy-list li:last-child { border-bottom: none; }
        .proxy-addr {
            font-family: monospace;
            background: rgba(0,212,255,0.2);
            padding: 4px 12px;
            border-radius: 6px;
            color: #00d4ff;
        }
        .test-form {
            display: flex;
            gap: 10px;
            margin-top: 16px;
        }
        .test-form input {
            flex: 1;
            padding: 12px;
            border: 1px solid rgba(255,255,255,0.2);
            border-radius: 8px;
            background: rgba(255,255,255,0.05);
            color: #fff;
            font-size: 1rem;
        }
        .test-form button {
            padding: 12px 24px;
            border: none;
            border-radius: 8px;
            background: linear-gradient(90deg, #00d4ff, #7c3aed);
            color: #fff;
            font-weight: bold;
            cursor: pointer;
            transition: transform 0.2s;
        }
        .test-form button:hover { transform: scale(1.05); }
        #routeResult {
            margin-top: 16px;
            padding: 12px;
            border-radius: 8px;
            background: rgba(255,255,255,0.05);
            display: none;
        }
        .refresh-btn {
            position: fixed;
            bottom: 20px;
            right: 20px;
            padding: 12px 24px;
            border: none;
            border-radius: 8px;
            background: rgba(255,255,255,0.1);
            color: #fff;
            cursor: pointer;
        }
    </style>
</head>
<body>
    <div class="container">
        <h1>🌐 BR-NET</h1>

        <div class="grid">
            <div class="card">
                <h2>Status</h2>
                <div class="status-indicator status-running" id="status">
                    <span class="status-dot"></span>
                    <span>Loading...</span>
                </div>
                <p class="stat-label" style="margin-top: 16px;">Uptime: <span id="uptime">-</span></p>
            </div>

            <div class="card">
                <h2>Connections</h2>
                <div class="stat" id="activeConns">-</div>
                <p class="stat-label">Active Connections</p>
                <p class="stat-label" style="margin-top: 8px;">Total: <span id="totalConns">-</span></p>
            </div>

            <div class="card">
                <h2>Traffic</h2>
                <div class="stat" id="bytesSent">-</div>
                <p class="stat-label">Sent</p>
                <div class="stat" style="font-size: 1.5rem; margin-top: 8px;" id="bytesRecv">-</div>
                <p class="stat-label">Received</p>
            </div>

            <div class="card">
                <h2>Proxy Addresses</h2>
                <ul class="proxy-list">
                    <li>
                        <span>HTTP Proxy</span>
                        <span class="proxy-addr" id="httpAddr">-</span>
                    </li>
                    <li>
                        <span>SOCKS5 Proxy</span>
                        <span class="proxy-addr" id="socksAddr">-</span>
                    </li>
                    <li>
                        <span>Chain Gateway</span>
                        <span class="proxy-addr" id="gatewayAddr">-</span>
                    </li>
                </ul>
            </div>

            <div class="card" style="grid-column: span 2;">
                <h2>Test Routing</h2>
                <p style="color: #888; margin-bottom: 8px;">Check how a domain will be routed</p>
                <div class="test-form">
                    <input type="text" id="testHost" placeholder="Enter domain (e.g., google.com)">
                    <button onclick="testRoute()">Test</button>
                </div>
                <div id="routeResult"></div>
            </div>

            <div class="card">
                <h2>System</h2>
                <ul class="proxy-list">
                    <li>
                        <span>Go Version</span>
                        <span id="goVersion">-</span>
                    </li>
                    <li>
                        <span>Goroutines</span>
                        <span id="goroutines">-</span>
                    </li>
                    <li>
                        <span>Memory</span>
                        <span id="memory">-</span>
                    </li>
                </ul>
            </div>
        </div>
    </div>

    <button class="refresh-btn" onclick="refresh()">↻ Refresh</button>

    <script>
        async function fetchStatus() {
            try {
                const [statusRes, statsRes] = await Promise.all([
                    fetch('/api/status'),
                    fetch('/api/stats')
                ]);
                const status = await statusRes.json();
                const stats = await statsRes.json();

                document.getElementById('status').innerHTML =
                    '<span class="status-dot"></span><span>' +
                    (status.xray_running ? 'Running' : 'Stopped') + '</span>';
                document.getElementById('uptime').textContent = status.uptime;
                document.getElementById('httpAddr').textContent = status.proxies.http;
                document.getElementById('socksAddr').textContent = status.proxies.socks5;
                document.getElementById('gatewayAddr').textContent = status.proxies.gateway;
                document.getElementById('goVersion').textContent = status.system.go_version;
                document.getElementById('goroutines').textContent = status.system.num_goroutine;
                document.getElementById('memory').textContent = status.system.memory_mb + ' MB';

                document.getElementById('activeConns').textContent = stats.active_connections;
                document.getElementById('totalConns').textContent = stats.total_connections;
                document.getElementById('bytesSent').textContent = stats.bytes_sent_human;
                document.getElementById('bytesRecv').textContent = stats.bytes_received_human;
            } catch (e) {
                console.error('Failed to fetch status:', e);
            }
        }

        async function testRoute() {
            const host = document.getElementById('testHost').value;
            if (!host) return;

            const res = await fetch('/api/routing/test', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ host })
            });
            const data = await res.json();

            const result = document.getElementById('routeResult');
            result.style.display = 'block';
            result.innerHTML = '<strong>' + data.host + '</strong> → <span style="color: ' +
                (data.action === 'proxy' ? '#00d4ff' : data.action === 'direct' ? '#00ff88' : '#ff4444') +
                '">' + data.action.toUpperCase() + '</span>';
        }

        function refresh() {
            fetchStatus();
        }

        fetchStatus();
        setInterval(fetchStatus, 5000);
    </script>
</body>
</html>`

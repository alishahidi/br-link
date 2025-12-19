package http

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/alishahidi/br-link/internal/config"
	"github.com/alishahidi/br-link/internal/core"
	"github.com/alishahidi/br-link/internal/router"
	"github.com/alishahidi/br-link/pkg/logger"
)

// HTTPProxy is an HTTP/HTTPS proxy server
type HTTPProxy struct {
	config   *config.Config
	xray     *core.XrayCore
	router   *router.Router
	listener net.Listener
	server   *http.Server
	running  bool
	mu       sync.RWMutex
}

// New creates a new HTTP proxy
func New(cfg *config.Config, xray *core.XrayCore, r *router.Router) *HTTPProxy {
	return &HTTPProxy{
		config: cfg,
		xray:   xray,
		router: r,
	}
}

// Start starts the HTTP proxy server
func (p *HTTPProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("HTTP proxy already running")
	}

	addr := p.config.Server.HTTPProxy
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	p.listener = listener
	p.running = true

	go p.serve()

	logger.Info("HTTP proxy started on %s", addr)
	return nil
}

// Stop stops the HTTP proxy server
func (p *HTTPProxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return nil
	}

	p.running = false
	if p.listener != nil {
		p.listener.Close()
	}

	logger.Info("HTTP proxy stopped")
	return nil
}

func (p *HTTPProxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			p.mu.RLock()
			running := p.running
			p.mu.RUnlock()
			if !running {
				return
			}
			logger.Error("HTTP proxy accept error: %v", err)
			continue
		}

		go p.handleConnection(conn)
	}
}

func (p *HTTPProxy) handleConnection(conn net.Conn) {
	defer conn.Close()

	// Set read timeout
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	reader := bufio.NewReader(conn)
	req, err := http.ReadRequest(reader)
	if err != nil {
		logger.Debug("Failed to read request: %v", err)
		return
	}

	// Check authentication if enabled
	if p.config.Auth.Enabled {
		if !p.authenticate(req) {
			resp := &http.Response{
				StatusCode: http.StatusProxyAuthRequired,
				Status:     "407 Proxy Authentication Required",
				Proto:      "HTTP/1.1",
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     make(http.Header),
			}
			resp.Header.Set("Proxy-Authenticate", `Basic realm="BR-NET Proxy"`)
			resp.Write(conn)
			return
		}
	}

	// Clear deadline for the rest of the connection
	conn.SetReadDeadline(time.Time{})

	// Handle CONNECT method (HTTPS)
	if req.Method == http.MethodConnect {
		p.handleConnect(conn, req)
		return
	}

	// Handle regular HTTP request
	p.handleHTTP(conn, req)
}

func (p *HTTPProxy) authenticate(req *http.Request) bool {
	auth := req.Header.Get("Proxy-Authorization")
	if auth == "" {
		return false
	}

	const prefix = "Basic "
	if !strings.HasPrefix(auth, prefix) {
		return false
	}

	decoded, err := base64.StdEncoding.DecodeString(auth[len(prefix):])
	if err != nil {
		return false
	}

	credentials := strings.SplitN(string(decoded), ":", 2)
	if len(credentials) != 2 {
		return false
	}

	return credentials[0] == p.config.Auth.Username && credentials[1] == p.config.Auth.Password
}

func (p *HTTPProxy) handleConnect(conn net.Conn, req *http.Request) {
	host := req.Host
	if !strings.Contains(host, ":") {
		host += ":443"
	}

	logger.Access("CONNECT %s", host)

	// Determine routing
	action := p.router.Route(host)

	var targetConn net.Conn
	var err error

	switch action {
	case router.ActionBlock:
		conn.Write([]byte("HTTP/1.1 403 Forbidden\r\n\r\n"))
		return

	case router.ActionDirect:
		targetConn, err = net.DialTimeout("tcp", host, 10*time.Second)

	case router.ActionProxy:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		targetConn, err = p.xray.DialContext(ctx, "tcp", host)
	}

	if err != nil {
		logger.Error("Failed to connect to %s: %v", host, err)
		conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		return
	}
	defer targetConn.Close()

	// Send success response
	conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	// Bidirectional copy
	p.relay(conn, targetConn)
}

func (p *HTTPProxy) handleHTTP(conn net.Conn, req *http.Request) {
	// Ensure absolute URL
	if !req.URL.IsAbs() {
		logger.Debug("Non-absolute URL: %s", req.URL.String())
		return
	}

	host := req.URL.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}

	logger.Access("%s %s", req.Method, req.URL.String())

	// Remove proxy-specific headers
	req.Header.Del("Proxy-Connection")
	req.Header.Del("Proxy-Authorization")

	// Set connection header
	req.Header.Set("Connection", "close")

	// Determine routing
	action := p.router.Route(host)

	var targetConn net.Conn
	var err error

	switch action {
	case router.ActionBlock:
		resp := &http.Response{
			StatusCode: http.StatusForbidden,
			Status:     "403 Forbidden",
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader("Blocked by BR-NET")),
		}
		resp.Write(conn)
		return

	case router.ActionDirect:
		targetConn, err = net.DialTimeout("tcp", host, 10*time.Second)

	case router.ActionProxy:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		targetConn, err = p.xray.DialContext(ctx, "tcp", host)
	}

	if err != nil {
		logger.Error("Failed to connect to %s: %v", host, err)
		resp := &http.Response{
			StatusCode: http.StatusBadGateway,
			Status:     "502 Bad Gateway",
			Proto:      "HTTP/1.1",
			ProtoMajor: 1,
			ProtoMinor: 1,
			Header:     make(http.Header),
		}
		resp.Write(conn)
		return
	}
	defer targetConn.Close()

	// Forward the request
	if err := req.Write(targetConn); err != nil {
		logger.Error("Failed to write request: %v", err)
		return
	}

	// Read and forward response
	resp, err := http.ReadResponse(bufio.NewReader(targetConn), req)
	if err != nil {
		logger.Error("Failed to read response: %v", err)
		return
	}
	defer resp.Body.Close()

	// Write response to client
	resp.Write(conn)
}

func (p *HTTPProxy) relay(conn1, conn2 net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copy := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		// Signal EOF to the other side
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}

	go copy(conn1, conn2)
	go copy(conn2, conn1)

	wg.Wait()
}

// GetAddr returns the listening address
func (p *HTTPProxy) GetAddr() string {
	if p.listener != nil {
		return p.listener.Addr().String()
	}
	return p.config.Server.HTTPProxy
}

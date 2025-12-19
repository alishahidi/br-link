package core

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/alishahidi/br-link/internal/config"
	"github.com/alishahidi/br-link/pkg/linkparser"
	"github.com/alishahidi/br-link/pkg/logger"
	xraycore "github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/infra/conf/serial"
	_ "github.com/xtls/xray-core/main/distro/all"
)

// XrayCore manages the Xray-core instance
type XrayCore struct {
	mu        sync.RWMutex
	instance  *xraycore.Instance
	config    *config.Config
	socksAddr string
	running   bool
	stats     *Stats
}

// Stats holds connection statistics
type Stats struct {
	mu                sync.RWMutex
	TotalConnections  int64
	ActiveConnections int64
	BytesSent         int64
	BytesReceived     int64
	StartTime         time.Time
}

// StatsSnapshot returns a snapshot of current stats
type StatsSnapshot struct {
	TotalConnections  int64
	ActiveConnections int64
	BytesSent         int64
	BytesReceived     int64
}

// Snapshot returns a thread-safe snapshot of stats
func (s *Stats) Snapshot() StatsSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return StatsSnapshot{
		TotalConnections:  s.TotalConnections,
		ActiveConnections: s.ActiveConnections,
		BytesSent:         s.BytesSent,
		BytesReceived:     s.BytesReceived,
	}
}

// NewXrayCore creates a new XrayCore instance
func NewXrayCore(cfg *config.Config) *XrayCore {
	return &XrayCore{
		config: cfg,
		stats: &Stats{
			StartTime: time.Now(),
		},
	}
}

// Start starts the Xray core
func (x *XrayCore) Start() error {
	x.mu.Lock()
	defer x.mu.Unlock()

	if x.running {
		return fmt.Errorf("xray core already running")
	}

	// Load and modify config
	configData, err := x.loadConfigData()
	if err != nil {
		return fmt.Errorf("failed to load xray config: %w", err)
	}

	// Parse and build xray config
	xrayConfig, err := serial.LoadJSONConfig(bytes.NewReader(configData))
	if err != nil {
		return fmt.Errorf("failed to parse xray config: %w", err)
	}

	// Create and start instance
	instance, err := xraycore.New(xrayConfig)
	if err != nil {
		return fmt.Errorf("failed to create xray instance: %w", err)
	}

	if err := instance.Start(); err != nil {
		return fmt.Errorf("failed to start xray instance: %w", err)
	}

	x.instance = instance
	x.running = true

	logger.Info("Xray core started successfully")
	return nil
}

// loadConfigData loads and modifies the xray configuration
func (x *XrayCore) loadConfigData() ([]byte, error) {
	var configData []byte
	var err error

	// Priority: config_json > config_file > link > subscription
	if x.config.V2Ray.ConfigJSON != "" {
		configData = []byte(x.config.V2Ray.ConfigJSON)
	} else if x.config.V2Ray.ConfigFile != "" {
		configData, err = os.ReadFile(x.config.V2Ray.ConfigFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
	} else if x.config.V2Ray.Link != "" {
		// Parse link and convert to config
		serverConfig, err := linkparser.ParseLink(x.config.V2Ray.Link)
		if err != nil {
			return nil, fmt.Errorf("failed to parse link: %w", err)
		}
		logger.Info("Parsed %s link: %s (%s:%d)", serverConfig.Protocol, serverConfig.Name, serverConfig.Address, serverConfig.Port)
		configData, err = serverConfig.ToXrayConfig()
		if err != nil {
			return nil, fmt.Errorf("failed to generate config from link: %w", err)
		}
	} else {
		return nil, fmt.Errorf("no xray config provided")
	}

	// Parse JSON to modify it
	var cfg map[string]interface{}
	if err := json.Unmarshal(configData, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config JSON: %w", err)
	}

	// Inject internal SOCKS inbound for our proxies to use
	x.socksAddr = "127.0.0.1:10808"
	internalInbound := map[string]interface{}{
		"tag":      "br-net-internal",
		"protocol": "socks",
		"listen":   "127.0.0.1",
		"port":     10808,
		"settings": map[string]interface{}{
			"auth": "noauth",
			"udp":  true,
		},
	}

	// Add to inbounds
	inbounds, ok := cfg["inbounds"].([]interface{})
	if !ok {
		inbounds = []interface{}{}
	}
	inbounds = append(inbounds, internalInbound)
	cfg["inbounds"] = inbounds

	// Marshal back to JSON
	return json.Marshal(cfg)
}

// Stop stops the Xray core
func (x *XrayCore) Stop() error {
	x.mu.Lock()
	defer x.mu.Unlock()

	if !x.running || x.instance == nil {
		return nil
	}

	if err := x.instance.Close(); err != nil {
		return fmt.Errorf("failed to stop xray instance: %w", err)
	}

	x.instance = nil
	x.running = false

	logger.Info("Xray core stopped")
	return nil
}

// Restart restarts the Xray core
func (x *XrayCore) Restart() error {
	if err := x.Stop(); err != nil {
		return err
	}
	return x.Start()
}

// IsRunning returns whether Xray is running
func (x *XrayCore) IsRunning() bool {
	x.mu.RLock()
	defer x.mu.RUnlock()
	return x.running
}

// GetSOCKSAddr returns the internal SOCKS address for dialing
func (x *XrayCore) GetSOCKSAddr() string {
	return x.socksAddr
}

// GetStats returns current statistics
func (x *XrayCore) GetStats() *Stats {
	return x.stats
}

// DialContext dials through Xray
func (x *XrayCore) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	x.mu.RLock()
	running := x.running
	socksAddr := x.socksAddr
	x.mu.RUnlock()

	if !running {
		return nil, fmt.Errorf("xray core not running")
	}

	// Create dialer with context
	var d net.Dialer
	dialer, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to xray socks: %w", err)
	}

	// SOCKS5 handshake
	if err := socks5Handshake(dialer, addr); err != nil {
		dialer.Close()
		return nil, fmt.Errorf("socks5 handshake failed: %w", err)
	}

	// Update stats
	x.stats.mu.Lock()
	x.stats.TotalConnections++
	x.stats.ActiveConnections++
	x.stats.mu.Unlock()

	return &statsConn{
		Conn:  dialer,
		stats: x.stats,
	}, nil
}

// socks5Handshake performs SOCKS5 handshake
func socks5Handshake(conn net.Conn, targetAddr string) error {
	// Set timeout for handshake
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	defer conn.SetDeadline(time.Time{})

	// Send greeting
	_, err := conn.Write([]byte{0x05, 0x01, 0x00}) // SOCKS5, 1 method, no auth
	if err != nil {
		return fmt.Errorf("failed to send greeting: %w", err)
	}

	// Read response
	resp := make([]byte, 2)
	if _, err := conn.Read(resp); err != nil {
		return fmt.Errorf("failed to read greeting response: %w", err)
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return fmt.Errorf("socks5 auth failed: version=%d method=%d", resp[0], resp[1])
	}

	// Parse target address
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		// Try adding default port
		host = targetAddr
		port = "80"
	}

	portNum := 0
	fmt.Sscanf(port, "%d", &portNum)

	// Build connect request
	req := []byte{0x05, 0x01, 0x00} // SOCKS5, CONNECT, reserved

	// Add address
	ip := net.ParseIP(host)
	if ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01) // IPv4
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04) // IPv6
			req = append(req, ip...)
		}
	} else {
		req = append(req, 0x03)            // Domain
		req = append(req, byte(len(host))) // Domain length
		req = append(req, []byte(host)...) // Domain
	}

	// Add port
	req = append(req, byte(portNum>>8), byte(portNum&0xff))

	// Send request
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("failed to send connect request: %w", err)
	}

	// Read response header
	respHeader := make([]byte, 4)
	if _, err := conn.Read(respHeader); err != nil {
		return fmt.Errorf("failed to read response header: %w", err)
	}

	if respHeader[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: code=%d", respHeader[1])
	}

	// Read the rest of the response based on address type
	addrType := respHeader[3]
	var addrLen int
	switch addrType {
	case 0x01: // IPv4
		addrLen = 4
	case 0x03: // Domain
		lenByte := make([]byte, 1)
		if _, err := conn.Read(lenByte); err != nil {
			return err
		}
		addrLen = int(lenByte[0])
	case 0x04: // IPv6
		addrLen = 16
	}

	// Read address and port
	remaining := make([]byte, addrLen+2)
	if _, err := conn.Read(remaining); err != nil {
		return fmt.Errorf("failed to read remaining response: %w", err)
	}

	return nil
}

// statsConn wraps a connection to track statistics
type statsConn struct {
	net.Conn
	stats  *Stats
	closed bool
	mu     sync.Mutex
}

func (c *statsConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	if n > 0 {
		c.stats.mu.Lock()
		c.stats.BytesReceived += int64(n)
		c.stats.mu.Unlock()
	}
	return
}

func (c *statsConn) Write(b []byte) (n int, err error) {
	n, err = c.Conn.Write(b)
	if n > 0 {
		c.stats.mu.Lock()
		c.stats.BytesSent += int64(n)
		c.stats.mu.Unlock()
	}
	return
}

func (c *statsConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.closed {
		c.closed = true
		c.stats.mu.Lock()
		c.stats.ActiveConnections--
		c.stats.mu.Unlock()
	}
	return c.Conn.Close()
}

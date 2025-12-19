package socks5

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/alishahidi/br-link/internal/config"
	"github.com/alishahidi/br-link/internal/core"
	"github.com/alishahidi/br-link/internal/router"
	"github.com/alishahidi/br-link/pkg/logger"
)

const (
	socks5Version = 0x05

	// Auth methods
	authNone     = 0x00
	authPassword = 0x02
	authNoAccept = 0xFF

	// Commands
	cmdConnect = 0x01
	cmdBind    = 0x02
	cmdUDP     = 0x03

	// Address types
	addrIPv4   = 0x01
	addrDomain = 0x03
	addrIPv6   = 0x04

	// Reply codes
	replySuccess          = 0x00
	replyGeneralFailure   = 0x01
	replyConnectionDenied = 0x02
	replyNetworkUnreach   = 0x03
	replyHostUnreach      = 0x04
	replyConnectionRefused = 0x05
	replyTTLExpired       = 0x06
	replyCommandNotSupport = 0x07
	replyAddrTypeNotSupport = 0x08
)

// SOCKS5Proxy is a SOCKS5 proxy server
type SOCKS5Proxy struct {
	config   *config.Config
	xray     *core.XrayCore
	router   *router.Router
	listener net.Listener
	running  bool
	mu       sync.RWMutex
}

// New creates a new SOCKS5 proxy
func New(cfg *config.Config, xray *core.XrayCore, r *router.Router) *SOCKS5Proxy {
	return &SOCKS5Proxy{
		config: cfg,
		xray:   xray,
		router: r,
	}
}

// Start starts the SOCKS5 proxy server
func (p *SOCKS5Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.running {
		return fmt.Errorf("SOCKS5 proxy already running")
	}

	addr := p.config.Server.SOCKS5Proxy
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	p.listener = listener
	p.running = true

	go p.serve()

	logger.Info("SOCKS5 proxy started on %s", addr)
	return nil
}

// Stop stops the SOCKS5 proxy server
func (p *SOCKS5Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if !p.running {
		return nil
	}

	p.running = false
	if p.listener != nil {
		p.listener.Close()
	}

	logger.Info("SOCKS5 proxy stopped")
	return nil
}

func (p *SOCKS5Proxy) serve() {
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			p.mu.RLock()
			running := p.running
			p.mu.RUnlock()
			if !running {
				return
			}
			logger.Error("SOCKS5 proxy accept error: %v", err)
			continue
		}

		go p.handleConnection(conn)
	}
}

func (p *SOCKS5Proxy) handleConnection(conn net.Conn) {
	defer conn.Close()

	// Set read timeout
	conn.SetReadDeadline(time.Now().Add(30 * time.Second))

	// Handle auth negotiation
	if err := p.handleAuth(conn); err != nil {
		logger.Debug("SOCKS5 auth failed: %v", err)
		return
	}

	// Clear deadline
	conn.SetReadDeadline(time.Time{})

	// Handle request
	if err := p.handleRequest(conn); err != nil {
		logger.Debug("SOCKS5 request failed: %v", err)
	}
}

func (p *SOCKS5Proxy) handleAuth(conn net.Conn) error {
	// Read version and number of methods
	header := make([]byte, 2)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}

	if header[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version: %d", header[0])
	}

	numMethods := int(header[1])
	methods := make([]byte, numMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	// Check auth requirement
	var selectedMethod byte = authNoAccept

	if p.config.Auth.Enabled {
		for _, m := range methods {
			if m == authPassword {
				selectedMethod = authPassword
				break
			}
		}
	} else {
		for _, m := range methods {
			if m == authNone {
				selectedMethod = authNone
				break
			}
		}
	}

	// Send selected method
	conn.Write([]byte{socks5Version, selectedMethod})

	if selectedMethod == authNoAccept {
		return fmt.Errorf("no acceptable auth method")
	}

	// Handle password auth if required
	if selectedMethod == authPassword {
		return p.handlePasswordAuth(conn)
	}

	return nil
}

func (p *SOCKS5Proxy) handlePasswordAuth(conn net.Conn) error {
	// Read auth version
	version := make([]byte, 1)
	if _, err := io.ReadFull(conn, version); err != nil {
		return err
	}

	if version[0] != 0x01 {
		return fmt.Errorf("unsupported auth version")
	}

	// Read username
	usernameLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, usernameLen); err != nil {
		return err
	}

	username := make([]byte, usernameLen[0])
	if _, err := io.ReadFull(conn, username); err != nil {
		return err
	}

	// Read password
	passwordLen := make([]byte, 1)
	if _, err := io.ReadFull(conn, passwordLen); err != nil {
		return err
	}

	password := make([]byte, passwordLen[0])
	if _, err := io.ReadFull(conn, password); err != nil {
		return err
	}

	// Verify credentials
	if string(username) != p.config.Auth.Username || string(password) != p.config.Auth.Password {
		conn.Write([]byte{0x01, 0x01}) // Auth failed
		return fmt.Errorf("invalid credentials")
	}

	conn.Write([]byte{0x01, 0x00}) // Auth success
	return nil
}

func (p *SOCKS5Proxy) handleRequest(conn net.Conn) error {
	// Read request header
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return err
	}

	if header[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version")
	}

	cmd := header[1]
	addrType := header[3]

	// Read target address
	var host string
	var port uint16

	switch addrType {
	case addrIPv4:
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return err
		}
		host = net.IP(addr).String()

	case addrDomain:
		domainLen := make([]byte, 1)
		if _, err := io.ReadFull(conn, domainLen); err != nil {
			return err
		}
		domain := make([]byte, domainLen[0])
		if _, err := io.ReadFull(conn, domain); err != nil {
			return err
		}
		host = string(domain)

	case addrIPv6:
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return err
		}
		host = net.IP(addr).String()

	default:
		p.sendReply(conn, replyAddrTypeNotSupport, nil)
		return fmt.Errorf("unsupported address type: %d", addrType)
	}

	// Read port
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(conn, portBytes); err != nil {
		return err
	}
	port = binary.BigEndian.Uint16(portBytes)

	targetAddr := fmt.Sprintf("%s:%d", host, port)

	// Handle command
	switch cmd {
	case cmdConnect:
		return p.handleConnect(conn, targetAddr)
	case cmdBind:
		p.sendReply(conn, replyCommandNotSupport, nil)
		return fmt.Errorf("BIND not supported")
	case cmdUDP:
		p.sendReply(conn, replyCommandNotSupport, nil)
		return fmt.Errorf("UDP not supported yet")
	default:
		p.sendReply(conn, replyCommandNotSupport, nil)
		return fmt.Errorf("unknown command: %d", cmd)
	}
}

func (p *SOCKS5Proxy) handleConnect(conn net.Conn, targetAddr string) error {
	logger.Access("SOCKS5 CONNECT %s", targetAddr)

	// Determine routing
	action := p.router.Route(targetAddr)

	var targetConn net.Conn
	var err error

	switch action {
	case router.ActionBlock:
		p.sendReply(conn, replyConnectionDenied, nil)
		return fmt.Errorf("blocked")

	case router.ActionDirect:
		targetConn, err = net.DialTimeout("tcp", targetAddr, 10*time.Second)

	case router.ActionProxy:
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		targetConn, err = p.xray.DialContext(ctx, "tcp", targetAddr)
	}

	if err != nil {
		logger.Error("Failed to connect to %s: %v", targetAddr, err)
		p.sendReply(conn, replyHostUnreach, nil)
		return err
	}
	defer targetConn.Close()

	// Get bound address
	boundAddr := targetConn.LocalAddr().(*net.TCPAddr)

	// Send success reply
	p.sendReply(conn, replySuccess, boundAddr)

	// Relay data
	p.relay(conn, targetConn)
	return nil
}

func (p *SOCKS5Proxy) sendReply(conn net.Conn, reply byte, boundAddr *net.TCPAddr) {
	response := []byte{socks5Version, reply, 0x00}

	if boundAddr != nil {
		ip := boundAddr.IP.To4()
		if ip != nil {
			response = append(response, addrIPv4)
			response = append(response, ip...)
		} else {
			response = append(response, addrIPv6)
			response = append(response, boundAddr.IP...)
		}
		portBytes := make([]byte, 2)
		binary.BigEndian.PutUint16(portBytes, uint16(boundAddr.Port))
		response = append(response, portBytes...)
	} else {
		// Default bound address
		response = append(response, addrIPv4, 0, 0, 0, 0, 0, 0)
	}

	conn.Write(response)
}

func (p *SOCKS5Proxy) relay(conn1, conn2 net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copy := func(dst, src net.Conn) {
		defer wg.Done()
		io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
	}

	go copy(conn1, conn2)
	go copy(conn2, conn1)

	wg.Wait()
}

// GetAddr returns the listening address
func (p *SOCKS5Proxy) GetAddr() string {
	if p.listener != nil {
		return p.listener.Addr().String()
	}
	return p.config.Server.SOCKS5Proxy
}

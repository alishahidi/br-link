package linkparser

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// ServerConfig represents a parsed server configuration
type ServerConfig struct {
	Protocol string                 `json:"protocol"`
	Name     string                 `json:"name"`
	Address  string                 `json:"address"`
	Port     int                    `json:"port"`
	Settings map[string]interface{} `json:"settings"`
	Stream   *StreamSettings        `json:"streamSettings,omitempty"`
}

// StreamSettings represents transport settings
type StreamSettings struct {
	Network  string                 `json:"network"`
	Security string                 `json:"security"`
	TLS      *TLSSettings           `json:"tlsSettings,omitempty"`
	Reality  *RealitySettings       `json:"realitySettings,omitempty"`
	WS       *WSSettings            `json:"wsSettings,omitempty"`
	GRPC     *GRPCSettings          `json:"grpcSettings,omitempty"`
	TCP      *TCPSettings           `json:"tcpSettings,omitempty"`
	HTTP     *HTTPSettings          `json:"httpSettings,omitempty"`
}

type TLSSettings struct {
	ServerName string   `json:"serverName,omitempty"`
	ALPN       []string `json:"alpn,omitempty"`
	Fingerprint string  `json:"fingerprint,omitempty"`
}

type RealitySettings struct {
	ServerName  string `json:"serverName,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	ShortID     string `json:"shortId,omitempty"`
	PublicKey   string `json:"publicKey,omitempty"`
	SpiderX     string `json:"spiderX,omitempty"`
}

type WSSettings struct {
	Path    string            `json:"path,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
}

type GRPCSettings struct {
	ServiceName string `json:"serviceName,omitempty"`
	MultiMode   bool   `json:"multiMode,omitempty"`
}

type TCPSettings struct {
	Header *TCPHeader `json:"header,omitempty"`
}

type TCPHeader struct {
	Type    string                 `json:"type,omitempty"`
	Request map[string]interface{} `json:"request,omitempty"`
}

type HTTPSettings struct {
	Path string   `json:"path,omitempty"`
	Host []string `json:"host,omitempty"`
}

// ParseLink parses a V2Ray share link
func ParseLink(link string) (*ServerConfig, error) {
	link = strings.TrimSpace(link)

	switch {
	case strings.HasPrefix(link, "vless://"):
		return parseVLESS(link)
	case strings.HasPrefix(link, "vmess://"):
		return parseVMess(link)
	case strings.HasPrefix(link, "trojan://"):
		return parseTrojan(link)
	case strings.HasPrefix(link, "ss://"):
		return parseShadowsocks(link)
	default:
		return nil, fmt.Errorf("unsupported link format: %s", link[:min(20, len(link))])
	}
}

// parseVLESS parses vless:// links
// Format: vless://uuid@host:port?params#name
func parseVLESS(link string) (*ServerConfig, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid vless URL: %w", err)
	}

	uuid := u.User.Username()
	host := u.Hostname()
	portStr := u.Port()
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 443
	}

	name := u.Fragment
	if name == "" {
		name = host
	}

	// Parse query parameters
	q := u.Query()

	config := &ServerConfig{
		Protocol: "vless",
		Name:     name,
		Address:  host,
		Port:     port,
		Settings: map[string]interface{}{
			"vnext": []map[string]interface{}{
				{
					"address": host,
					"port":    port,
					"users": []map[string]interface{}{
						{
							"id":         uuid,
							"encryption": getParam(q, "encryption", "none"),
							"flow":       getParam(q, "flow", ""),
						},
					},
				},
			},
		},
		Stream: parseStreamSettings(q),
	}

	return config, nil
}

// parseVMess parses vmess:// links
// Can be either URL format or base64 JSON
func parseVMess(link string) (*ServerConfig, error) {
	data := strings.TrimPrefix(link, "vmess://")

	// Try to decode as base64 JSON first
	decoded, err := base64.StdEncoding.DecodeString(data)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(data)
	}
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(data)
	}
	if err != nil {
		decoded, err = base64.RawURLEncoding.DecodeString(data)
	}

	if err == nil {
		return parseVMessJSON(decoded)
	}

	// Try URL format
	return parseVMessURL(link)
}

func parseVMessJSON(data []byte) (*ServerConfig, error) {
	var v struct {
		V    interface{} `json:"v"`
		PS   string      `json:"ps"`
		Add  string      `json:"add"`
		Port interface{} `json:"port"`
		ID   string      `json:"id"`
		Aid  interface{} `json:"aid"`
		Net  string      `json:"net"`
		Type string      `json:"type"`
		Host string      `json:"host"`
		Path string      `json:"path"`
		TLS  string      `json:"tls"`
		SNI  string      `json:"sni"`
		ALPN string      `json:"alpn"`
		FP   string      `json:"fp"`
	}

	if err := json.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("invalid vmess JSON: %w", err)
	}

	port := 443
	switch p := v.Port.(type) {
	case float64:
		port = int(p)
	case string:
		port, _ = strconv.Atoi(p)
	}

	aid := 0
	switch a := v.Aid.(type) {
	case float64:
		aid = int(a)
	case string:
		aid, _ = strconv.Atoi(a)
	}

	name := v.PS
	if name == "" {
		name = v.Add
	}

	config := &ServerConfig{
		Protocol: "vmess",
		Name:     name,
		Address:  v.Add,
		Port:     port,
		Settings: map[string]interface{}{
			"vnext": []map[string]interface{}{
				{
					"address": v.Add,
					"port":    port,
					"users": []map[string]interface{}{
						{
							"id":       v.ID,
							"alterId":  aid,
							"security": "auto",
						},
					},
				},
			},
		},
		Stream: &StreamSettings{
			Network:  v.Net,
			Security: v.TLS,
		},
	}

	// Set stream settings
	if v.TLS == "tls" {
		config.Stream.TLS = &TLSSettings{
			ServerName: v.SNI,
		}
		if v.ALPN != "" {
			config.Stream.TLS.ALPN = strings.Split(v.ALPN, ",")
		}
		if v.FP != "" {
			config.Stream.TLS.Fingerprint = v.FP
		}
	}

	switch v.Net {
	case "ws":
		config.Stream.WS = &WSSettings{
			Path: v.Path,
		}
		if v.Host != "" {
			config.Stream.WS.Headers = map[string]string{"Host": v.Host}
		}
	case "grpc":
		config.Stream.GRPC = &GRPCSettings{
			ServiceName: v.Path,
		}
	case "tcp":
		if v.Type == "http" {
			config.Stream.TCP = &TCPSettings{
				Header: &TCPHeader{
					Type: "http",
					Request: map[string]interface{}{
						"path": []string{v.Path},
						"headers": map[string]interface{}{
							"Host": []string{v.Host},
						},
					},
				},
			}
		}
	case "http", "h2":
		config.Stream.Network = "http"
		config.Stream.HTTP = &HTTPSettings{
			Path: v.Path,
		}
		if v.Host != "" {
			config.Stream.HTTP.Host = strings.Split(v.Host, ",")
		}
	}

	return config, nil
}

func parseVMessURL(link string) (*ServerConfig, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid vmess URL: %w", err)
	}

	uuid := u.User.Username()
	host := u.Hostname()
	portStr := u.Port()
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 443
	}

	q := u.Query()

	config := &ServerConfig{
		Protocol: "vmess",
		Name:     u.Fragment,
		Address:  host,
		Port:     port,
		Settings: map[string]interface{}{
			"vnext": []map[string]interface{}{
				{
					"address": host,
					"port":    port,
					"users": []map[string]interface{}{
						{
							"id":       uuid,
							"alterId":  0,
							"security": "auto",
						},
					},
				},
			},
		},
		Stream: parseStreamSettings(q),
	}

	return config, nil
}

// parseTrojan parses trojan:// links
func parseTrojan(link string) (*ServerConfig, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid trojan URL: %w", err)
	}

	password := u.User.Username()
	host := u.Hostname()
	portStr := u.Port()
	port, _ := strconv.Atoi(portStr)
	if port == 0 {
		port = 443
	}

	name := u.Fragment
	if name == "" {
		name = host
	}

	q := u.Query()

	config := &ServerConfig{
		Protocol: "trojan",
		Name:     name,
		Address:  host,
		Port:     port,
		Settings: map[string]interface{}{
			"servers": []map[string]interface{}{
				{
					"address":  host,
					"port":     port,
					"password": password,
				},
			},
		},
		Stream: parseStreamSettings(q),
	}

	// Trojan defaults to TLS
	if config.Stream.Security == "" {
		config.Stream.Security = "tls"
		config.Stream.TLS = &TLSSettings{
			ServerName: host,
		}
	}

	return config, nil
}

// parseShadowsocks parses ss:// links
func parseShadowsocks(link string) (*ServerConfig, error) {
	u, err := url.Parse(link)
	if err != nil {
		return nil, fmt.Errorf("invalid ss URL: %w", err)
	}

	var method, password, host string
	var port int

	// Check if user info is base64 encoded
	userInfo := u.User.String()
	if userInfo != "" {
		decoded, err := base64.StdEncoding.DecodeString(userInfo)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(userInfo)
		}
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(userInfo)
		}
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(userInfo)
		}

		if err == nil {
			parts := strings.SplitN(string(decoded), ":", 2)
			if len(parts) == 2 {
				method = parts[0]
				password = parts[1]
			}
		} else {
			// Try direct format
			method = u.User.Username()
			password, _ = u.User.Password()
		}

		host = u.Hostname()
		port, _ = strconv.Atoi(u.Port())
	} else {
		// SIP002 format: ss://base64(method:password)@host:port
		data := strings.TrimPrefix(link, "ss://")
		atIndex := strings.LastIndex(data, "@")
		if atIndex > 0 {
			encoded := data[:atIndex]
			hostPort := data[atIndex+1:]

			decoded, err := base64.StdEncoding.DecodeString(encoded)
			if err != nil {
				decoded, err = base64.RawStdEncoding.DecodeString(encoded)
			}
			if err != nil {
				decoded, err = base64.URLEncoding.DecodeString(encoded)
			}
			if err != nil {
				decoded, err = base64.RawURLEncoding.DecodeString(encoded)
			}

			if err == nil {
				parts := strings.SplitN(string(decoded), ":", 2)
				if len(parts) == 2 {
					method = parts[0]
					password = parts[1]
				}
			}

			// Parse host:port
			if hashIndex := strings.Index(hostPort, "#"); hashIndex > 0 {
				hostPort = hostPort[:hashIndex]
			}
			if queryIndex := strings.Index(hostPort, "?"); queryIndex > 0 {
				hostPort = hostPort[:queryIndex]
			}

			hostPortParts := strings.Split(hostPort, ":")
			if len(hostPortParts) >= 2 {
				host = hostPortParts[0]
				port, _ = strconv.Atoi(hostPortParts[1])
			}
		}
	}

	if host == "" {
		host = u.Hostname()
	}
	if port == 0 {
		port, _ = strconv.Atoi(u.Port())
	}
	if port == 0 {
		port = 443
	}

	name := u.Fragment
	if name == "" {
		name = host
	}

	config := &ServerConfig{
		Protocol: "shadowsocks",
		Name:     name,
		Address:  host,
		Port:     port,
		Settings: map[string]interface{}{
			"servers": []map[string]interface{}{
				{
					"address":  host,
					"port":     port,
					"method":   method,
					"password": password,
				},
			},
		},
	}

	return config, nil
}

// parseStreamSettings parses common stream settings from query params
func parseStreamSettings(q url.Values) *StreamSettings {
	stream := &StreamSettings{
		Network:  getParam(q, "type", "tcp"),
		Security: getParam(q, "security", ""),
	}

	// Handle security
	switch stream.Security {
	case "tls":
		stream.TLS = &TLSSettings{
			ServerName:  getParam(q, "sni", ""),
			Fingerprint: getParam(q, "fp", ""),
		}
		if alpn := getParam(q, "alpn", ""); alpn != "" {
			stream.TLS.ALPN = strings.Split(alpn, ",")
		}
	case "reality":
		stream.Reality = &RealitySettings{
			ServerName:  getParam(q, "sni", ""),
			Fingerprint: getParam(q, "fp", ""),
			ShortID:     getParam(q, "sid", ""),
			PublicKey:   getParam(q, "pbk", ""),
			SpiderX:     getParam(q, "spx", ""),
		}
	}

	// Handle transport
	switch stream.Network {
	case "ws":
		stream.WS = &WSSettings{
			Path: getParam(q, "path", "/"),
		}
		if host := getParam(q, "host", ""); host != "" {
			stream.WS.Headers = map[string]string{"Host": host}
		}
	case "grpc":
		stream.GRPC = &GRPCSettings{
			ServiceName: getParam(q, "serviceName", getParam(q, "path", "")),
			MultiMode:   getParam(q, "mode", "") == "multi",
		}
	case "tcp":
		if headerType := getParam(q, "headerType", ""); headerType == "http" {
			stream.TCP = &TCPSettings{
				Header: &TCPHeader{
					Type: "http",
					Request: map[string]interface{}{
						"path": []string{getParam(q, "path", "/")},
					},
				},
			}
		}
	case "http", "h2":
		stream.Network = "http"
		stream.HTTP = &HTTPSettings{
			Path: getParam(q, "path", "/"),
		}
		if host := getParam(q, "host", ""); host != "" {
			stream.HTTP.Host = strings.Split(host, ",")
		}
	}

	return stream
}

func getParam(q url.Values, key, defaultVal string) string {
	if v := q.Get(key); v != "" {
		return v
	}
	return defaultVal
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ToXrayConfig converts ServerConfig to Xray JSON config
func (s *ServerConfig) ToXrayConfig() ([]byte, error) {
	outbound := map[string]interface{}{
		"tag":      "proxy",
		"protocol": s.Protocol,
		"settings": s.Settings,
	}

	if s.Stream != nil {
		streamSettings := map[string]interface{}{
			"network": s.Stream.Network,
		}

		if s.Stream.Security != "" {
			streamSettings["security"] = s.Stream.Security
		}

		if s.Stream.TLS != nil {
			tlsSettings := map[string]interface{}{}
			if s.Stream.TLS.ServerName != "" {
				tlsSettings["serverName"] = s.Stream.TLS.ServerName
			}
			if len(s.Stream.TLS.ALPN) > 0 {
				tlsSettings["alpn"] = s.Stream.TLS.ALPN
			}
			if s.Stream.TLS.Fingerprint != "" {
				tlsSettings["fingerprint"] = s.Stream.TLS.Fingerprint
			}
			if len(tlsSettings) > 0 {
				streamSettings["tlsSettings"] = tlsSettings
			}
		}

		if s.Stream.Reality != nil {
			realitySettings := map[string]interface{}{}
			if s.Stream.Reality.ServerName != "" {
				realitySettings["serverName"] = s.Stream.Reality.ServerName
			}
			if s.Stream.Reality.Fingerprint != "" {
				realitySettings["fingerprint"] = s.Stream.Reality.Fingerprint
			}
			if s.Stream.Reality.ShortID != "" {
				realitySettings["shortId"] = s.Stream.Reality.ShortID
			}
			if s.Stream.Reality.PublicKey != "" {
				realitySettings["publicKey"] = s.Stream.Reality.PublicKey
			}
			if s.Stream.Reality.SpiderX != "" {
				realitySettings["spiderX"] = s.Stream.Reality.SpiderX
			}
			if len(realitySettings) > 0 {
				streamSettings["realitySettings"] = realitySettings
			}
		}

		if s.Stream.WS != nil {
			wsSettings := map[string]interface{}{}
			if s.Stream.WS.Path != "" {
				wsSettings["path"] = s.Stream.WS.Path
			}
			if len(s.Stream.WS.Headers) > 0 {
				wsSettings["headers"] = s.Stream.WS.Headers
			}
			if len(wsSettings) > 0 {
				streamSettings["wsSettings"] = wsSettings
			}
		}

		if s.Stream.GRPC != nil {
			grpcSettings := map[string]interface{}{}
			if s.Stream.GRPC.ServiceName != "" {
				grpcSettings["serviceName"] = s.Stream.GRPC.ServiceName
			}
			if s.Stream.GRPC.MultiMode {
				grpcSettings["multiMode"] = true
			}
			if len(grpcSettings) > 0 {
				streamSettings["grpcSettings"] = grpcSettings
			}
		}

		if s.Stream.TCP != nil && s.Stream.TCP.Header != nil {
			streamSettings["tcpSettings"] = map[string]interface{}{
				"header": s.Stream.TCP.Header,
			}
		}

		if s.Stream.HTTP != nil {
			httpSettings := map[string]interface{}{}
			if s.Stream.HTTP.Path != "" {
				httpSettings["path"] = s.Stream.HTTP.Path
			}
			if len(s.Stream.HTTP.Host) > 0 {
				httpSettings["host"] = s.Stream.HTTP.Host
			}
			if len(httpSettings) > 0 {
				streamSettings["httpSettings"] = httpSettings
			}
		}

		outbound["streamSettings"] = streamSettings
	}

	config := map[string]interface{}{
		"log": map[string]interface{}{
			"loglevel": "warning",
		},
		"outbounds": []interface{}{
			outbound,
			map[string]interface{}{
				"tag":      "direct",
				"protocol": "freedom",
				"settings": map[string]interface{}{},
			},
			map[string]interface{}{
				"tag":      "block",
				"protocol": "blackhole",
				"settings": map[string]interface{}{},
			},
		},
	}

	return json.MarshalIndent(config, "", "  ")
}

// ParseMultipleLinks parses multiple links (one per line or comma separated)
func ParseMultipleLinks(input string) ([]*ServerConfig, error) {
	var configs []*ServerConfig

	// Split by newlines and commas
	lines := strings.Split(input, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Also split by comma for inline multiple links
		parts := strings.Split(line, ",")
		for _, part := range parts {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}

			config, err := ParseLink(part)
			if err != nil {
				// Skip invalid links
				continue
			}
			configs = append(configs, config)
		}
	}

	if len(configs) == 0 {
		return nil, fmt.Errorf("no valid links found")
	}

	return configs, nil
}

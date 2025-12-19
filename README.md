# BR-NET

```
    ____  ____        _   ____________
   / __ )/ __ \      / | / / ____/_  /
  / __  / /_/ /_____/  |/ / __/   / /
 / /_/ / _, _/_____/ /|  / /___  / /
/_____/_/ |_|     /_/ |_/_____/ /_/

   V2Ray Bridge Network Proxy
```

[![Go Version](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat&logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Release](https://img.shields.io/github/v/release/alishahidi/br-link)](https://github.com/alishahidi/br-link/releases)

**BR-NET** is a powerful V2Ray/Xray bridge proxy that provides HTTP, SOCKS5, and a unique **Chain Gateway** for accessing any URL without client proxy configuration.

## Features

- **V2Ray Share Links** - Just paste your `vless://`, `vmess://`, `trojan://`, or `ss://` link
- **HTTP Proxy** - Standard HTTP/HTTPS proxy for browsers and applications
- **SOCKS5 Proxy** - Universal SOCKS5 proxy support
- **Chain Gateway** - Access any URL through a simple HTTP endpoint (no proxy config needed!)
- **Web Dashboard** - Real-time statistics and monitoring
- **Smart Routing** - Direct access for local networks, proxy for blocked sites
- **Single Binary** - No dependencies, just download and run

## Architecture

```
                                    BR-NET
    ┌─────────────────────────────────────────────────────────────────┐
    │                                                                 │
    │   ┌─────────────┐                                               │
    │   │ HTTP Proxy  │────┐                                          │
    │   │   :8080     │    │                                          │
    │   └─────────────┘    │      ┌──────────────┐                    │
    │                      │      │              │                    │
    │   ┌─────────────┐    ├─────►│   Router     │                    │
    │   │SOCKS5 Proxy │    │      │              │      ┌──────────┐  │
    │   │   :1080     │────┤      │ ┌──────────┐ │      │          │  │
    │   └─────────────┘    │      │ │  Direct  │─┼─────►│ Internet │  │
    │                      │      │ └──────────┘ │      │          │  │
    │   ┌─────────────┐    │      │              │      └──────────┘  │
    │   │   Gateway   │────┤      │ ┌──────────┐ │      ┌──────────┐  │
    │   │   :2090     │    │      │ │  V2Ray   │─┼─────►│  Proxy   │  │
    │   │/p/https/... │    │      │ │  Core    │ │      │  Server  │  │
    │   └─────────────┘    │      │ └──────────┘ │      └──────────┘  │
    │                      │      │              │                    │
    │   ┌─────────────┐    │      └──────────────┘                    │
    │   │  Dashboard  │────┘                                          │
    │   │   :9090     │                                               │
    │   └─────────────┘                                               │
    │                                                                 │
    └─────────────────────────────────────────────────────────────────┘
```

## Quick Start

### Download

```bash
# Linux AMD64
curl -Lo br-net https://github.com/alishahidi/br-link/releases/latest/download/br-net-linux-amd64
chmod +x br-net

# Linux ARM64
curl -Lo br-net https://github.com/alishahidi/br-link/releases/latest/download/br-net-linux-arm64
chmod +x br-net

# macOS AMD64
curl -Lo br-net https://github.com/alishahidi/br-link/releases/latest/download/br-net-darwin-amd64
chmod +x br-net

# macOS ARM64 (Apple Silicon)
curl -Lo br-net https://github.com/alishahidi/br-link/releases/latest/download/br-net-darwin-arm64
chmod +x br-net
```

### Run with V2Ray Link

```bash
# VLESS
./br-net -link "vless://uuid@server:port?type=grpc&security=tls#name"

# VMess
./br-net -link "vmess://base64..."

# Trojan
./br-net -link "trojan://password@server:port#name"

# Shadowsocks
./br-net -link "ss://base64...#name"
```

### Use the Proxies

```bash
# HTTP Proxy
curl -x http://127.0.0.1:8080 https://example.com

# SOCKS5 Proxy
curl -x socks5://127.0.0.1:1080 https://example.com

# Chain Gateway (NO PROXY CONFIG NEEDED!)
curl http://127.0.0.1:2090/p/https/example.com/path

# Open Dashboard
open http://127.0.0.1:9090
```

## Chain Gateway

The Chain Gateway is the killer feature of BR-NET. Access any blocked URL without configuring proxy settings:

```
┌─────────────────────────────────────────────────────────────────────┐
│                         Chain Gateway                               │
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│  Original URL:                                                      │
│  https://blocked-site.com/api/v1/data                               │
│                                                                     │
│  Through Gateway:                                                   │
│  http://127.0.0.1:2090/p/https/blocked-site.com/api/v1/data         │
│                       ▲                                             │
│                       │                                             │
│            ┌──────────┴──────────┐                                  │
│            │  /p/{scheme}/{host}{path}                              │
│            └─────────────────────┘                                  │
│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
```

### Examples

```bash
# Access Docker Registry
curl http://127.0.0.1:2090/p/https/registry-1.docker.io/v2/

# Access GitHub API
curl http://127.0.0.1:2090/p/https/api.github.com/users/octocat

# Access any blocked site
curl http://127.0.0.1:2090/p/https/blocked-site.com/page

# Works in browser too!
# Just paste: http://127.0.0.1:2090/p/https/example.com
```

### Docker with Chain Gateway

```bash
# Pull images through the gateway
HTTPS_PROXY=http://127.0.0.1:8080 docker pull nginx

# Or configure Docker daemon
# /etc/docker/daemon.json
{
  "proxies": {
    "http-proxy": "http://127.0.0.1:8080",
    "https-proxy": "http://127.0.0.1:8080"
  }
}
```

## Configuration

### CLI Options

```
OPTIONS:
    -c <path>        Path to config file (YAML)
    -v2ray <path>    Path to V2Ray/Xray config file (JSON)
    -link <link>     V2Ray share link (vless://, vmess://, trojan://, ss://)
    -http <addr>     HTTP proxy address (default: :8080)
    -socks <addr>    SOCKS5 proxy address (default: :1080)
    -gateway <addr>  Chain gateway address (default: :2090)
    -api <addr>      API/Dashboard address (default: :9090)
    -log <level>     Log level: debug, info, warn, error (default: info)
```

### Config File (YAML)

```yaml
server:
  http_proxy: ":8080"
  socks5_proxy: ":1080"
  gateway: ":2090"
  api: ":9090"

v2ray:
  # Option 1: Share link
  link: "vless://uuid@server:port?type=grpc#name"

  # Option 2: Config file
  # config_file: "./v2ray.json"

routing:
  # Direct access (no proxy)
  direct:
    - "localhost"
    - "127.*"
    - "192.168.*"
    - "10.*"
    - "*.local"

  # Always proxy
  proxy:
    - "*.google.com"
    - "*.github.com"
    - "*.docker.io"

  # Default action
  default: "proxy"

features:
  dashboard: true
  pac_file: true

logging:
  level: "info"
```

## Supported Protocols

| Protocol | Link Format | Transport |
|----------|-------------|-----------|
| VLESS | `vless://uuid@host:port?...#name` | TCP, WS, gRPC, HTTP/2 |
| VMess | `vmess://base64-json` | TCP, WS, gRPC, HTTP/2 |
| Trojan | `trojan://pass@host:port?...#name` | TCP, WS, gRPC |
| Shadowsocks | `ss://base64@host:port#name` | TCP, UDP |

### Link Parameters

```
?type=tcp|ws|grpc|http
&security=none|tls|reality
&sni=example.com
&fp=chrome|firefox|safari
&pbk=...  (Reality public key)
&sid=...  (Reality short ID)
&path=/path
&host=example.com
&serviceName=grpc-service
&mode=multi|gun
#name
```

## API Endpoints

| Endpoint | Description |
|----------|-------------|
| `GET /api/status` | System status and uptime |
| `GET /api/stats` | Connection statistics |
| `GET /api/config` | Current configuration |
| `POST /api/routing/test` | Test routing for a domain |
| `POST /api/xray/restart` | Restart Xray core |
| `GET /health` | Health check |

## Building from Source

```bash
# Clone
git clone https://github.com/alishahidi/br-link.git
cd br-link

# Build
go build -o br-net ./cmd/br-net/

# Build for all platforms
GOOS=linux GOARCH=amd64 go build -o br-net-linux-amd64 ./cmd/br-net/
GOOS=linux GOARCH=arm64 go build -o br-net-linux-arm64 ./cmd/br-net/
GOOS=darwin GOARCH=amd64 go build -o br-net-darwin-amd64 ./cmd/br-net/
GOOS=darwin GOARCH=arm64 go build -o br-net-darwin-arm64 ./cmd/br-net/
GOOS=windows GOARCH=amd64 go build -o br-net-windows-amd64.exe ./cmd/br-net/
```

## Browser Setup

### Firefox
1. Settings → Network Settings → Manual Proxy
2. HTTP Proxy: `127.0.0.1` Port: `8080`
3. Check "Also use this proxy for HTTPS"

### Chrome
```bash
google-chrome --proxy-server="http://127.0.0.1:8080"
```

### System-wide (Linux)
```bash
export http_proxy=http://127.0.0.1:8080
export https_proxy=http://127.0.0.1:8080
export HTTP_PROXY=http://127.0.0.1:8080
export HTTPS_PROXY=http://127.0.0.1:8080
```

### PAC File (Auto-config)
```
http://127.0.0.1:2090/pac
```

## Systemd Service

```ini
# /etc/systemd/system/br-net.service
[Unit]
Description=BR-NET V2Ray Bridge Proxy
After=network.target

[Service]
Type=simple
User=nobody
ExecStart=/usr/local/bin/br-net -link "vless://..."
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl enable br-net
sudo systemctl start br-net
```

## License

MIT License - see [LICENSE](LICENSE) for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.

## Acknowledgments

- [Xray-core](https://github.com/XTLS/Xray-core) - The core proxy engine
- [V2Ray](https://github.com/v2fly/v2ray-core) - The original V2Ray project

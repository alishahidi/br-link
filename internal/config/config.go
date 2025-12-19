package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the main configuration structure
type Config struct {
	Server   ServerConfig   `yaml:"server"`
	V2Ray    V2RayConfig    `yaml:"v2ray"`
	Routing  RoutingConfig  `yaml:"routing"`
	DNS      DNSConfig      `yaml:"dns"`
	Features FeaturesConfig `yaml:"features"`
	Logging  LoggingConfig  `yaml:"logging"`
	Auth     AuthConfig     `yaml:"auth"`
}

// ServerConfig contains proxy server addresses
type ServerConfig struct {
	HTTPProxy   string `yaml:"http_proxy"`
	SOCKS5Proxy string `yaml:"socks5_proxy"`
	Gateway     string `yaml:"gateway"`
	API         string `yaml:"api"`
}

// V2RayConfig contains V2Ray/Xray configuration
type V2RayConfig struct {
	ConfigFile     string         `yaml:"config_file"`
	ConfigJSON     string         `yaml:"config_json"`
	Link           string         `yaml:"link"`           // vless://, vmess://, trojan://, ss:// link
	Subscription   string         `yaml:"subscription"`
	AutoUpdate     bool           `yaml:"auto_update"`
	UpdateInterval string         `yaml:"update_interval"`
	Servers        []ServerEntry  `yaml:"servers"`
}

// ServerEntry represents a single V2Ray server
type ServerEntry struct {
	Name     string `yaml:"name"`
	Config   string `yaml:"config"`
	Priority int    `yaml:"priority"`
	Enabled  bool   `yaml:"enabled"`
}

// RoutingConfig contains routing rules
type RoutingConfig struct {
	Direct  []string `yaml:"direct"`
	Proxy   []string `yaml:"proxy"`
	Block   []string `yaml:"block"`
	Default string   `yaml:"default"`
}

// DNSConfig contains DNS settings
type DNSConfig struct {
	Upstream    string   `yaml:"upstream"`
	UseProxy    bool     `yaml:"use_proxy"`
	Hosts       map[string]string `yaml:"hosts"`
	FakeDNS     bool     `yaml:"fake_dns"`
}

// FeaturesConfig contains feature toggles
type FeaturesConfig struct {
	Dashboard       bool   `yaml:"dashboard"`
	PACFile         bool   `yaml:"pac_file"`
	SpeedTest       bool   `yaml:"speed_test"`
	HealthCheck     bool   `yaml:"health_check"`
	HealthInterval  string `yaml:"health_interval"`
	TransparentMode bool   `yaml:"transparent_mode"`
	TrafficStats    bool   `yaml:"traffic_stats"`
	Cache           bool   `yaml:"cache"`
	CacheTTL        string `yaml:"cache_ttl"`
}

// LoggingConfig contains logging settings
type LoggingConfig struct {
	Level     string `yaml:"level"`
	File      string `yaml:"file"`
	AccessLog bool   `yaml:"access_log"`
	MaxSize   int    `yaml:"max_size"`
	MaxAge    int    `yaml:"max_age"`
}

// AuthConfig contains authentication settings
type AuthConfig struct {
	Enabled  bool   `yaml:"enabled"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	Token    string `yaml:"token"`
}

// DefaultConfig returns a config with default values
func DefaultConfig() *Config {
	return &Config{
		Server: ServerConfig{
			HTTPProxy:   ":8080",
			SOCKS5Proxy: ":1080",
			Gateway:     ":2090",
			API:         ":9090",
		},
		V2Ray: V2RayConfig{
			AutoUpdate:     false,
			UpdateInterval: "6h",
		},
		Routing: RoutingConfig{
			Direct: []string{
				"localhost",
				"127.*",
				"10.*",
				"172.16.*",
				"172.17.*",
				"172.18.*",
				"172.19.*",
				"172.20.*",
				"172.21.*",
				"172.22.*",
				"172.23.*",
				"172.24.*",
				"172.25.*",
				"172.26.*",
				"172.27.*",
				"172.28.*",
				"172.29.*",
				"172.30.*",
				"172.31.*",
				"192.168.*",
				"*.local",
			},
			Proxy:   []string{},
			Block:   []string{},
			Default: "proxy",
		},
		DNS: DNSConfig{
			Upstream: "8.8.8.8:53",
			UseProxy: true,
			Hosts:    make(map[string]string),
		},
		Features: FeaturesConfig{
			Dashboard:      true,
			PACFile:        true,
			SpeedTest:      true,
			HealthCheck:    true,
			HealthInterval: "30s",
			TrafficStats:   true,
			Cache:          false,
			CacheTTL:       "5m",
		},
		Logging: LoggingConfig{
			Level:     "info",
			AccessLog: true,
			MaxSize:   100,
			MaxAge:    7,
		},
		Auth: AuthConfig{
			Enabled: false,
		},
	}
}

// Load loads configuration from a YAML file
func Load(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config file: %w", err)
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid configuration: %w", err)
	}

	return cfg, nil
}

// Save saves the configuration to a YAML file
func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("failed to marshal config: %w", err)
	}

	if err := os.WriteFile(path, data, 0644); err != nil {
		return fmt.Errorf("failed to write config file: %w", err)
	}

	return nil
}

// Validate validates the configuration
func (c *Config) Validate() error {
	// Check if at least one V2Ray config source is provided
	hasV2RayConfig := c.V2Ray.ConfigFile != "" ||
		c.V2Ray.ConfigJSON != "" ||
		c.V2Ray.Link != "" ||
		c.V2Ray.Subscription != "" ||
		len(c.V2Ray.Servers) > 0

	if !hasV2RayConfig {
		return fmt.Errorf("no V2Ray configuration provided")
	}

	// Validate routing default
	if c.Routing.Default != "proxy" && c.Routing.Default != "direct" && c.Routing.Default != "block" {
		return fmt.Errorf("invalid routing default: %s (must be proxy, direct, or block)", c.Routing.Default)
	}

	// Validate intervals
	if c.Features.HealthCheck {
		if _, err := time.ParseDuration(c.Features.HealthInterval); err != nil {
			return fmt.Errorf("invalid health_interval: %w", err)
		}
	}

	return nil
}

// GetHealthInterval returns health check interval as duration
func (c *Config) GetHealthInterval() time.Duration {
	d, _ := time.ParseDuration(c.Features.HealthInterval)
	if d == 0 {
		d = 30 * time.Second
	}
	return d
}

// GetUpdateInterval returns subscription update interval as duration
func (c *Config) GetUpdateInterval() time.Duration {
	d, _ := time.ParseDuration(c.V2Ray.UpdateInterval)
	if d == 0 {
		d = 6 * time.Hour
	}
	return d
}

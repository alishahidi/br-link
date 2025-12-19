package router

import (
	"net"
	"strings"
	"sync"

	"github.com/alishahidi/br-link/internal/config"
	"github.com/alishahidi/br-link/pkg/logger"
)

// Action represents routing action
type Action int

const (
	ActionProxy Action = iota
	ActionDirect
	ActionBlock
)

func (a Action) String() string {
	switch a {
	case ActionProxy:
		return "proxy"
	case ActionDirect:
		return "direct"
	case ActionBlock:
		return "block"
	default:
		return "unknown"
	}
}

// Router handles routing decisions
type Router struct {
	mu            sync.RWMutex
	directRules   []matcher
	proxyRules    []matcher
	blockRules    []matcher
	defaultAction Action
}

// matcher interface for different matching types
type matcher interface {
	Match(host string) bool
}

// domainMatcher matches exact domain or suffix
type domainMatcher struct {
	domain string
	suffix bool
}

func (m *domainMatcher) Match(host string) bool {
	host = strings.ToLower(host)
	if m.suffix {
		return strings.HasSuffix(host, m.domain) || host == strings.TrimPrefix(m.domain, ".")
	}
	return host == m.domain
}

// wildcardMatcher matches wildcard patterns
type wildcardMatcher struct {
	pattern string
}

func (m *wildcardMatcher) Match(host string) bool {
	return matchWildcard(m.pattern, strings.ToLower(host))
}

// cidrMatcher matches IP ranges
type cidrMatcher struct {
	network *net.IPNet
}

func (m *cidrMatcher) Match(host string) bool {
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return m.network.Contains(ip)
}

// ipMatcher matches exact IP or wildcard IP pattern
type ipMatcher struct {
	pattern string
}

func (m *ipMatcher) Match(host string) bool {
	return matchWildcard(m.pattern, host)
}

// NewRouter creates a new router from config
func NewRouter(cfg *config.RoutingConfig) *Router {
	r := &Router{}

	// Parse default action
	switch cfg.Default {
	case "direct":
		r.defaultAction = ActionDirect
	case "block":
		r.defaultAction = ActionBlock
	default:
		r.defaultAction = ActionProxy
	}

	// Parse rules
	r.directRules = parseRules(cfg.Direct)
	r.proxyRules = parseRules(cfg.Proxy)
	r.blockRules = parseRules(cfg.Block)

	logger.Info("Router initialized: direct=%d, proxy=%d, block=%d rules, default=%s",
		len(r.directRules), len(r.proxyRules), len(r.blockRules), r.defaultAction)

	return r
}

// parseRules converts string patterns to matchers
func parseRules(patterns []string) []matcher {
	var matchers []matcher

	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			continue
		}

		m := parseSingleRule(pattern)
		if m != nil {
			matchers = append(matchers, m)
		}
	}

	return matchers
}

func parseSingleRule(pattern string) matcher {
	// Check for CIDR notation
	if strings.Contains(pattern, "/") {
		_, network, err := net.ParseCIDR(pattern)
		if err == nil {
			return &cidrMatcher{network: network}
		}
	}

	// Check for IP-like pattern (contains digits and dots, possibly wildcards)
	if isIPPattern(pattern) {
		return &ipMatcher{pattern: pattern}
	}

	// Check for wildcard domain
	if strings.Contains(pattern, "*") {
		return &wildcardMatcher{pattern: strings.ToLower(pattern)}
	}

	// Check for suffix domain (starts with .)
	if strings.HasPrefix(pattern, ".") {
		return &domainMatcher{domain: strings.ToLower(pattern), suffix: true}
	}

	// Exact domain match
	return &domainMatcher{domain: strings.ToLower(pattern), suffix: false}
}

func isIPPattern(s string) bool {
	// Simple check: contains only digits, dots, and wildcards
	for _, c := range s {
		if !((c >= '0' && c <= '9') || c == '.' || c == '*') {
			return false
		}
	}
	return strings.Contains(s, ".") && !strings.Contains(s, "..")
}

// Route determines the action for a given host
func (r *Router) Route(host string) Action {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// Remove port if present
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	// Check block rules first
	for _, m := range r.blockRules {
		if m.Match(host) {
			logger.Debug("Route %s -> BLOCK (matched rule)", host)
			return ActionBlock
		}
	}

	// Check direct rules
	for _, m := range r.directRules {
		if m.Match(host) {
			logger.Debug("Route %s -> DIRECT (matched rule)", host)
			return ActionDirect
		}
	}

	// Check proxy rules
	for _, m := range r.proxyRules {
		if m.Match(host) {
			logger.Debug("Route %s -> PROXY (matched rule)", host)
			return ActionProxy
		}
	}

	// Default action
	logger.Debug("Route %s -> %s (default)", host, r.defaultAction)
	return r.defaultAction
}

// AddDirectRule adds a direct routing rule
func (r *Router) AddDirectRule(pattern string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if m := parseSingleRule(pattern); m != nil {
		r.directRules = append(r.directRules, m)
	}
}

// AddProxyRule adds a proxy routing rule
func (r *Router) AddProxyRule(pattern string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if m := parseSingleRule(pattern); m != nil {
		r.proxyRules = append(r.proxyRules, m)
	}
}

// AddBlockRule adds a block routing rule
func (r *Router) AddBlockRule(pattern string) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if m := parseSingleRule(pattern); m != nil {
		r.blockRules = append(r.blockRules, m)
	}
}

// matchWildcard matches a wildcard pattern against a string
func matchWildcard(pattern, str string) bool {
	pattern = strings.ToLower(pattern)
	str = strings.ToLower(str)

	// Simple wildcard matching
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == str
	}

	// Check prefix
	if parts[0] != "" && !strings.HasPrefix(str, parts[0]) {
		return false
	}

	// Check suffix
	if parts[len(parts)-1] != "" && !strings.HasSuffix(str, parts[len(parts)-1]) {
		return false
	}

	// Check middle parts
	pos := len(parts[0])
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(str[pos:], parts[i])
		if idx == -1 {
			return false
		}
		pos += idx + len(parts[i])
	}

	return true
}

// IsPrivateIP checks if an IP is private
func IsPrivateIP(ip net.IP) bool {
	if ip == nil {
		return false
	}

	private := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}

	for _, cidr := range private {
		_, network, _ := net.ParseCIDR(cidr)
		if network.Contains(ip) {
			return true
		}
	}

	return false
}

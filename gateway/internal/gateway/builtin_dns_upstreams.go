package gateway

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

type dnsUpstreamsSnapshot struct {
	Upstream          string   `json:"upstream"`
	FallbackUpstreams []string `json:"fallback_upstreams"`
	Source            string   `json:"-"` // "env" | "file"
}

var errDNSUpstreamsPersist = errors.New("cannot persist DNS upstreams")

// validateDNSUpstream validates and canonicalizes a DNS upstream address into host:port.
// Accepts IPv4, IPv6 (bare or bracketed), or a valid domain/localhost, with optional port (defaults to 53).
func validateDNSUpstream(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("DNS upstream cannot be empty")
	}
	if strings.Contains(s, "://") || strings.Contains(s, "/") {
		return "", fmt.Errorf("invalid DNS upstream %q: scheme or path is not allowed", raw)
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return "", fmt.Errorf("invalid DNS upstream %q: whitespace or control character is not allowed", raw)
		}
	}

	var host, portStr string
	bracketed := strings.HasPrefix(s, "[")
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, portStr = h, p
		if portStr == "" {
			return "", fmt.Errorf("invalid DNS upstream port in %q", raw)
		}
	} else if bracketed {
		if !strings.HasSuffix(s, "]") {
			return "", fmt.Errorf("invalid DNS upstream %q", raw)
		}
		host = s[1 : len(s)-1]
		portStr = "53"
	} else if ip, ipErr := netip.ParseAddr(s); ipErr == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("invalid DNS upstream %q: IP zone is not allowed", raw)
		}
		return net.JoinHostPort(ip.String(), "53"), nil
	} else {
		if strings.Contains(s, ":") {
			return "", fmt.Errorf("invalid DNS upstream %q", raw)
		}
		host = s
		portStr = "53"
	}

	if host == "" {
		return "", fmt.Errorf("invalid DNS upstream host in %q", raw)
	}
	for _, c := range portStr {
		if c < '0' || c > '9' {
			return "", fmt.Errorf("invalid DNS upstream port in %q", raw)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", fmt.Errorf("invalid DNS upstream port in %q", raw)
	}

	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Zone() != "" {
			return "", fmt.Errorf("invalid DNS upstream %q: IP zone is not allowed", raw)
		}
		if bracketed && !ip.Is6() {
			return "", fmt.Errorf("invalid DNS upstream %q: brackets require an IPv6 address", raw)
		}
		return net.JoinHostPort(ip.String(), strconv.Itoa(port)), nil
	}
	if bracketed {
		return "", fmt.Errorf("invalid DNS upstream %q: brackets require an IPv6 address", raw)
	}

	domain := strings.TrimSuffix(strings.ToLower(host), ".")
	if domain != "localhost" && !validDNSDomain(domain) {
		return "", fmt.Errorf("invalid DNS upstream host in %q", raw)
	}
	return net.JoinHostPort(domain, strconv.Itoa(port)), nil
}

func validateDNSUpstreams(primaryRaw string, fallbacksRaw []string) (string, []string, error) {
	primary, err := validateDNSUpstream(primaryRaw)
	if err != nil {
		return "", nil, err
	}
	seen := make(map[string]struct{}, len(fallbacksRaw)+1)
	seen[primary] = struct{}{}
	fallbacks := make([]string, 0, len(fallbacksRaw))
	for _, raw := range fallbacksRaw {
		addr, err := validateDNSUpstream(raw)
		if err != nil {
			return "", nil, err
		}
		if _, dup := seen[addr]; dup {
			continue
		}
		seen[addr] = struct{}{}
		fallbacks = append(fallbacks, addr)
	}
	if len(fallbacks) > maxBuiltinDNSFallbackUpstreams {
		return "", nil, fmt.Errorf("too many fallback upstreams: maximum is %d", maxBuiltinDNSFallbackUpstreams)
	}
	return primary, fallbacks, nil
}

func cloneUpstreamsSnapshot(snap dnsUpstreamsSnapshot) *dnsUpstreamsSnapshot {
	fbs := slices.Clone(snap.FallbackUpstreams)
	if fbs == nil {
		fbs = []string{}
	}
	return &dnsUpstreamsSnapshot{
		Upstream:          snap.Upstream,
		FallbackUpstreams: fbs,
		Source:            snap.Source,
	}
}

func (d *builtinDNS) currentUpstreams() *dnsUpstreamsSnapshot {
	if snap := d.upstreams.Load(); snap != nil {
		return snap
	}
	return &d.envUpstreams
}

func (d *builtinDNS) loadUpstreams() error {
	primary, fallbacks, err := validateDNSUpstreams(d.envUpstreams.Upstream, d.envUpstreams.FallbackUpstreams)
	if err != nil {
		return err
	}
	d.envUpstreams = dnsUpstreamsSnapshot{
		Upstream:          primary,
		FallbackUpstreams: fallbacks,
		Source:            "env",
	}
	d.upstreams.Store(cloneUpstreamsSnapshot(d.envUpstreams))

	if d.cfg.UpstreamsPath == "" {
		return nil
	}
	data, err := os.ReadFile(d.cfg.UpstreamsPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var persisted dnsUpstreamsSnapshot
	if err := json.Unmarshal(data, &persisted); err != nil {
		return errors.New("invalid DNS upstreams file")
	}
	filePrimary, fileFallbacks, err := validateDNSUpstreams(persisted.Upstream, persisted.FallbackUpstreams)
	if err != nil {
		return fmt.Errorf("invalid DNS upstreams file: %w", err)
	}
	d.upstreams.Store(&dnsUpstreamsSnapshot{
		Upstream:          filePrimary,
		FallbackUpstreams: fileFallbacks,
		Source:            "file",
	})
	return nil
}

func (d *builtinDNS) setUpstreams(primaryRaw string, fallbacksRaw []string) (*dnsUpstreamsSnapshot, error) {
	primary, fallbacks, err := validateDNSUpstreams(primaryRaw, fallbacksRaw)
	if err != nil {
		return nil, err
	}
	d.upstreamsMu.Lock()
	defer d.upstreamsMu.Unlock()
	next := &dnsUpstreamsSnapshot{
		Upstream:          primary,
		FallbackUpstreams: fallbacks,
		Source:            "file",
	}
	if d.cfg.UpstreamsPath != "" {
		data, err := json.Marshal(next)
		if err != nil || atomicWriteFile(d.cfg.UpstreamsPath, data, 0600) != nil {
			return nil, errDNSUpstreamsPersist
		}
	}
	d.upstreams.Store(next)
	d.resetBreaker()
	d.cache.clear()
	return cloneUpstreamsSnapshot(*next), nil
}

func (d *builtinDNS) resetUpstreams() (*dnsUpstreamsSnapshot, error) {
	d.upstreamsMu.Lock()
	defer d.upstreamsMu.Unlock()
	if d.cfg.UpstreamsPath != "" {
		if err := os.Remove(d.cfg.UpstreamsPath); err != nil && !os.IsNotExist(err) {
			return nil, errDNSUpstreamsPersist
		}
	}
	next := cloneUpstreamsSnapshot(d.envUpstreams)
	d.upstreams.Store(next)
	d.resetBreaker()
	d.cache.clear()
	return cloneUpstreamsSnapshot(*next), nil
}

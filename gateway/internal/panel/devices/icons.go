package devices

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"policygate/gateway/internal/panel/auth"
)

const (
	defaultIconCDNBase = "https://static.ui.com/fingerprint"
	maxIconBytes       = 512 * 1024
	iconFetchTimeout   = 8 * time.Second
	iconNegCacheTTL    = 10 * time.Minute
	iconNegCacheMax    = 4096
)

var (
	pngMagic        = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}
	errIconNotFound = errors.New("device icon not found")
)

// validIconID matches ^[1-9][0-9]{0,7}$ strictly.
func validIconID(s string) bool {
	if len(s) == 0 || len(s) > 8 || s[0] < '1' || s[0] > '9' {
		return false
	}
	for i := 1; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validIconEngine matches ^[0-9]{1,2}$ strictly.
func validIconEngine(s string) bool {
	if len(s) == 0 || len(s) > 2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parsePositiveIconID(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if validIconID(s) {
			return s
		}
	case int:
		if x > 0 {
			s := strconv.Itoa(x)
			if validIconID(s) {
				return s
			}
		}
	case int64:
		if x > 0 {
			s := strconv.FormatInt(x, 10)
			if validIconID(s) {
				return s
			}
		}
	case float64:
		if x >= 1 && x <= 99999999 && float64(int64(x)) == x {
			s := strconv.FormatInt(int64(x), 10)
			if validIconID(s) {
				return s
			}
		}
	}
	return ""
}

func parseIconEngine(v any) string {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if validIconEngine(s) {
			return s
		}
	case int:
		if x >= 0 && x <= 99 {
			return strconv.Itoa(x)
		}
	case int64:
		if x >= 0 && x <= 99 {
			return strconv.FormatInt(x, 10)
		}
	case float64:
		if x >= 0 && x <= 99 && float64(int64(x)) == x {
			return strconv.FormatInt(int64(x), 10)
		}
	}
	return ""
}

// IconURL formats a validated panel-local URL for a UniFi fingerprint icon.
func IconURL(iconID, iconEngine string) string {
	if !validIconID(iconID) {
		return ""
	}
	engine := strings.TrimSpace(iconEngine)
	if !validIconEngine(engine) {
		engine = "0"
	}
	if engine == "0" {
		return "/api/devices/icon/" + iconID
	}
	return "/api/devices/icon/" + iconID + "?engine=" + engine
}

func isPublicIconIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	if addr.Is4() {
		if in(addr, "100.64.0.0/10", "0.0.0.0/8", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4") {
			return false
		}
	} else if in(addr, "2001:db8::/32", "fc00::/7", "fe80::/10") {
		return false
	}
	return true
}

func newSafeIconClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
			if err != nil {
				return nil, err
			}
			var lastErr error
			for _, ip := range ips {
				if !isPublicIconIP(ip) {
					continue
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, errors.New("blocked non-public icon upstream address")
		},
	}
	return &http.Client{
		Timeout:   iconFetchTimeout,
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

type iconCall struct {
	done chan struct{}
	data []byte
	err  error
}

// IconCache caches validated UniFi device PNG icons on disk with singleflight
// deduplication and short negative caching.
type IconCache struct {
	dir      string
	baseURL  string
	client   *http.Client
	negTTL   time.Duration
	now      func() time.Time
	mu       sync.Mutex
	inflight map[string]*iconCall
	neg      map[string]time.Time
}

func NewIconCache(dir string) *IconCache {
	return &IconCache{
		dir:      dir,
		baseURL:  defaultIconCDNBase,
		client:   newSafeIconClient(),
		negTTL:   iconNegCacheTTL,
		now:      time.Now,
		inflight: map[string]*iconCall{},
		neg:      map[string]time.Time{},
	}
}

func (c *IconCache) Register(m *http.ServeMux) {
	m.HandleFunc("GET /api/devices/icon/{id}", c.ServeHTTP)
}

func (c *IconCache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	engine := r.URL.Query().Get("engine")
	if engine == "" {
		engine = "0"
	}
	if !validIconID(id) || !validIconEngine(engine) {
		auth.WriteJSON(w, http.StatusBadRequest, map[string]string{"detail": "Invalid device icon parameter"})
		return
	}
	data, err := c.Get(r.Context(), engine, id)
	if err != nil {
		auth.WriteJSON(w, http.StatusNotFound, map[string]string{"detail": "Device icon not found"})
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (c *IconCache) cachePath(engine, id string) string {
	return filepath.Join(c.dir, engine+"_"+id+".png")
}

func readCachedPNG(path string) ([]byte, bool) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= int64(len(pngMagic)) || info.Size() > maxIconBytes {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) <= len(pngMagic) || len(data) > maxIconBytes || !bytes.HasPrefix(data, pngMagic) {
		return nil, false
	}
	return data, true
}

func (c *IconCache) writeCachedPNG(path string, data []byte) error {
	if err := os.MkdirAll(c.dir, 0700); err != nil {
		return err
	}
	_ = os.Chmod(c.dir, 0700)
	tmp, err := os.CreateTemp(c.dir, ".icon-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	ok = true
	return nil
}

func (c *IconCache) fetchUpstream(ctx context.Context, engine, id string) ([]byte, error) {
	target := fmt.Sprintf("%s/%s/%s_101x101.png", strings.TrimRight(c.baseURL, "/"), engine, id)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, errIconNotFound
	}
	req.Header.Set("Accept", "image/png")
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, errIconNotFound
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errIconNotFound
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxIconBytes+1))
	if err != nil || len(data) <= len(pngMagic) || len(data) > maxIconBytes || !bytes.HasPrefix(data, pngMagic) {
		return nil, errIconNotFound
	}
	return data, nil
}

func (c *IconCache) Get(ctx context.Context, engine, id string) ([]byte, error) {
	if !validIconID(id) || !validIconEngine(engine) {
		return nil, errIconNotFound
	}
	path := c.cachePath(engine, id)
	if data, ok := readCachedPNG(path); ok {
		return data, nil
	}
	key := engine + "_" + id
	now := c.now()
	c.mu.Lock()
	if exp, ok := c.neg[key]; ok {
		if now.Before(exp) {
			c.mu.Unlock()
			return nil, errIconNotFound
		}
		delete(c.neg, key)
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-call.done:
			return call.data, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &iconCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	go func() {
		fetchCtx, cancel := context.WithTimeout(context.Background(), iconFetchTimeout)
		defer cancel()
		data, err := c.fetchUpstream(fetchCtx, engine, id)
		if err == nil {
			_ = c.writeCachedPNG(path, data)
		}
		c.mu.Lock()
		call.data, call.err = data, err
		delete(c.inflight, key)
		if err != nil {
			t := c.now()
			if len(c.neg) >= iconNegCacheMax {
				for k, exp := range c.neg {
					if !t.Before(exp) {
						delete(c.neg, k)
					}
				}
				if len(c.neg) >= iconNegCacheMax {
					c.neg = map[string]time.Time{}
				}
			}
			c.neg[key] = t.Add(c.negTTL)
		} else {
			delete(c.neg, key)
		}
		close(call.done)
		c.mu.Unlock()
	}()

	select {
	case <-call.done:
		return call.data, call.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

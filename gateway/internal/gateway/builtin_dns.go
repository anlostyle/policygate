package gateway

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

type builtinDNS struct {
	cfg     builtinDNSConfig
	rules   dnsRuleStore
	log     dnsQueryLog
	cache   dnsCache
	tcp     net.Listener
	udp     *net.UDPConn
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	running atomic.Bool

	breakerMu        sync.Mutex
	primaryFailures  int
	primaryOpenUntil time.Time
	probing          bool
}

func newBuiltinDNS(cfg builtinDNSConfig) *builtinDNS {
	cfg.Upstream = normalizeDNSUpstream(cfg.Upstream)
	cfg.FallbackUpstreams = normalizeFallbackUpstreams(cfg.Upstream, cfg.FallbackUpstreams)
	if cfg.FailoverThreshold <= 0 {
		cfg.FailoverThreshold = defaultBuiltinDNSFailoverThreshold
	}
	if cfg.FailoverCooldown <= 0 {
		cfg.FailoverCooldown = defaultBuiltinDNSFailoverCooldown
	}
	d := &builtinDNS{cfg: cfg}
	d.rules.path = cfg.RewritesPath
	return d
}

func validateDNSUpstream(addr string) error {
	resolved, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return err
	}
	if resolved.Port <= 0 {
		return fmt.Errorf("invalid DNS upstream port in %q", addr)
	}
	return nil
}

// Start once, before serving control requests. Choose the same ephemeral
// port for TCP and UDP when the listen port is zero.
func (d *builtinDNS) Start() error {
	if !d.cfg.Enabled {
		return nil
	}
	if err := d.rules.load(); err != nil {
		return err
	}
	if err := validateDNSUpstream(d.cfg.Upstream); err != nil {
		return err
	}
	for _, fb := range d.cfg.FallbackUpstreams {
		if err := validateDNSUpstream(fb); err != nil {
			return err
		}
	}
	tcp, err := net.Listen("tcp", d.cfg.Listen)
	if err != nil {
		return err
	}
	addr := tcp.Addr().(*net.TCPAddr)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP, Port: addr.Port, Zone: addr.Zone})
	if err != nil {
		tcp.Close()
		return err
	}
	d.tcp, d.udp = tcp, udp
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.log.entries = make([]dnsLogEntry, d.cfg.LogCapacity)
	d.cache.entries = make(map[string]dnsCacheEntry)
	d.running.Store(true)
	d.wg.Add(2)
	go d.serveUDP()
	go d.serveTCP()
	return nil
}

func (d *builtinDNS) Shutdown(ctx context.Context) error {
	if d.cancel == nil {
		return nil
	}
	d.running.Store(false)
	d.cancel()
	d.tcp.Close()
	d.udp.Close()
	done := make(chan struct{})
	go func() { d.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (d *builtinDNS) serveUDP() {
	defer d.wg.Done()
	defer d.running.Store(false)
	slots := make(chan struct{}, 256)
	buf := make([]byte, 65535)
	for {
		n, addr, err := d.udp.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			pkt := append([]byte(nil), buf[:n]...)
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				defer func() { <-slots }()
				if out := d.resolve(pkt, addr.Addr().Unmap().String(), "udp"); out != nil {
					d.udp.SetWriteDeadline(time.Now().Add(3 * time.Second))
					d.udp.WriteToUDPAddrPort(out, addr)
				}
			}()
		default: // bounded overload: let the client retry
		}
	}
}

func (d *builtinDNS) serveTCP() {
	defer d.wg.Done()
	defer d.running.Store(false)
	slots := make(chan struct{}, 128)
	for {
		conn, err := d.tcp.Accept()
		if err != nil {
			return
		}
		select {
		case slots <- struct{}{}:
			d.wg.Add(1)
			go func() {
				defer d.wg.Done()
				defer func() { <-slots }()
				defer conn.Close()
				stop := context.AfterFunc(d.ctx, func() { conn.Close() })
				defer stop()
				client, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
				for {
					conn.SetReadDeadline(time.Now().Add(10 * time.Second))
					pkt, err := readDNSFrame(conn)
					if err != nil {
						return
					}
					out := d.resolve(pkt, client, "tcp")
					conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
					if out == nil || writeDNSFrame(conn, out) != nil {
						return
					}
				}
			}()
		default:
			conn.Close()
		}
	}
}

func readDNSFrame(r io.Reader) ([]byte, error) {
	var prefix [2]byte
	if _, err := io.ReadFull(r, prefix[:]); err != nil {
		return nil, err
	}
	n := dnsBE.Uint16(prefix[:])
	if n < 12 {
		return nil, errDNSWire
	}
	pkt := make([]byte, n)
	_, err := io.ReadFull(r, pkt)
	return pkt, err
}

func writeDNSFrame(w io.Writer, pkt []byte) error {
	_, err := w.Write(append(dnsBE.AppendUint16(nil, uint16(len(pkt))), pkt...))
	return err
}

func isFailoverRCode(rcode uint16) bool {
	return rcode == 2 || rcode == 5 // SERVFAIL or REFUSED
}

func (d *builtinDNS) primaryDegraded() bool {
	if len(d.cfg.FallbackUpstreams) == 0 {
		return false
	}
	d.breakerMu.Lock()
	openUntil := d.primaryOpenUntil
	d.breakerMu.Unlock()
	return !openUntil.IsZero() && time.Now().Before(openUntil)
}

func (d *builtinDNS) beginPrimaryAttempt() (tryPrimary, isProbe bool) {
	if len(d.cfg.FallbackUpstreams) == 0 {
		return true, false
	}
	now := time.Now()
	d.breakerMu.Lock()
	defer d.breakerMu.Unlock()
	if d.primaryOpenUntil.IsZero() {
		return true, false
	}
	if now.Before(d.primaryOpenUntil) {
		return false, false
	}
	if d.probing {
		return false, false
	}
	d.probing = true
	return true, true
}

func (d *builtinDNS) recordPrimaryResult(ok, isProbe bool) {
	if len(d.cfg.FallbackUpstreams) == 0 {
		return
	}
	now := time.Now()
	d.breakerMu.Lock()
	defer d.breakerMu.Unlock()
	if isProbe {
		d.probing = false
	}
	if ok {
		d.primaryFailures = 0
		d.primaryOpenUntil = time.Time{}
		return
	}
	if isProbe {
		d.primaryFailures = d.cfg.FailoverThreshold
		d.primaryOpenUntil = now.Add(d.cfg.FailoverCooldown)
		return
	}
	if !d.primaryOpenUntil.IsZero() {
		return
	}
	d.primaryFailures++
	if d.primaryFailures >= d.cfg.FailoverThreshold {
		d.primaryOpenUntil = now.Add(d.cfg.FailoverCooldown)
	}
}

func (d *builtinDNS) exchange(ctx context.Context, upstream, network string, pkt []byte) ([]byte, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, network, upstream)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	if network == "tcp" {
		if err = writeDNSFrame(conn, pkt); err != nil {
			return nil, err
		}
		return readDNSFrame(conn)
	}
	if _, err = conn.Write(pkt); err != nil {
		return nil, err
	}
	buf := make([]byte, 65535)
	n, err := conn.Read(buf)
	return buf[:n], err
}

func (d *builtinDNS) forwardTo(upstream, network string, pkt []byte, q dnsMessage) ([]byte, dnsMessage, error) {
	ctx, cancel := context.WithTimeout(d.ctx, d.cfg.Timeout)
	defer cancel()
	netw := network
	for {
		out, err := d.exchange(ctx, upstream, netw, pkt)
		if err != nil {
			return nil, dnsMessage{}, err
		}
		if len(out) < 12 || dnsBE.Uint16(out) != q.id || out[2]&0x80 == 0 {
			return nil, dnsMessage{}, errDNSWire
		}
		if netw == "udp" && out[2]&2 != 0 {
			netw = "tcp"
			continue
		}
		m, err := parseDNS(out, true)
		if err != nil || m.name != q.name || m.qtype != q.qtype || m.class != q.class {
			return nil, m, errDNSWire
		}
		return out, m, nil
	}
}

type dnsForwardResult struct {
	wire     []byte
	msg      dnsMessage
	upstream string
	reason   string
	cached   bool
	failed   bool
}

func (d *builtinDNS) forward(network string, pkt []byte, q dnsMessage) dnsForwardResult {
	var key string
	var generation uint64
	if network == "udp" && len(pkt) == q.end && q.class == 1 && (q.qtype == dnsA || q.qtype == dnsAAAA) {
		key = string(pkt[2:])
		var cached []byte
		cached, generation = d.cache.lookup(key, q)
		if cached != nil {
			if m, err := parseDNS(cached, true); err == nil {
				return dnsForwardResult{
					wire:     cached,
					msg:      m,
					upstream: d.cfg.Upstream,
					reason:   "Upstream",
					cached:   true,
				}
			}
		}
	}

	if len(d.cfg.FallbackUpstreams) == 0 {
		out, m, err := d.forwardTo(d.cfg.Upstream, network, pkt, q)
		if err != nil {
			return dnsForwardResult{upstream: d.cfg.Upstream, reason: "UpstreamError", failed: true}
		}
		if key != "" {
			d.cache.put(key, generation, q, m, out)
		}
		return dnsForwardResult{wire: out, msg: m, upstream: d.cfg.Upstream, reason: "Upstream"}
	}

	tryPrimary, isProbe := d.beginPrimaryAttempt()
	var lastFailWire []byte
	var lastFailMsg dnsMessage
	lastUpstream := d.cfg.Upstream

	if tryPrimary {
		out, m, err := d.forwardTo(d.cfg.Upstream, network, pkt, q)
		if err == nil && !isFailoverRCode(m.flags&15) {
			d.recordPrimaryResult(true, isProbe)
			if key != "" {
				d.cache.put(key, generation, q, m, out)
			}
			return dnsForwardResult{wire: out, msg: m, upstream: d.cfg.Upstream, reason: "Upstream"}
		}
		d.recordPrimaryResult(false, isProbe)
		lastUpstream = d.cfg.Upstream
		if err == nil {
			lastFailWire, lastFailMsg = out, m
		}
	}

	for _, fb := range d.cfg.FallbackUpstreams {
		if d.ctx.Err() != nil {
			break
		}
		out, m, err := d.forwardTo(fb, network, pkt, q)
		if err == nil && !isFailoverRCode(m.flags&15) {
			if key != "" {
				d.cache.put(key, generation, q, m, out)
			}
			return dnsForwardResult{wire: out, msg: m, upstream: fb, reason: "Fallback"}
		}
		lastUpstream = fb
		if err == nil {
			lastFailWire, lastFailMsg = out, m
		}
	}

	if !tryPrimary && d.ctx.Err() == nil {
		out, m, err := d.forwardTo(d.cfg.Upstream, network, pkt, q)
		if err == nil && !isFailoverRCode(m.flags&15) {
			d.recordPrimaryResult(true, false)
			if key != "" {
				d.cache.put(key, generation, q, m, out)
			}
			return dnsForwardResult{wire: out, msg: m, upstream: d.cfg.Upstream, reason: "Upstream"}
		}
		d.recordPrimaryResult(false, false)
		lastUpstream = d.cfg.Upstream
		if err == nil {
			lastFailWire, lastFailMsg = out, m
		}
	}

	return dnsForwardResult{
		wire:     lastFailWire,
		msg:      lastFailMsg,
		upstream: lastUpstream,
		reason:   "UpstreamError",
		failed:   true,
	}
}

func (d *builtinDNS) resolve(pkt []byte, client, network string) []byte {
	start := time.Now()
	q, err := parseDNS(pkt, false)
	if err != nil {
		return nil
	}
	entry := dnsLogEntry{Client: client, Question: q.question(), RCode: "NOERROR"}
	var out []byte
	if answers, hit := d.rules.current.Load().match(q); hit {
		entry.Reason, entry.Upstream, entry.Status = "Rewrite", "rewrite", "rewritten"
		entry.Answer = answers
		if len(answers) == 0 {
			entry.Status = "nodata"
		}
		out = q.reply(pkt, 0, answers)
	} else {
		res := d.forward(network, pkt, q)
		entry.Reason, entry.Upstream, entry.Cached = res.reason, res.upstream, res.cached
		if res.failed {
			entry.Status, entry.Reason = "servfail", "UpstreamError"
			if res.wire != nil {
				out = res.wire
				entry.RCode = dnsRCode(res.msg.flags & 15)
			} else {
				entry.RCode = "SERVFAIL"
				out = q.reply(pkt, 2, nil)
			}
		} else {
			entry.Status = "forwarded"
			out = res.wire
			entry.RCode = dnsRCode(res.msg.flags & 15)
			entry.Answer = res.msg.answers
			switch entry.RCode {
			case "NXDOMAIN":
				entry.Status = "nxdomain"
			case "SERVFAIL":
				entry.Status = "servfail"
			case "NOERROR":
				if dnsBE.Uint16(out[6:]) == 0 {
					entry.Status = "nodata"
				}
			}
		}
	}
	if network == "udp" && len(out) > min(max(int(q.udpSize), 512), 65507) {
		out = q.reply(pkt, dnsTC|(dnsBE.Uint16(out[2:])&15), nil)
	}
	if entry.Answer == nil {
		entry.Answer = []dnsAnswer{}
	}
	entry.Time = time.Now().UTC()
	entry.Elapsed = float64(time.Since(start)) / float64(time.Millisecond)
	d.log.add(entry)
	return out
}

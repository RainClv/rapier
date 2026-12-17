// Package enrich is the engine-side (non-AI) asset auto-completion layer:
// an async worker pool that resolves domains
// (dnsx) and probes web assets (HTTP, through the recording proxy) and writes the
// results back into the asset graph — creating IP/port nodes, resolves/exposes
// edges, and filling attrs.dns / attrs.http. DNS is ungated; HTTP probing is gated
// by RoE (§5.2).
package enrich

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/RainClv/rapier/pkg/db"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
)

type jobKind int

const (
	jobDNS  jobKind = iota // resolve a domain
	jobHTTP                // probe a web asset (site)
)

type job struct {
	kind   jobKind
	taskID int64  // owning task; 0 = library-wide (no task attribution)
	id     int64  // asset id (domain for DNS, site for HTTP)
	arg    string // host (DNS) or url (HTTP)
}

// Engine owns the resolver, the proxy-routed HTTP client, and the worker pool.
type Engine struct {
	as     *db.AssetStore
	resolv *dnsx.DNSX
	client *http.Client
	proxy  func() string // kept so the dial guard can recompute ProxyHops per request

	jobs   chan job
	cool   sync.Map // dedup/cooldown: "kind:id" -> time.Time (last run)
	once   sync.Once
	closed chan struct{}
}

const (
	cooldown    = 5 * time.Minute
	httpTimeout = 12 * time.Second
	queueSize   = 1024
)

// New builds the engine. proxy() returns the recording-proxy address to route HTTP
// probes through (so they land in the traffic store), evaluated per request so the
// runtime traffic-capture toggle takes effect live; "" = direct. Returns a usable
// engine even if the resolver fails to init (DNS becomes a no-op).
func New(as *db.AssetStore, proxy func() string, workers int) *Engine {
	if workers <= 0 {
		workers = 4
	}
	resolv, err := dnsx.New(dnsx.Options{
		BaseResolvers: dnsx.DefaultResolvers,
		MaxRetries:    3,
		QuestionTypes: []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME},
		Timeout:       4 * time.Second,
	})
	if err != nil {
		log.Printf("[enrich] dnsx 初始化失败，DNS 解析停用：%v", err)
		resolv = nil
	}
	e := &Engine{
		as:     as,
		resolv: resolv,
		client: buildClient(proxy),
		proxy:  proxy,
		jobs:   make(chan job, queueSize),
		closed: make(chan struct{}),
	}
	for i := 0; i < workers; i++ {
		go e.worker()
	}
	return e
}

// buildClient returns an HTTP client that dials via the recording proxy (resolved
// per-request via proxy(), so the traffic-capture toggle applies live) and skips
// TLS verification (the proxy re-signs with its MITM CA; targets are often
// self-signed — this is a pentest probe).
//
// The dialer carries the platform self-protection guard: enrichment is an active
// outbound probe, so it must not become a hole around SelfProtectDialControl the
// way an external MCP process is.
func buildClient(proxy func() string) *http.Client {
	dialer := &net.Dialer{
		Timeout:   httpTimeout,
		KeepAlive: 30 * time.Second,
		Control:   guardControl(proxy),
	}
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		DisableKeepAlives:   true,
		TLSHandshakeTimeout: httpTimeout,
		DialContext:         dialer.DialContext,
	}
	if proxy != nil {
		tr.Proxy = func(*http.Request) (*url.URL, error) {
			p := proxy()
			if p == "" {
				return nil, nil // direct
			}
			return url.Parse(p)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   httpTimeout,
		// cap redirects; keep them within scope by re-checking at probe time
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// guardControl wraps db.SelfProtectDialControl with a per-dial ProxyHops refresh.
// A static hops list breaks the moment traffic capture is switched on: the dial
// then targets 127.0.0.1:8099, and a guard built while capture was off would treat
// the platform's own recording proxy as the platform itself and refuse it
// (体检报告 P1-1). Recomputing per dial also means switching capture off again
// immediately stops exempting the proxy port.
func guardControl(proxy func() string) func(network, address string, c syscall.RawConn) error {
	return guardControlWith(db.LoadSelfProtectConfig, proxy)
}

// guardControlWith is guardControl with an injectable config source, so the live
// toggle behaviour is testable without depending on ambient env defaults.
func guardControlWith(load func() db.SelfProtectConfig, proxy func() string) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		cfg := load()
		if proxy != nil {
			cfg.ProxyHops = db.SelfProtectProxyHops(proxy())
		}
		return db.SelfProtectDialControl(cfg)(network, address, c)
	}
}

// ResolveDomain enqueues a DNS resolution for a domain asset. host is the FQDN.
// DNS is ungated by RoE (it reveals nothing the caller could not resolve locally),
// but every write it produces is attributed to taskID; taskID 0 keeps the old
// library-wide behaviour. No-op for an empty engine.
func (e *Engine) ResolveDomain(taskID, id int64, host string) {
	e.enqueue(job{jobDNS, taskID, id, host})
}

// ProbeSite enqueues an HTTP probe for a web-asset (site). rawURL is the site URL.
// The probe dials through buildClient's guarded transport.
func (e *Engine) ProbeSite(taskID, id int64, rawURL string) {
	e.enqueue(job{jobHTTP, taskID, id, rawURL})
}

func (e *Engine) enqueue(j job) {
	if e == nil || id0(j.id) || j.arg == "" {
		return
	}
	select {
	case e.jobs <- j:
	default: // queue full → drop (best-effort enrichment)
		log.Printf("[enrich] 队列已满，丢弃任务 kind=%d id=%d", j.kind, j.id)
	}
}

func id0(id int64) bool { return id <= 0 }

// Close stops the workers (idempotent).
func (e *Engine) Close() {
	if e == nil {
		return
	}
	e.once.Do(func() { close(e.closed) })
}

func (e *Engine) worker() {
	for {
		select {
		case <-e.closed:
			return
		case j := <-e.jobs:
			if e.onCooldown(j) {
				continue
			}
			switch j.kind {
			case jobDNS:
				e.doDNS(j.taskID, j.id, j.arg)
			case jobHTTP:
				e.doHTTP(j.taskID, j.id, j.arg)
			}
		}
	}
}

// onCooldown returns true (skip) if this (kind,id) ran within the cooldown window.
func (e *Engine) onCooldown(j job) bool {
	key := string(rune(j.kind)) + ":" + itoa(j.id)
	if v, ok := e.cool.Load(key); ok {
		if t, ok := v.(time.Time); ok && time.Since(t) < cooldown {
			return true
		}
	}
	e.cool.Store(key, time.Now())
	return false
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// ---- DNS ----

func (e *Engine) doDNS(taskID, id int64, host string) {
	if e.resolv == nil {
		return
	}
	data, err := e.resolv.QueryMultiple(host)
	if err != nil || data == nil {
		return
	}
	ips := uniq(append(append([]string{}, data.A...), data.AAAA...))
	// Upsert resolved IPs into the asset store. Filter unusable addresses first: a
	// poisoned or wildcard answer must not put loopback/link-local into the graph,
	// where a later tool would treat it as targetable.
	for _, ip := range ips {
		if !usableIP(ip) {
			continue
		}
		ipID, err := e.as.UpsertIP(db.UpsertIPReq{
			IP:           ip,
			BoundDomains: []string{host},
			TaskID:       taskID,
		})
		if err != nil {
			continue
		}
		// Provenance only — never AddAutoScope here: the IP is derived from a
		// subdomain that is scoped on its own, and one bad A record would otherwise
		// pull a /32 into the authorized range.
		e.attribute(taskID, ipID, "enrich:dns", "DNS 解析派生自 %s", host)
	}
	for _, a := range data.A {
		e.recordDNS(taskID, host, "A", a)
	}
	for _, aaaa := range data.AAAA {
		e.recordDNS(taskID, host, "AAAA", aaaa)
	}
	for _, cname := range data.CNAME {
		e.recordDNS(taskID, host, "CNAME", cname)
	}
}

// recordDNS writes one resolved record as a subdomain asset and attributes it.
func (e *Engine) recordDNS(taskID int64, host, recordType, value string) {
	id, err := e.as.UpsertSubdomain(db.UpsertSubdomainReq{
		Domain:      host,
		RecordType:  recordType,
		RecordValue: []string{value},
		TaskID:      taskID,
	})
	if err != nil {
		return
	}
	e.attribute(taskID, id, "enrich:dns", "DNS %s 记录（%s）", recordType, host)
	// The subdomain is what the task is authorized against, so widening to it is
	// safe; AddAutoScope already refuses public-infra roots (P5-5).
	_ = e.as.AddAutoScope(taskID, "subdomain", host, "", "")
}

// attribute stamps provenance so the asset reads as enrichment-derived rather than
// agent-inserted. taskID 0 (library-wide) is a no-op.
func (e *Engine) attribute(taskID, assetID int64, source, format string, args ...any) {
	if taskID <= 0 || assetID <= 0 {
		return
	}
	_ = e.as.SetTaskAssetSource(taskID, assetID, source, fmt.Sprintf(format, args...), nil)
}

// usableIP reports whether a DNS answer may enter the asset graph. Loopback,
// unspecified, link-local and multicast are dropped; private ranges (10/8,
// 172.16/12, 192.168/16) are kept — internal engagements target them.
func usableIP(s string) bool {
	ip := net.ParseIP(strings.TrimSpace(s))
	if ip == nil {
		return false
	}
	return !ip.IsLoopback() && !ip.IsUnspecified() && !ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() && !ip.IsInterfaceLocalMulticast() && !ip.IsMulticast()
}

// ---- HTTP probe ----

var reTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func (e *Engine) doHTTP(taskID, id int64, rawURL string) {
	host := hostOf(rawURL)
	if host == "" {
		return
	}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "rapier-enrich/1.0")
	resp, err := e.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20)) // cap 1 MiB
	statusCode := resp.StatusCode
	bodyLen := int64(len(body))
	title := extractTitle(body)
	svcID, err := e.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
		URL:             rawURL,
		StatusCode:      &statusCode,
		ContentLength:   &bodyLen,
		PageTitle:       title,
		Technologies:    techFromHeaders(resp.Header),
		Banner:          strings.TrimSpace(resp.Header.Get("Server")),
		CertFingerprint: certFingerprint(resp),
		TaskID:          taskID,
	})
	if err != nil {
		return
	}
	e.attribute(taskID, svcID, "enrich:http", "HTTP 探测（状态 %d）", statusCode)
	_ = e.as.AddAutoScope(taskID, "service", "", rawURL, "")
}

// techFromHeaders extracts deterministic technology hints from the probe response.
// No extra request and no model inference: the same header always yields the same
// list, so enrichment stays reproducible and costs nothing beyond the GET already
// being made. Only headers that actually name a stack are kept — Via/X-Request-Id
// and other proxy chatter would just add noise.
func techFromHeaders(h http.Header) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(strings.Split(v, ";")[0])
		if v == "" || seen[strings.ToLower(v)] {
			return
		}
		seen[strings.ToLower(v)] = true
		out = append(out, v)
	}
	add(h.Get("Server"))
	add(h.Get("X-Powered-By"))
	add(h.Get("X-AspNet-Version"))
	add(h.Get("X-Generator"))
	add(h.Get("Content-Type"))
	return out
}

// certFingerprint 取 TLS 叶证书的 SHA256 前 8 字节：只用于跨入口比对，不猜签发者。
// InsecureSkipVerify 不影响 resp.TLS 的可用性。
func certFingerprint(resp *http.Response) string {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:8])
}

func extractTitle(body []byte) string {
	m := reTitle.FindSubmatch(body)
	if m == nil {
		return ""
	}
	return strings.TrimSpace(html.UnescapeString(string(m[1])))
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

func uniq(in []string) []string {
	seen := map[string]struct{}{}
	out := in[:0]
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const version = "3.0.0-standalone-go-dns-full-access"

var domainPattern = regexp.MustCompile(`^(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

var blockKeywords = []string{
	"internetpositif",
	"internetsehatku",
	"trustpositif",
	"komdigi",
}

type Config struct {
	Addr           string
	DNSServers     []string
	DNSTimeout     time.Duration
	CheckTimeout   time.Duration
	CacheTTL       time.Duration
	Concurrency    int
	MaxBulkDomains int
	AllowedOrigins []string
	AdminAPIKey    string
}

type Server struct {
	cfg   Config
	mux   *http.ServeMux
	cache *Cache
}

type Cache struct {
	mu   sync.RWMutex
	ttl  time.Duration
	data map[string]cacheItem
}

type cacheItem struct {
	result    CheckResult
	expiresAt time.Time
}

type APIResponse struct {
	OK      bool        `json:"ok"`
	Data    interface{} `json:"data,omitempty"`
	Result  interface{} `json:"result,omitempty"`
	Error   *APIError   `json:"error,omitempty"`
	Version string      `json:"version"`
}

type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type CheckResult struct {
	OK        bool      `json:"ok"`
	Domain    string    `json:"domain"`
	Status    string    `json:"status"`
	Blocked   *bool     `json:"blocked"`
	Source    string    `json:"source"`
	Server    string    `json:"server,omitempty"`
	LatencyMs int64     `json:"latency_ms,omitempty"`
	ErrorCode string    `json:"error_code,omitempty"`
	Message   string    `json:"message"`
	CheckedAt time.Time `json:"checked_at"`
}

type DNSStatus struct {
	Server    string    `json:"server"`
	Online    bool      `json:"online"`
	LatencyMs int64     `json:"latency_ms,omitempty"`
	ErrorCode string    `json:"error_code,omitempty"`
	Message   string    `json:"message"`
	CheckedAt time.Time `json:"checked_at"`
}

type BulkResponse struct {
	Summary BulkSummary   `json:"summary"`
	Results []CheckResult `json:"results"`
}

type BulkSummary struct {
	Total    int `json:"total"`
	Active   int `json:"active"`
	Blocked  int `json:"blocked"`
	Unknown  int `json:"unknown"`
	Invalid  int `json:"invalid"`
	NXDomain int `json:"nxdomain"`
}

type dnsOutcome struct {
	status    string
	blocked   *bool
	server    string
	latencyMs int64
	errorCode string
	message   string
}

func main() {
	cfg := loadConfig()
	s := newServer(cfg)

	httpServer := &http.Server{
		Addr:              cfg.Addr,
		Handler:           s.handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	log.Printf("domain dns api listening on %s; servers=%s; version=%s", cfg.Addr, strings.Join(cfg.DNSServers, ","), version)
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func loadConfig() Config {
	return Config{
		Addr:           envString("ADDR", ":8080"),
		DNSServers:     envCSV("DNS_SERVERS", "180.131.144.144,180.131.145.145"),
		DNSTimeout:     envDuration("DNS_TIMEOUT", 5*time.Second),
		CheckTimeout:   envDuration("CHECK_TIMEOUT", 30*time.Second),
		CacheTTL:       envDuration("CACHE_TTL", 5*time.Minute),
		Concurrency:    envIntMin("CONCURRENCY", 100, 1),
		MaxBulkDomains: envIntAllowZero("MAX_BULK_DOMAINS", 0),
		AllowedOrigins: envCSV("ALLOWED_ORIGINS", "*"),
		AdminAPIKey:    strings.TrimSpace(os.Getenv("ADMIN_API_KEY")),
	}
}

func newServer(cfg Config) *Server {
	s := &Server{cfg: cfg, mux: http.NewServeMux(), cache: &Cache{ttl: cfg.CacheTTL, data: map[string]cacheItem{}}}
	s.routes()
	return s
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.root)
	s.mux.HandleFunc("/api", s.root)
	s.mux.HandleFunc("/api/health", s.health)
	s.mux.HandleFunc("/api/check", s.check)
	s.mux.HandleFunc("/api/bulk-check", s.bulk)
	s.mux.HandleFunc("/api/dns-status", s.dnsStatus)
	s.mux.HandleFunc("/api/check-stream", s.stream)
	s.mux.HandleFunc("/api/admin/cache/flush", s.flushCache)
	s.mux.HandleFunc("/api/admin/config", s.adminConfig)
}

func (s *Server) handler() http.Handler {
	return s.cors(recoverPanic(s.mux))
}

func (s *Server) root(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/api" {
		writeError(w, http.StatusNotFound, "not_found", "Endpoint tidak ditemukan.")
		return
	}
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: map[string]interface{}{
		"service": "standalone-go-dns-full-access-api",
		"mode":    "self_hosted_dns_udp",
		"routes": []string{
			"GET /api/health",
			"GET /api/check?domain=example.com",
			"POST /api/check",
			"POST /api/bulk-check",
			"POST /api/check-stream",
			"GET /api/dns-status",
			"POST /api/admin/cache/flush",
			"GET /api/admin/config",
		},
	}})
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan GET.")
		return
	}
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: map[string]interface{}{
		"status":           "ok",
		"mode":             "self_hosted_dns_udp",
		"time":             time.Now().UTC(),
		"dns_servers":      s.cfg.DNSServers,
		"dns_timeout":      s.cfg.DNSTimeout.String(),
		"check_timeout":    s.cfg.CheckTimeout.String(),
		"cache_ttl":        s.cfg.CacheTTL.String(),
		"concurrency":      s.cfg.Concurrency,
		"max_bulk_domains": s.cfg.MaxBulkDomains,
		"limit_mode":       limitMode(s.cfg.MaxBulkDomains),
	}})
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan GET atau POST.")
		return
	}

	domain := r.URL.Query().Get("domain")
	if r.Method == http.MethodPost {
		var body struct {
			Domain string `json:"domain"`
		}
		if !readBody(w, r, &body) {
			return
		}
		domain = body.Domain
	}

	domain = cleanDomain(domain)
	if domain == "" {
		res := invalidResult(domain)
		writeJSON(w, http.StatusBadRequest, APIResponse{OK: false, Version: version, Data: res, Result: res})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.CheckTimeout)
	defer cancel()
	res := s.checkDomain(ctx, domain)
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: res, Result: res})
}

func (s *Server) bulk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan POST.")
		return
	}
	var body struct {
		Domains []string `json:"domains"`
	}
	if !readBody(w, r, &body) {
		return
	}
	domains := uniqueDomains(body.Domains)
	if len(domains) == 0 {
		writeError(w, http.StatusBadRequest, "missing_domains", "Field domains wajib berisi minimal 1 domain valid.")
		return
	}
	if s.cfg.MaxBulkDomains > 0 && len(domains) > s.cfg.MaxBulkDomains {
		writeError(w, http.StatusRequestEntityTooLarge, "too_many_domains", fmt.Sprintf("Jumlah domain melebihi batas maksimal %d per request.", s.cfg.MaxBulkDomains))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.CheckTimeout)
	defer cancel()
	results := s.checkMany(ctx, domains)
	payload := BulkResponse{Summary: summarize(results), Results: results}
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: payload, Result: payload})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan POST.")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "stream_not_supported", "Server tidak mendukung streaming response.")
		return
	}
	var body struct {
		Domains []string `json:"domains"`
	}
	if !readBody(w, r, &body) {
		return
	}
	domains := uniqueDomains(body.Domains)
	if len(domains) == 0 {
		writeError(w, http.StatusBadRequest, "missing_domains", "Field domains wajib berisi minimal 1 domain valid.")
		return
	}
	if s.cfg.MaxBulkDomains > 0 && len(domains) > s.cfg.MaxBulkDomains {
		writeError(w, http.StatusRequestEntityTooLarge, "too_many_domains", fmt.Sprintf("Jumlah domain melebihi batas maksimal %d per request.", s.cfg.MaxBulkDomains))
		return
	}

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.CheckTimeout)
	defer cancel()

	jobs := make(chan string)
	results := make(chan CheckResult)
	workers := min(s.cfg.Concurrency, len(domains))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for domain := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
					results <- s.checkDomain(ctx, domain)
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, d := range domains {
			select {
			case <-ctx.Done():
				return
			case jobs <- d:
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	enc := json.NewEncoder(w)
	for res := range results {
		_, _ = w.Write([]byte("event: result\ndata: "))
		_ = enc.Encode(APIResponse{OK: true, Version: version, Data: res, Result: res})
		_, _ = w.Write([]byte("\n"))
		flusher.Flush()
	}
	_, _ = w.Write([]byte("event: done\ndata: {\"ok\":true}\n\n"))
	flusher.Flush()
}

func (s *Server) dnsStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan GET atau POST.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), s.cfg.CheckTimeout)
	defer cancel()

	out := make([]DNSStatus, len(s.cfg.DNSServers))
	var wg sync.WaitGroup
	for i, server := range s.cfg.DNSServers {
		wg.Add(1)
		go func(idx int, srv string) {
			defer wg.Done()
			out[idx] = s.probeServer(ctx, srv)
		}(i, server)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: out, Result: out})
}

func (s *Server) flushCache(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan POST.")
		return
	}
	if !s.isAdmin(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "API key admin tidak valid.")
		return
	}
	s.cache.Flush()
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: map[string]bool{"cache_flushed": true}})
}

func (s *Server) adminConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "Gunakan GET.")
		return
	}
	if !s.isAdmin(r) {
		writeError(w, http.StatusUnauthorized, "unauthorized", "API key admin tidak valid.")
		return
	}
	writeJSON(w, http.StatusOK, APIResponse{OK: true, Version: version, Data: map[string]interface{}{
		"addr":             s.cfg.Addr,
		"dns_servers":      s.cfg.DNSServers,
		"dns_timeout":      s.cfg.DNSTimeout.String(),
		"check_timeout":    s.cfg.CheckTimeout.String(),
		"cache_ttl":        s.cfg.CacheTTL.String(),
		"concurrency":      s.cfg.Concurrency,
		"max_bulk_domains": s.cfg.MaxBulkDomains,
		"limit_mode":       limitMode(s.cfg.MaxBulkDomains),
	}})
}

func (s *Server) checkMany(ctx context.Context, domains []string) []CheckResult {
	results := make([]CheckResult, len(domains))
	jobs := make(chan int)
	workers := min(s.cfg.Concurrency, len(domains))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				results[idx] = s.checkDomain(ctx, domains[idx])
			}
		}()
	}
	for i := range domains {
		select {
		case <-ctx.Done():
			for j := i; j < len(domains); j++ {
				results[j] = unknownResult(domains[j], "request_timeout", "Request melewati batas waktu backend.")
			}
			close(jobs)
			wg.Wait()
			return results
		case jobs <- i:
		}
	}
	close(jobs)
	wg.Wait()
	return results
}

func (s *Server) checkDomain(ctx context.Context, domain string) CheckResult {
	if domain == "" || !domainPattern.MatchString(domain) {
		return invalidResult(domain)
	}
	if cached, ok := s.cache.Get(domain); ok {
		cached.CheckedAt = time.Now().UTC()
		return cached
	}

	var errorsSeen []string
	var firstActive *dnsOutcome
	var firstNX *dnsOutcome
	for _, server := range s.cfg.DNSServers {
		out := s.queryWithRetries(ctx, domain, server)
		switch out.status {
		case "blocked":
			res := resultFromOutcome(domain, out)
			s.cache.Set(domain, res)
			return res
		case "active":
			if firstActive == nil {
				copyOut := out
				firstActive = &copyOut
			}
		case "nxdomain":
			if firstNX == nil {
				copyOut := out
				firstNX = &copyOut
			}
		default:
			if out.errorCode != "" {
				errorsSeen = append(errorsSeen, fmt.Sprintf("%s:%s", server, out.errorCode))
			}
		}
	}
	if firstActive != nil {
		res := resultFromOutcome(domain, *firstActive)
		s.cache.Set(domain, res)
		return res
	}
	if firstNX != nil {
		res := resultFromOutcome(domain, *firstNX)
		s.cache.Set(domain, res)
		return res
	}
	msg := "Semua DNS resolver gagal atau timeout."
	if len(errorsSeen) > 0 {
		msg += " Detail: " + strings.Join(errorsSeen, ", ")
	}
	return unknownResult(domain, "all_dns_failed", msg)
}

func (s *Server) queryWithRetries(ctx context.Context, domain, server string) dnsOutcome {
	var last dnsOutcome
	for attempt := 0; attempt < 3; attempt++ {
		last = queryDNSUDP(ctx, domain, server, s.cfg.DNSTimeout)
		if last.status == "blocked" || last.status == "active" || last.status == "nxdomain" {
			return last
		}
	}
	return last
}

func queryDNSUDP(ctx context.Context, domain, server string, timeout time.Duration) dnsOutcome {
	server = ensurePort(server, "53")
	packet, id, err := buildDNSQuery(domain)
	if err != nil {
		return dnsOutcome{status: "invalid_domain", blocked: boolPtr(false), server: server, errorCode: "invalid_domain", message: err.Error()}
	}

	start := time.Now()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return dnsOutcome{status: "unknown", blocked: nil, server: server, latencyMs: time.Since(start).Milliseconds(), errorCode: "dial_failed", message: err.Error()}
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	if _, err := conn.Write(packet); err != nil {
		return dnsOutcome{status: "unknown", blocked: nil, server: server, latencyMs: time.Since(start).Milliseconds(), errorCode: "write_failed", message: err.Error()}
	}

	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		code := "read_failed"
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			code = "dns_timeout"
		}
		return dnsOutcome{status: "unknown", blocked: nil, server: server, latencyMs: latency, errorCode: code, message: err.Error()}
	}
	msg := buf[:n]
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[0:2]) != id {
		return dnsOutcome{status: "unknown", blocked: nil, server: server, latencyMs: latency, errorCode: "invalid_dns_response", message: "DNS response tidak valid."}
	}

	rcode := int(msg[3] & 0x0F)
	switch rcode {
	case 0:
		lower := strings.ToLower(string(msg))
		for _, keyword := range blockKeywords {
			if strings.Contains(lower, keyword) {
				return dnsOutcome{status: "blocked", blocked: boolPtr(true), server: server, latencyMs: latency, message: "Domain terdeteksi diblokir oleh resolver Nawala/Komdigi."}
			}
		}
		return dnsOutcome{status: "active", blocked: boolPtr(false), server: server, latencyMs: latency, message: "Domain tidak terdeteksi diblokir oleh resolver Nawala/Komdigi."}
	case 3:
		return dnsOutcome{status: "nxdomain", blocked: boolPtr(false), server: server, latencyMs: latency, errorCode: "nxdomain", message: "Domain tidak ditemukan oleh DNS resolver."}
	case 5:
		return dnsOutcome{status: "unknown", blocked: nil, server: server, latencyMs: latency, errorCode: "query_refused", message: "DNS resolver menolak query."}
	default:
		return dnsOutcome{status: "unknown", blocked: nil, server: server, latencyMs: latency, errorCode: fmt.Sprintf("rcode_%d", rcode), message: fmt.Sprintf("DNS resolver memberi RCODE %d.", rcode)}
	}
}

func buildDNSQuery(domain string) ([]byte, uint16, error) {
	domain = cleanDomain(domain)
	if domain == "" {
		return nil, 0, errors.New("domain tidak valid")
	}
	id := randomID()
	qname, err := encodeQName(domain)
	if err != nil {
		return nil, 0, err
	}
	packet := make([]byte, 0, 512)
	header := make([]byte, 12)
	binary.BigEndian.PutUint16(header[0:2], id)
	binary.BigEndian.PutUint16(header[2:4], 0x0100) // recursion desired
	binary.BigEndian.PutUint16(header[4:6], 1)      // QDCOUNT
	binary.BigEndian.PutUint16(header[10:12], 1)    // ARCOUNT EDNS0
	packet = append(packet, header...)
	packet = append(packet, qname...)
	packet = append(packet, 0x00, 0x01) // QTYPE A
	packet = append(packet, 0x00, 0x01) // QCLASS IN
	packet = append(packet,
		0x00,       // root name
		0x00, 0x29, // TYPE OPT
		0x04, 0xD0, // UDP payload size 1232
		0x00, 0x00, 0x00, 0x00, // extended rcode/version/flags
		0x00, 0x00, // RDLEN
	)
	return packet, id, nil
}

func encodeQName(domain string) ([]byte, error) {
	labels := strings.Split(domain, ".")
	out := make([]byte, 0, len(domain)+2)
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("label domain tidak valid")
		}
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	return out, nil
}

func randomID() uint16 {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(b[:])
}

func (s *Server) probeServer(ctx context.Context, server string) DNSStatus {
	out := queryDNSUDP(ctx, "google.com", server, s.cfg.DNSTimeout)
	status := DNSStatus{Server: ensurePort(server, "53"), Online: false, LatencyMs: out.latencyMs, ErrorCode: out.errorCode, CheckedAt: time.Now().UTC()}
	if out.status == "active" || out.status == "blocked" {
		status.Online = true
		status.ErrorCode = ""
		status.Message = "DNS resolver merespons normal."
		return status
	}
	status.Message = out.message
	if status.Message == "" {
		status.Message = "DNS resolver gagal atau timeout."
	}
	return status
}

func resultFromOutcome(domain string, out dnsOutcome) CheckResult {
	return CheckResult{OK: out.status == "active" || out.status == "blocked", Domain: domain, Status: out.status, Blocked: out.blocked, Source: "self_hosted_go_udp_dns", Server: out.server, LatencyMs: out.latencyMs, ErrorCode: out.errorCode, Message: out.message, CheckedAt: time.Now().UTC()}
}

func invalidResult(domain string) CheckResult {
	return CheckResult{OK: false, Domain: domain, Status: "invalid_domain", Blocked: boolPtr(false), Source: "self_hosted_go_udp_dns", ErrorCode: "invalid_domain", Message: "Format domain tidak valid.", CheckedAt: time.Now().UTC()}
}

func unknownResult(domain, code, message string) CheckResult {
	return CheckResult{OK: false, Domain: domain, Status: "unknown", Blocked: nil, Source: "self_hosted_go_udp_dns", ErrorCode: code, Message: message, CheckedAt: time.Now().UTC()}
}

func summarize(results []CheckResult) BulkSummary {
	out := BulkSummary{Total: len(results)}
	for _, r := range results {
		switch r.Status {
		case "active":
			out.Active++
		case "blocked":
			out.Blocked++
		case "invalid_domain":
			out.Invalid++
		case "nxdomain":
			out.NXDomain++
		default:
			out.Unknown++
		}
	}
	return out
}

func cleanDomain(input string) string {
	v := strings.TrimSpace(strings.ToLower(input))
	v = strings.TrimPrefix(v, "http://")
	v = strings.TrimPrefix(v, "https://")
	v = strings.Split(v, "/")[0]
	v = strings.Split(v, "?")[0]
	v = strings.Split(v, "#")[0]
	v = strings.TrimPrefix(v, "www.")
	if host, _, err := net.SplitHostPort(v); err == nil {
		v = host
	} else if i := strings.LastIndex(v, ":"); i > -1 && strings.Count(v, ":") == 1 {
		if _, err := strconv.Atoi(v[i+1:]); err == nil {
			v = v[:i]
		}
	}
	v = strings.Trim(v, ".")
	if !domainPattern.MatchString(v) {
		return ""
	}
	return v
}

func uniqueDomains(in []string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(in))
	for _, raw := range in {
		d := cleanDomain(raw)
		if d == "" {
			continue
		}
		if _, ok := seen[d]; ok {
			continue
		}
		seen[d] = struct{}{}
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func ensurePort(server, port string) string {
	if _, _, err := net.SplitHostPort(server); err == nil {
		return server
	}
	return net.JoinHostPort(strings.Trim(server, "[]"), port)
}

func (s *Server) isAdmin(r *http.Request) bool {
	if s.cfg.AdminAPIKey == "" {
		return false
	}
	key := strings.TrimSpace(r.Header.Get("X-API-Key"))
	return subtle.ConstantTimeCompare([]byte(key), []byte(s.cfg.AdminAPIKey)) == 1
}

func (s *Server) cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && s.originAllowed(origin) {
			if len(s.cfg.AllowedOrigins) == 1 && s.cfg.AllowedOrigins[0] == "*" {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			} else {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
			}
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type,X-API-Key")
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) originAllowed(origin string) bool {
	for _, allowed := range s.cfg.AllowedOrigins {
		if allowed == "*" || allowed == origin {
			return true
		}
	}
	return false
}

func recoverPanic(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				writeError(w, http.StatusInternalServerError, "internal_error", "Terjadi error internal pada API.")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

func readBody(w http.ResponseWriter, r *http.Request, dst interface{}) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20)
	defer r.Body.Close()
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil && !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "invalid_json", "Body JSON tidak valid: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, payload APIResponse) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, APIResponse{OK: false, Version: version, Error: &APIError{Code: code, Message: message}})
}

func envString(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envCSV(key, fallback string) []string {
	v := envString(key, fallback)
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func envDuration(key string, fallback time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return fallback
	}
	return d
}

func envIntAllowZero(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

func envIntMin(key string, fallback, minValue int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < minValue {
		return fallback
	}
	return n
}

func limitMode(maxBulkDomains int) string {
	if maxBulkDomains <= 0 {
		return "application_bulk_limit_disabled"
	}
	return "application_bulk_limit_enabled"
}

func boolPtr(v bool) *bool { return &v }

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (c *Cache) Get(domain string) (CheckResult, bool) {
	if c.ttl <= 0 {
		return CheckResult{}, false
	}
	c.mu.RLock()
	item, ok := c.data[domain]
	c.mu.RUnlock()
	if !ok || time.Now().After(item.expiresAt) {
		if ok {
			c.mu.Lock()
			delete(c.data, domain)
			c.mu.Unlock()
		}
		return CheckResult{}, false
	}
	return item.result, true
}

func (c *Cache) Set(domain string, result CheckResult) {
	if c.ttl <= 0 {
		return
	}
	c.mu.Lock()
	c.data[domain] = cacheItem{result: result, expiresAt: time.Now().Add(c.ttl)}
	c.mu.Unlock()
}

func (c *Cache) Flush() {
	c.mu.Lock()
	c.data = map[string]cacheItem{}
	c.mu.Unlock()
}

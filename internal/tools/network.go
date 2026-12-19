package tools

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/redalert/redalert/internal/events"
	"github.com/redalert/redalert/internal/scope"
)

const userAgent = "RedAlert/0.1 (authorized security assessment)"

var topPorts = []int{
	21, 22, 23, 25, 53, 80, 81, 110, 111, 135, 139, 143, 161, 389, 443, 445,
	465, 587, 631, 636, 873, 990, 993, 995, 1080, 1433, 1521, 1723, 1883, 2049,
	2181, 2375, 2376, 3000, 3306, 3389, 3690, 4000, 4443, 4444, 4505, 5000, 5432,
	5555, 5672, 5900, 5984, 6000, 6379, 6443, 7001, 7070, 8000, 8008, 8009, 8080,
	8081, 8088, 8090, 8161, 8180, 8200, 8443, 8500, 8888, 9000, 9001, 9042, 9090,
	9092, 9200, 9300, 9418, 9999, 10000, 10250, 11211, 15672, 27017, 27018, 28017,
	50000, 50051, 50070,
}

var httpPorts = map[int]bool{80: true, 81: true, 3000: true, 5000: true, 7070: true, 8000: true, 8008: true, 8080: true, 8081: true, 8088: true, 8090: true, 8161: true, 8180: true, 8888: true, 9000: true, 9090: true, 9200: true}

func httpSchemeDefault(raw string) string {
	low := strings.ToLower(raw)
	if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
		return raw
	}
	return "http://" + raw
}

func newHTTPClient(timeout time.Duration, followRedirects, verifyTLS bool) *http.Client {
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: !verifyTLS},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: timeout,
	}
	client := &http.Client{Transport: tr, Timeout: timeout}
	if !followRedirects {
		client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }
	}
	return client
}

func classifyNetworkError(err error, tlsRelated bool) (string, string) {
	if tlsRelated {
		return "SSLError", err.Error()
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "TimeoutException", err.Error()
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return "ConnectError", err.Error()
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Op == "dial" {
			if strings.Contains(strings.ToLower(opErr.Error()), "refused") {
				return "ConnectError", err.Error()
			}
		}
	}
	msg := err.Error()
	if strings.Contains(msg, "certificate") || strings.Contains(msg, "x509") || strings.Contains(msg, "tls:") {
		return "SSLError", msg
	}
	return "ConnectError", msg
}

func displayHeaders(h http.Header) []string {
	had := map[string]bool{}
	order := []string{}
	for k := range h {
		lk := strings.ToLower(k)
		if !had[lk] {
			had[lk] = true
			order = append(order, lk)
		}
	}
	sort.Strings(order)
	out := []string{}
	allow := map[string]bool{
		"set-cookie": true, "server": true, "x-powered-by": true, "content-type": true, "location": true,
		"www-authenticate": true, "allow": true, "x-frame-options": true, "content-security-policy": true,
		"strict-transport-security": true, "access-control-allow-origin": true, "x-aspnet-version": true,
		"x-generator": true, "via": true, "cf-ray": true,
	}
	for _, lk := range order {
		vals := h.Values(lk)
		for _, v := range vals {
			if allow[lk] || len(out) < 15 {
				out = append(out, lk+": "+v)
				break
			}
		}
		if len(out) >= 40 {
			break
		}
	}
	return out
}

func httpRequestSpec() *ToolSpec {
	return NewSpec(
		"http_request",
		"Send an HTTP request to a URL inside the authorized scope and return status, key headers and a body excerpt. Use this to inspect endpoints, APIs, headers and error pages. Giant responses are truncated.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			rawURL := argString(args, "url", "")
			method := strings.ToUpper(argString(args, "method", "GET"))
			body := argString(args, "body", "")
			timeout := argFloat(args, "timeout", 20)
			follow := argBool(args, "follow_redirects", true)
			verify := argBool(args, "verify_tls", true)
			maxBody := argInt(args, "max_body_chars", 6000)
			rawURL = httpSchemeDefault(rawURL)
			if _, err := ctx.RequireScope(rawURL); err != nil {
				return ToolResult{}, err
			}
			if timeout < 1.0 {
				timeout = 1.0
			}
			client := newHTTPClient(time.Duration(timeout*float64(time.Second)), follow, verify)
			var bodyReader io.Reader
			if body != "" {
				bodyReader = strings.NewReader(body)
			}
			var req *http.Request
			var err error
			if ctx.Ctx != nil {
				req, err = http.NewRequestWithContext(ctx.Ctx, method, rawURL, bodyReader)
			} else {
				req, err = http.NewRequest(method, rawURL, bodyReader)
			}
			if err != nil {
				return ToolResult{}, &ToolError{Type: "InvalidURL", Msg: err.Error()}
			}
			req.Header.Set("User-Agent", userAgent)
			if hdrs, ok := args["headers"].(map[string]any); ok {
				for k, v := range hdrs {
					if v != nil {
						req.Header.Set(fmt.Sprint(k), fmt.Sprint(v))
					}
				}
			}
			start := time.Now()
			resp, err := client.Do(req)
			elapsed := time.Since(start)
			if err != nil {
				typ, msg := classifyNetworkError(err, strings.Contains(strings.ToLower(err.Error()), "tls") || strings.Contains(strings.ToLower(err.Error()), "x509"))
				return ToolResult{}, &ToolError{Type: typ, Msg: msg}
			}
			defer resp.Body.Close()
			raw, rerr := io.ReadAll(resp.Body)
			if rerr != nil {
				typ, msg := classifyNetworkError(rerr, false)
				return ToolResult{}, &ToolError{Type: typ, Msg: msg}
			}
			contentType := resp.Header.Get("Content-Type")
			lowCT := strings.ToLower(contentType)
			var text string
			if contentType == "" || strings.Contains(lowCT, "text") || strings.Contains(lowCT, "json") || strings.Contains(lowCT, "xml") || strings.Contains(lowCT, "javascript") || strings.Contains(lowCT, "html") {
				head := raw
				if len(head) > 400000 {
					head = head[:400000]
				}
				text = decodeUTF8Lossy(head)
			} else {
				text = fmt.Sprintf("<binary body: %d bytes, content-type %s>", len(raw), contentType)
			}
			shown := displayHeaders(resp.Header)
			excerptLimit := maxBody
			if excerptLimit < 200 {
				excerptLimit = 200
			}
			excerpt := firstRunes(text, excerptLimit)
			note := ""
			if len([]rune(text)) > len([]rune(excerpt)) {
				note = fmt.Sprintf("\n... [body truncated, total %d chars]", len([]rune(text)))
			}
			reason := ""
			if resp.StatusCode == 200 {
				reason = "OK"
			}
			if parts := strings.SplitN(resp.Status, " ", 2); len(parts) == 2 {
				reason = parts[1]
			}
			finalURL := ""
			if resp.Request != nil && resp.Request.URL != nil {
				finalURL = resp.Request.URL.String()
			} else {
				finalURL = rawURL
			}
			var b strings.Builder
			fmt.Fprintf(&b, "HTTP %d %s\n", resp.StatusCode, reason)
			fmt.Fprintf(&b, "URL: %s\n", finalURL)
			fmt.Fprintf(&b, "Method: %s  Elapsed: %.3fs  Bytes: %d\n", method, elapsed.Seconds(), len(raw))
			b.WriteString("Headers:\n")
			lines := make([]string, 0, len(shown))
			for _, h := range shown {
				lines = append(lines, "  "+h)
			}
			b.WriteString(strings.Join(lines, "\n"))
			b.WriteString("\n\nBody:\n")
			b.WriteString(excerpt)
			b.WriteString(note)
			return ToolResult{OK: true, Content: b.String(), Data: map[string]any{"status": resp.StatusCode, "url": finalURL}}, nil
		},
		Prop{Name: "url", Desc: "Full http(s) URL", Required: true},
		Prop{Name: "method", Enum: []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, Default: "GET"},
		Prop{Name: "headers", Type: "object", Desc: "Optional request headers", Raw: map[string]any{"additionalProperties": map[string]any{"type": "string"}}},
		Prop{Name: "body", Desc: "Optional raw request body"},
		Prop{Name: "timeout", Type: "number", Default: 20},
		Prop{Name: "follow_redirects", Type: "boolean", Default: true},
		Prop{Name: "verify_tls", Type: "boolean", Default: true},
		Prop{Name: "max_body_chars", Type: "integer", Default: 6000},
	)
}

func dnsLookupSpec() *ToolSpec {
	return NewSpec(
		"dns_lookup",
		"Resolve DNS records for a hostname (A, AAAA, MX, NS, TXT, CNAME, SOA, CAA) via DNS-over-HTTPS, with a system resolver fallback. For an IP address it returns the PTR record. Passive and read-only.",
		"passive",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			target := argString(args, "target", "")
			recordTypes := argString(args, "record_types", "A,AAAA,MX,NS,TXT,CNAME")
			host, err := ctx.RequireScope(target)
			if err != nil {
				return ToolResult{}, err
			}
			typeIDs := map[string]int{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257}
			supported := []string{"A", "NS", "CNAME", "SOA", "PTR", "MX", "TXT", "AAAA", "CAA"}
			requested := []string{}
			for _, t := range strings.Split(recordTypes, ",") {
				t = strings.ToUpper(strings.TrimSpace(t))
				if t != "" {
					requested = append(requested, t)
				}
			}
			sections := []string{}
			errs := []string{}
			client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
			failed := false
			for _, rtype := range requested {
				if _, ok := typeIDs[rtype]; !ok {
					sections = append(sections, fmt.Sprintf("%s: unsupported type (supported: %s)", rtype, strings.Join(supported, ", ")))
					continue
				}
				q := url.Values{}
				q.Set("name", host)
				q.Set("type", rtype)
				req, _ := http.NewRequest(http.MethodGet, "https://cloudflare-dns.com/dns-query?"+q.Encode(), nil)
				req.Header.Set("Accept", "application/dns-json")
				resp, derr := client.Do(req)
				if derr != nil {
					errs = append(errs, fmt.Sprintf("DoH unavailable (ConnectError: %s); using system resolver", derr.Error()))
					failed = true
					break
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				if resp.StatusCode >= 400 {
					errs = append(errs, fmt.Sprintf("DoH unavailable (HTTPStatusError: HTTP %d); using system resolver", resp.StatusCode))
					failed = true
					break
				}
				var data map[string]any
				dec := json.NewDecoder(bytes.NewReader(raw))
				dec.UseNumber()
				if jerr := dec.Decode(&data); jerr != nil {
					errs = append(errs, fmt.Sprintf("DoH unavailable (JSONDecodeError: %s); using system resolver", jerr.Error()))
					failed = true
					break
				}
				answers, _ := data["Answer"].([]any)
				lines := []string{}
				for _, a := range answers {
					am, _ := a.(map[string]any)
					lines = append(lines, fmt.Sprintf("%v  %v  %v  %v", am["name"], am["TTL"], am["type"], am["data"]))
				}
				if len(lines) > 0 {
					for i := range lines {
						lines[i] = "  " + lines[i]
					}
					sections = append(sections, fmt.Sprintf("%s:\n%s", rtype, strings.Join(lines, "\n")))
				} else if status, ok := data["Status"]; ok && status != nil && fmt.Sprint(status) != "0" {
					sections = append(sections, fmt.Sprintf("%s: (status %v, no records)", rtype, status))
				} else {
					sections = append(sections, rtype+": (none)")
				}
			}
			if failed {
				lctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				addrs, aerr := net.DefaultResolver.LookupHost(lctx, host)
				cancel()
				if aerr != nil {
					sections = append(sections, "System resolver failed: "+aerr.Error())
				} else {
					uniq := map[string]bool{}
					for _, a := range addrs {
						uniq[a] = true
					}
					sorted := make([]string, 0, len(uniq))
					for a := range uniq {
						sorted = append(sorted, a)
					}
					sort.Strings(sorted)
					lines := make([]string, len(sorted))
					for i, a := range sorted {
						lines[i] = "  " + a
					}
					sections = append(sections, "System resolver addresses:\n"+strings.Join(lines, "\n"))
				}
			}
			heading := "DNS records for " + host
			prefix := ""
			if len(errs) > 0 {
				prefix = strings.Join(errs, "\n") + "\n"
			}
			ok := !(len(errs) > 0 && len(sections) == 0)
			content := heading + "\n" + prefix + strings.Join(sections, "\n")
			return ToolResult{OK: ok, Content: content, Data: map[string]any{}}, nil
		},
		Prop{Name: "target", Desc: "Hostname or IP address", Required: true},
		Prop{Name: "record_types", Default: "A,AAAA,MX,NS,TXT,CNAME", Desc: "Comma separated record types"},
	)
}

func parseIntStrict(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid literal for int() with base 10: %s", pyRepr(s))
	}
	return n, nil
}

func parsePorts(value any) ([]int, error) {
	switch v := value.(type) {
	case nil:
		return parsePorts("top100")
	case int:
		return []int{v}, nil
	case int64:
		return []int{int(v)}, nil
	case float64:
		return []int{int(v)}, nil
	case []any:
		result := []int{}
		for _, item := range v {
			sub, err := parsePorts(fmt.Sprint(item))
			if err != nil {
				return nil, err
			}
			result = append(result, sub...)
		}
		sort.Ints(result)
		return uniqueInts(result), nil
	case []string:
		result := []int{}
		for _, item := range v {
			sub, err := parsePorts(item)
			if err != nil {
				return nil, err
			}
			result = append(result, sub...)
		}
		sort.Ints(result)
		return uniqueInts(result), nil
	}
	text := strings.ToLower(strings.TrimSpace(fmt.Sprint(value)))
	if text == "" {
		text = "top100"
	}
	switch text {
	case "top100", "top", "common", "default":
		out := append([]int{}, topPorts...)
		sort.Ints(out)
		return uniqueInts(out), nil
	case "all", "1-65535":
		out := make([]int, 65535)
		for i := range out {
			out[i] = i + 1
		}
		return out, nil
	}
	result := []int{}
	cleaned := strings.ReplaceAll(text, " ", "")
	for _, part := range strings.Split(cleaned, ",") {
		if part == "" {
			continue
		}
		if strings.Contains(part, "-") {
			startS, endS, _ := strings.Cut(part, "-")
			start, err := parseIntStrict(startS)
			if err != nil {
				return nil, err
			}
			end, err := parseIntStrict(endS)
			if err != nil {
				return nil, err
			}
			if end < start {
				start, end = end, start
			}
			for p := start; p <= end; p++ {
				result = append(result, p)
			}
		} else {
			n, err := parseIntStrict(part)
			if err != nil {
				return nil, err
			}
			result = append(result, n)
		}
	}
	filtered := []int{}
	for _, p := range result {
		if p >= 1 && p <= 65535 {
			filtered = append(filtered, p)
		}
	}
	sort.Ints(filtered)
	return uniqueInts(filtered), nil
}

func uniqueInts(sorted []int) []int {
	out := []int{}
	prev := -1
	for _, n := range sorted {
		if n != prev {
			out = append(out, n)
			prev = n
		}
	}
	return out
}

func portScanSpec() *ToolSpec {
	return NewSpec(
		"port_scan",
		"TCP connect scan with optional banner grabbing using asyncio (no nmap required). ports accepts 'top100', '80,443,8080', '1-1024' or 'all'. Only scans hosts in scope.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			hostArg := argString(args, "host", "")
			host, err := ctx.RequireScope(hostArg)
			if err != nil {
				return ToolResult{}, err
			}
			portsVal, _ := args["ports"]
			if portsVal == nil {
				portsVal = "top100"
			}
			portList, perr := parsePorts(portsVal)
			if perr != nil {
				return ToolResult{OK: false, Content: fmt.Sprintf("Invalid ports value %s: %s", pyRepr(fmt.Sprint(portsVal)), perr.Error()), Data: map[string]any{}}, nil
			}
			if len(portList) == 0 {
				return ToolResult{OK: false, Content: "No ports to scan.", Data: map[string]any{}}, nil
			}
			portsText := strings.ToLower(strings.TrimSpace(argString(args, "ports", "top100")))
			if len(portList) > 20000 && portsText != "all" && portsText != "1-65535" {
				return ToolResult{OK: false, Content: "Too many ports; pass 'top100', a range, or 'all' explicitly.", Data: map[string]any{}}, nil
			}
			timeout := argFloat(args, "timeout", 1.0)
			if timeout < 0.1 {
				timeout = 0.1
			}
			if timeout > 10.0 {
				timeout = 10.0
			}
			concurrency := argInt(args, "concurrency", 200)
			if concurrency < 1 {
				concurrency = 1
			}
			if concurrency > 1000 {
				concurrency = 1000
			}
			sem := make(chan struct{}, concurrency)
			type scanResult struct {
				port   int
				open   bool
				banner string
			}
			results := make(chan scanResult, len(portList))
			var wg sync.WaitGroup
			dur := time.Duration(timeout * float64(time.Second))
			for _, p := range portList {
				wg.Add(1)
				go func(port int) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					addr := net.JoinHostPort(host, strconv.Itoa(port))
					conn, derr := net.DialTimeout("tcp", addr, dur)
					if derr != nil {
						results <- scanResult{port: port, open: false}
						return
					}
					banner := ""
					func() {
						defer conn.Close()
						if httpPorts[port] {
							_ = conn.SetWriteDeadline(time.Now().Add(dur))
							_, _ = conn.Write([]byte(fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\n\r\n", host, userAgent)))
						}
						readTimeout := time.Duration(minFloat(timeout, 1.0) * float64(time.Second))
						_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
						buf := make([]byte, 512)
						n, _ := conn.Read(buf)
						if n > 0 {
							b := strings.TrimSpace(decodeUTF8Lossy(buf[:n]))
							b = strings.ReplaceAll(b, "\r", "")
							lines := strings.Split(b, "\n")
							if len(lines) > 3 {
								lines = lines[:3]
							}
							for i := range lines {
								lines[i] = strings.TrimRight(lines[i], "\n")
							}
							banner = firstRunes(strings.Join(lines, " | "), 180)
						}
					}()
					results <- scanResult{port: port, open: true, banner: banner}
				}(p)
			}
			go func() {
				wg.Wait()
				close(results)
			}()
			type openEntry struct {
				port   int
				banner string
			}
			openPorts := []openEntry{}
			for res := range results {
				if res.open {
					openPorts = append(openPorts, openEntry{res.port, res.banner})
					if ctx.Emit != nil {
						ctx.Emit(events.New("status", "", map[string]any{"state": "running", "detail": fmt.Sprintf("open port %d on %s", res.port, host)}))
					}
				}
			}
			sort.Slice(openPorts, func(i, j int) bool { return openPorts[i].port < openPorts[j].port })
			if len(openPorts) == 0 {
				return ToolResult{OK: true, Content: fmt.Sprintf("Port scan %s: %d ports probed, no open TCP ports found.", host, len(portList)), Data: map[string]any{"open": []any{}}}, nil
			}
			lines := []string{fmt.Sprintf("Port scan %s: %d open / %d probed", host, len(openPorts), len(portList))}
			openList := make([]any, 0, len(openPorts))
			for _, op := range openPorts {
				line := fmt.Sprintf("  %d/tcp open", op.port)
				if op.banner != "" {
					line += "  banner: " + op.banner
				}
				lines = append(lines, line)
				openList = append(openList, op.port)
			}
			return ToolResult{OK: true, Content: strings.Join(lines, "\n"), Data: map[string]any{"open": openList}}, nil
		},
		Prop{Name: "host", Desc: "Hostname or IP in scope", Required: true},
		Prop{Name: "ports", Default: "top100", Desc: "'top100', 'all', or comma/range list like '22,80,8000-8100'"},
		Prop{Name: "timeout", Type: "number", Default: 1.0, Desc: "Per-port connect timeout seconds"},
		Prop{Name: "concurrency", Type: "integer", Default: 200},
	)
}

func minFloat(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLSv1"
	case tls.VersionTLS11:
		return "TLSv1.1"
	case tls.VersionTLS12:
		return "TLSv1.2"
	case tls.VersionTLS13:
		return "TLSv1.3"
	}
	return fmt.Sprintf("0x%x", v)
}

func pyISO(t time.Time) string {
	t = t.UTC()
	return t.Format("2006-01-02T15:04:05") + "+00:00"
}

func tlsInfoSpec() *ToolSpec {
	return NewSpec(
		"tls_info",
		"Inspect the TLS certificate and negotiated parameters of a TLS service in scope (subject, issuer, SANs, validity window, protocol version, cipher).",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			hostArg := argString(args, "host", "")
			port := argInt(args, "port", 443)
			sni := argString(args, "server_hostname", "")
			host, err := ctx.RequireScope(hostArg)
			if err != nil {
				return ToolResult{}, err
			}
			if sni == "" {
				sni = host
			}
			dialer := &net.Dialer{Timeout: 10 * time.Second}
			conn, derr := tls.DialWithDialer(dialer, "tcp", net.JoinHostPort(host, strconv.Itoa(port)), &tls.Config{ServerName: sni, InsecureSkipVerify: true})
			if derr != nil {
				typ := "SSLError"
				msg := derr.Error()
				var ne net.Error
				if errors.As(derr, &ne) && ne.Timeout() {
					typ = "TimeoutError"
				} else if strings.Contains(strings.ToLower(msg), "refused") {
					typ = "ConnectionRefusedError"
				}
				return ToolResult{OK: false, Content: fmt.Sprintf("TLS handshake with %s:%d failed: %s: %s", host, port, typ, msg), Data: map[string]any{}}, nil
			}
			defer conn.Close()
			state := conn.ConnectionState()
			version := tlsVersionName(state.Version)
			cipher := tls.CipherSuiteName(state.CipherSuite)
			if state.CipherSuite == 0 {
				cipher = "None"
			}
			lines := []string{
				fmt.Sprintf("TLS info for %s:%d (SNI %s)", host, port, sni),
				"  protocol: " + version,
				"  cipher: " + cipher,
			}
			if len(state.PeerCertificates) > 0 {
				cert := state.PeerCertificates[0]
				sans := []string{}
				sans = append(sans, cert.DNSNames...)
				for _, ip := range cert.IPAddresses {
					sans = append(sans, ip.String())
				}
				sans = append(sans, cert.EmailAddresses...)
				for _, u := range cert.URIs {
					sans = append(sans, u.String())
				}
				sanStr := "(none)"
				if len(sans) > 0 {
					sanStr = strings.Join(sans, ", ")
				}
				lines = append(lines,
					"  subject: "+cert.Subject.String(),
					"  issuer: "+cert.Issuer.String(),
					"  not_before: "+pyISO(cert.NotBefore),
					"  not_after: "+pyISO(cert.NotAfter),
					"  serial: "+cert.SerialNumber.Text(16),
					"  SANs: "+sanStr,
				)
			}
			_ = x509.Certificate{}
			return ToolResult{OK: true, Content: strings.Join(lines, "\n"), Data: map[string]any{"protocol": version}}, nil
		},
		Prop{Name: "host", Required: true},
		Prop{Name: "port", Type: "integer", Default: 443},
		Prop{Name: "server_hostname", Desc: "SNI / hostname to validate against (defaults to host)"},
	)
}

type techPattern struct {
	pattern string
	label   string
	rx      *regexp.Regexp
}

var techPatterns = func() []techPattern {
	defs := []struct{ p, l string }{
		{`wp-content|wp-includes|wordpress`, "WordPress"},
		{`drupal`, "Drupal"},
		{`joomla`, "Joomla"},
		{`__VIEWSTATE|aspnet`, "ASP.NET"},
		{`laravel`, "Laravel"},
		{`django`, "Django"},
		{`csrfmiddlewaretoken`, "Django"},
		{`react(?:-dom)?[.\"-]`, "React"},
		{`vue(?:\.runtime)?[.\"-]|__vue__`, "Vue"},
		{`angular`, "Angular"},
		{`jquery`, "jQuery"},
		{`bootstrap`, "Bootstrap"},
		{`next\.js|__NEXT_DATA__`, "Next.js"},
		{`express`, "Express"},
		{`tomcat`, "Tomcat"},
		{`jboss`, "JBoss"},
		{`phpmyadmin`, "phpMyAdmin"},
		{`grafana`, "Grafana"},
		{`kibana`, "Kibana"},
		{`swagger|openapi`, "Swagger/OpenAPI"},
		{`graphql`, "GraphQL"},
	}
	out := make([]techPattern, 0, len(defs))
	for _, d := range defs {
		out = append(out, techPattern{d.p, d.l, regexp.MustCompile(d.p)})
	}
	return out
}()

var headerTech = []struct{ header, label string }{
	{"server", "Server"},
	{"x-powered-by", "X-Powered-By"},
	{"x-generator", "Generator"},
	{"x-aspnet-version", "ASP.NET"},
	{"x-drupal-cache", "Drupal"},
}

var (
	linkRe    = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'#]+)["']`)
	titleRe   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	formRe    = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
	actionRe  = regexp.MustCompile(`(?i)action\s*=\s*["']([^"']*)["']`)
	methodRe  = regexp.MustCompile(`(?i)method\s*=\s*["']?([a-zA-Z]+)`)
	inputRe   = regexp.MustCompile(`(?i)<(?:input|textarea|select)\b[^>]*name\s*=\s*["']([^"']+)["']`)
	commentRe = regexp.MustCompile(`(?s)<!--(.*?)-->`)
)

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func extractLinks(baseURL, html string, sameHostOnly bool) []string {
	links := []string{}
	baseHost := scope.HostOf(baseURL)
	baseParsed, _ := url.Parse(baseURL)
	for _, m := range linkRe.FindAllStringSubmatch(html, -1) {
		raw := strings.TrimSpace(m[1])
		low := strings.ToLower(raw)
		if strings.HasPrefix(low, "javascript:") || strings.HasPrefix(low, "mailto:") || strings.HasPrefix(low, "tel:") || strings.HasPrefix(low, "data:") {
			continue
		}
		var absolute string
		if baseParsed != nil {
			if ref, err := url.Parse(raw); err == nil {
				absolute = baseParsed.ResolveReference(ref).String()
			}
		}
		if absolute == "" {
			continue
		}
		parsed, err := url.Parse(absolute)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}
		if sameHostOnly && scope.HostOf(absolute) != baseHost {
			continue
		}
		if i := strings.Index(absolute, "#"); i >= 0 {
			absolute = absolute[:i]
		}
		found := false
		for _, l := range links {
			if l == absolute {
				found = true
				break
			}
		}
		if !found {
			links = append(links, absolute)
		}
	}
	return links
}

type crawlForm struct {
	Action string   `json:"action"`
	Method string   `json:"method"`
	Inputs []string `json:"inputs"`
}

type crawlPage struct {
	URL           string      `json:"url"`
	Status        int         `json:"status,omitempty"`
	Title         string      `json:"title,omitempty"`
	ContentType   string      `json:"content_type,omitempty"`
	Length        int         `json:"length,omitempty"`
	SameHostLinks []string    `json:"same_host_links,omitempty"`
	ExternalLinks []string    `json:"external_links,omitempty"`
	Scripts       []string    `json:"scripts,omitempty"`
	Forms         []crawlForm `json:"forms,omitempty"`
	Comments      []string    `json:"comments,omitempty"`
	Error         string      `json:"error,omitempty"`
	// ensure status/length included even when zero
	HasStatus bool `json:"-"`
}

func webCrawlSpec() *ToolSpec {
	return NewSpec(
		"web_crawl",
		"Crawl pages on the same host (breadth-first) inside scope and summarise structure: title, links, forms & inputs, scripts, HTML comments, headers and technology fingerprints.",
		"active",
		func(ctx *ToolContext, args map[string]any) (ToolResult, error) {
			rawURL := argString(args, "url", "")
			maxPages := argInt(args, "max_pages", 5)
			maxDepth := argInt(args, "max_depth", 1)
			timeout := argFloat(args, "timeout", 15)
			verify := argBool(args, "verify_tls", true)
			startURL := httpSchemeDefault(rawURL)
			if _, err := ctx.RequireScope(startURL); err != nil {
				return ToolResult{}, err
			}
			if maxPages < 1 {
				maxPages = 1
			}
			if maxPages > 25 {
				maxPages = 25
			}
			if maxDepth < 0 {
				maxDepth = 0
			}
			if maxDepth > 3 {
				maxDepth = 3
			}
			if timeout <= 0 {
				timeout = 15
			}
			client := newHTTPClient(time.Duration(timeout*float64(time.Second)), true, verify)
			type qitem struct {
				url   string
				depth int
			}
			queue := []qitem{{startURL, 0}}
			seen := map[string]bool{}
			pages := []map[string]any{}
			tech := map[string]bool{}
			for len(queue) > 0 && len(pages) < maxPages {
				item := queue[0]
				queue = queue[1:]
				if seen[item.url] {
					continue
				}
				seen[item.url] = true
				req, rerr := http.NewRequest(http.MethodGet, item.url, nil)
				if rerr != nil {
					pages = append(pages, map[string]any{"url": item.url, "error": "InvalidURL: " + rerr.Error()})
					continue
				}
				req.Header.Set("User-Agent", userAgent)
				resp, derr := client.Do(req)
				if derr != nil {
					typ, msg := classifyNetworkError(derr, strings.Contains(strings.ToLower(derr.Error()), "tls") || strings.Contains(strings.ToLower(derr.Error()), "x509"))
					pages = append(pages, map[string]any{"url": item.url, "error": typ + ": " + msg})
					continue
				}
				raw, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				contentType := resp.Header.Get("Content-Type")
				text := decodeUTF8Lossy(raw)
				lowCT := strings.ToLower(contentType)
				html := ""
				if contentType == "" || strings.Contains(lowCT, "html") || strings.Contains(lowCT, "text") || strings.Contains(lowCT, "xml") || strings.Contains(lowCT, "json") || strings.Contains(lowCT, "javascript") {
					html = text
				}
				bodyLower := ""
				if html != "" {
					if len(text) > 200000 {
						bodyLower = strings.ToLower(text[:200000])
					} else {
						bodyLower = strings.ToLower(text)
					}
				}
				for _, ht := range headerTech {
					if v := resp.Header.Get(ht.header); v != "" {
						tech[ht.label+": "+v] = true
					}
				}
				for _, tp := range techPatterns {
					if tp.rx.MatchString(bodyLower) {
						tech[tp.label] = true
					}
				}
				title := ""
				if m := titleRe.FindStringSubmatch(html); m != nil {
					title = firstRunes(strings.TrimSpace(collapseSpace(m[1])), 200)
				}
				links := extractLinks(item.url, html, false)
				sameHost := []string{}
				currentHost := scope.HostOf(item.url)
				for _, l := range links {
					if scope.HostOf(l) == currentHost {
						sameHost = append(sameHost, l)
					}
				}
				forms := []crawlForm{}
				for _, m := range formRe.FindAllStringSubmatch(html, -1) {
					attrs, inner := m[1], m[2]
					action := ""
					if am := actionRe.FindStringSubmatch(attrs); am != nil {
						action = am[1]
					}
					method := "GET"
					if mm := methodRe.FindStringSubmatch(attrs); mm != nil {
						method = strings.ToUpper(mm[1])
					}
					inputs := []string{}
					for _, im := range inputRe.FindAllStringSubmatch(inner, -1) {
						inputs = append(inputs, im[1])
						if len(inputs) >= 25 {
							break
						}
					}
					forms = append(forms, crawlForm{Action: action, Method: method, Inputs: inputs})
				}
				scripts := []string{}
				for _, l := range extractLinks(item.url, html, false) {
					ll := strings.ToLower(l)
					if strings.HasSuffix(ll, ".js") || strings.Contains(ll, ".js?") {
						scripts = append(scripts, l)
					}
				}
				comments := []string{}
				for _, cm := range commentRe.FindAllStringSubmatch(html, -1) {
					comments = append(comments, firstRunes(strings.TrimSpace(collapseSpace(cm[1])), 200))
				}
				sameCap := sameHost
				if len(sameCap) > 40 {
					sameCap = sameCap[:40]
				}
				external := []string{}
				for _, l := range links {
					inSame := false
					for _, s := range sameHost {
						if s == l {
							inSame = true
							break
						}
					}
					if !inSame {
						external = append(external, l)
					}
				}
				if len(external) > 15 {
					external = external[:15]
				}
				if len(scripts) > 20 {
					scripts = scripts[:20]
				}
				if len(forms) > 15 {
					forms = forms[:15]
				}
				if len(comments) > 15 {
					comments = comments[:15]
				}
				pages = append(pages, map[string]any{
					"url":             item.url,
					"status":          resp.StatusCode,
					"title":           title,
					"content_type":    contentType,
					"length":          len(raw),
					"same_host_links": nonNilStrings(sameCap),
					"external_links":  nonNilStrings(external),
					"scripts":         nonNilStrings(scripts),
					"forms":           forms,
					"comments":        nonNilStrings(comments),
				})
				if item.depth < maxDepth {
					for _, l := range sameHost {
						if !seen[l] && ctx.Scope.Contains(l) {
							queue = append(queue, qitem{l, item.depth + 1})
						}
					}
				}
			}
			techList := make([]string, 0, len(tech))
			for t := range tech {
				techList = append(techList, t)
			}
			sort.Strings(techList)
			output := map[string]any{
				"start":         startURL,
				"pages_crawled": len(pages),
				"technologies":  techList,
				"pages":         pages,
			}
			techStr := "(none fingerprinted)"
			if len(techList) > 0 {
				techStr = strings.Join(techList, ", ")
			}
			summary := []string{
				fmt.Sprintf("Web crawl %s: %d page(s)", startURL, len(pages)),
				"Technologies: " + techStr,
			}
			for _, page := range pages {
				if e, ok := page["error"].(string); ok && e != "" {
					summary = append(summary, fmt.Sprintf("- %v ERROR %s", page["url"], e))
				} else {
					title, _ := page["title"].(string)
					summary = append(summary, fmt.Sprintf("- [%v] %v title=%s links=%d forms=%d scripts=%d comments=%d",
						page["status"], page["url"], pyRepr(title), len(page["same_host_links"].([]string)), len(page["forms"].([]crawlForm)),
						len(page["scripts"].([]string)), len(page["comments"].([]string))))
				}
			}
			jb, _ := json.MarshalIndent(output, "", "  ")
			// Avoid HTML escaping of <, >, &
			jb = []byte(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(string(jb), `\u003c`, "<"), `\u003e`, ">"), `\u0026`, "&"))
			content := strings.Join(summary, "\n") + "\n\n" + string(jb)
			return ToolResult{OK: true, Content: content, Data: map[string]any{"technologies": techList}}, nil
		},
		Prop{Name: "url", Desc: "Starting URL", Required: true},
		Prop{Name: "max_pages", Type: "integer", Default: 5},
		Prop{Name: "max_depth", Type: "integer", Default: 1},
		Prop{Name: "timeout", Type: "number", Default: 15},
		Prop{Name: "verify_tls", Type: "boolean", Default: true},
	)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

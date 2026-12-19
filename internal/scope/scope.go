// Package scope implements authorization scope enforcement.
package scope

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// ScopeError is returned when a target is outside the authorized scope.
type ScopeError struct{ Msg string }

func (e *ScopeError) Error() string { return e.Msg }

func errScope(format string, args ...any) error {
	return &ScopeError{Msg: fmt.Sprintf(format, args...)}
}

// IsScopeError reports whether err is a ScopeError.
func IsScopeError(err error) bool {
	_, ok := err.(*ScopeError)
	return ok
}

func isIP(value string) bool {
	return net.ParseIP(value) != nil
}

func isCIDR(value string) bool {
	_, _, err := net.ParseCIDR(value)
	return err == nil
}

// Normalize turns a URL, host:port, IP, CIDR or domain into a canonical scope entry.
func Normalize(entry string) string {
	value := strings.ToLower(strings.TrimSpace(entry))
	if value == "" {
		return ""
	}
	if strings.Contains(value, "://") {
		if u, err := url.Parse(value); err == nil {
			value = u.Hostname()
		} else {
			value = ""
		}
	} else {
		if i := strings.Index(value, "?"); i >= 0 {
			value = value[:i]
		}
		value = strings.TrimRight(value, "/")
		if strings.HasPrefix(value, "[") && strings.Contains(value, "]") {
			value = value[1:strings.Index(value, "]")]
		} else {
			head, tail, hasSlash := strings.Cut(value, "/")
			if hasSlash && isCIDR(head+"/"+tail) {
				value = head + "/" + tail
			} else {
				value = head
			}
			if strings.Count(value, ":") == 1 && !isCIDR(value) {
				value = strings.SplitN(value, ":", 2)[0]
			}
		}
	}
	return strings.TrimRight(value, ".")
}

// HostOf extracts the normalized host from a URL, host:port, IP or domain.
func HostOf(target string) string { return Normalize(target) }

func match(entry, host string) bool {
	if strings.HasPrefix(entry, "*.") {
		suffix := entry[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && host != strings.TrimLeft(suffix, ".")
	}
	if strings.Contains(entry, "/") && isCIDR(entry) {
		ip := net.ParseIP(host)
		if ip == nil {
			return false
		}
		_, _, err := net.ParseCIDR(entry)
		if err != nil {
			return false
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return false
		}
		prefix, err := netip.ParsePrefix(entry)
		if err != nil {
			return false
		}
		return prefix.Contains(addr.Unmap())
	}
	return host == entry
}

// Scope is a list of normalized entries plus an authorization flag.
type Scope struct {
	Entries    []string `json:"entries"`
	Authorized bool     `json:"authorized"`
}

// New builds a Scope, normalizing entries and supporting comma/space separated strings.
func New(entries []string, authorized bool) *Scope {
	cleaned := []string{}
	for _, raw := range entries {
		for _, part := range strings.Fields(strings.ReplaceAll(raw, ",", " ")) {
			norm := Normalize(part)
			if norm != "" && !contains(cleaned, norm) {
				cleaned = append(cleaned, norm)
			}
		}
	}
	return &Scope{Entries: cleaned, Authorized: authorized}
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

func (s *Scope) Add(entry string) {
	norm := Normalize(entry)
	if norm != "" && !contains(s.Entries, norm) {
		s.Entries = append(s.Entries, norm)
	}
}

func (s *Scope) Remove(entry string) bool {
	norm := Normalize(entry)
	for i, item := range s.Entries {
		if item == norm {
			s.Entries = append(s.Entries[:i], s.Entries[i+1:]...)
			return true
		}
	}
	return false
}

func (s *Scope) Contains(target string) bool {
	host := HostOf(target)
	if host == "" {
		return false
	}
	for _, entry := range s.Entries {
		if match(entry, host) {
			return true
		}
	}
	return false
}

// Require returns the normalized host or a ScopeError.
func (s *Scope) Require(target string) (string, error) {
	host := HostOf(target)
	if host == "" {
		return "", errScope("Could not determine a host from target %q.", target)
	}
	if len(s.Entries) == 0 {
		return "", errScope("No scope is configured. Ask the user to set an authorization scope (TUI: F3 or /scope, CLI: --scope <host-or-cidr> --authorized).")
	}
	if !s.Authorized {
		return "", errScope("Scope has not been authorized yet. The user must confirm they are authorized to test the listed targets (TUI: F3, CLI: --authorized).")
	}
	if !s.Contains(host) {
		return "", errScope("'%s' is OUT OF SCOPE. Allowed: %s. Choose a target inside the scope or ask the user to add it.", host, strings.Join(s.Entries, ", "))
	}
	return host, nil
}

func (s *Scope) Describe() string {
	if len(s.Entries) == 0 {
		return "not set"
	}
	state := "NOT authorized"
	if s.Authorized {
		state = "authorized"
	}
	return fmt.Sprintf("%s (%s)", strings.Join(s.Entries, ", "), state)
}

// FromMap restores a Scope from a decoded JSON object.
func FromMap(data map[string]any) *Scope {
	if data == nil {
		return New(nil, false)
	}
	var raw []string
	switch entries := data["entries"].(type) {
	case []any:
		for _, item := range entries {
			if s, ok := item.(string); ok {
				raw = append(raw, s)
			} else if item != nil {
				raw = append(raw, fmt.Sprint(item))
			}
		}
	case []string:
		raw = entries
	}
	authorized, _ := data["authorized"].(bool)
	return New(raw, authorized)
}

// ToMap converts a Scope into a JSON-friendly map.
func (s *Scope) ToMap() map[string]any {
	entries := s.Entries
	if entries == nil {
		entries = []string{}
	}
	return map[string]any{"entries": entries, "authorized": s.Authorized}
}

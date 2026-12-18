// Package sshproxy opens authenticated SSH connections directly from the
// decrypting node using an in-memory lease signer, optional ~/.ssh/config &
// ProxyJump resolution, and strict known_hosts host-key verification.
package sshproxy

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// ResolveOptions configures how a target SSH host (and optional ProxyJump hops)
// should be resolved on the decrypting node.
type ResolveOptions struct {
	Host            string
	Port            int
	User            string
	ProxyJump       string
	UseSSHConfig    bool
	SSHConfigPath   string   // optional override; defaults to ~/.ssh/config
	KnownHostsFiles []string // optional override; defaults to ~/.ssh/known_hosts + system known_hosts
}

// ResolvedHop is one concrete SSH hop (jumphost or final target).
type ResolvedHop struct {
	Alias        string   `json:"alias"`
	HostName     string   `json:"hostName"`
	Port         int      `json:"port"`
	User         string   `json:"user"`
	HostKeyAlias string   `json:"hostKeyAlias,omitempty"`
	KnownHosts   []string `json:"-"`
}

func (h ResolvedHop) Address() string {
	return fmt.Sprintf("%s:%d", h.HostName, h.Port)
}

type configSection struct {
	patterns []string
	values   map[string][]string
}

type sshConfig struct {
	sections []configSection
}

func homeDir() string {
	if h, err := os.UserHomeDir(); err == nil && h != "" {
		return h
	}
	if u, err := user.Current(); err == nil && u.HomeDir != "" {
		return u.HomeDir
	}
	return ""
}

func currentUsername() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	if v := os.Getenv("USER"); v != "" {
		return v
	}
	return "root"
}

func expandHome(path, home string) string {
	if path == "~" && home != "" {
		return home
	}
	if strings.HasPrefix(path, "~/") && home != "" {
		return filepath.Join(home, path[2:])
	}
	return path
}

func loadSSHConfig(path, home string, depth int) (*sshConfig, error) {
	if depth > 5 {
		return &sshConfig{}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return &sshConfig{}, nil
		}
		return nil, err
	}
	defer f.Close()

	cfg := &sshConfig{}
	var current *configSection
	inMatch := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := splitSSHDirective(line)
		if key == "" {
			continue
		}
		lower := strings.ToLower(key)
		switch lower {
		case "match":
			inMatch = true
			current = nil
			continue
		case "host":
			inMatch = false
			patterns := strings.Fields(val)
			cfg.sections = append(cfg.sections, configSection{
				patterns: patterns,
				values:   map[string][]string{},
			})
			current = &cfg.sections[len(cfg.sections)-1]
			continue
		case "include":
			if inMatch {
				continue
			}
			for _, inc := range strings.Fields(val) {
				if strings.Contains(filepath.Base(inc), "vault-agent.conf") {
					continue
				}
				p := expandHome(inc, home)
				if !filepath.IsAbs(p) && home != "" {
					p = filepath.Join(home, ".ssh", p)
				}
				matches, _ := filepath.Glob(p)
				for _, m := range matches {
					if strings.Contains(filepath.Base(m), "vault-agent.conf") {
						continue
					}
					sub, err := loadSSHConfig(m, home, depth+1)
					if err == nil {
						cfg.sections = append(cfg.sections, sub.sections...)
					}
				}
			}
			continue
		}
		if inMatch {
			continue
		}
		if current == nil {
			cfg.sections = append(cfg.sections, configSection{
				patterns: []string{"*"},
				values:   map[string][]string{},
			})
			current = &cfg.sections[len(cfg.sections)-1]
		}
		// Only record safe connection/host-key routing directives; never private keys or ProxyCommand.
		switch lower {
		case "hostname", "user", "port", "proxyjump", "hostkeyalias", "userknownhostsfile", "globalknownhostsfile":
			current.values[lower] = append(current.values[lower], val)
		}
	}
	return cfg, scanner.Err()
}

func splitSSHDirective(line string) (string, string) {
	// Strip trailing inline comments outside quotes.
	line = strings.TrimSpace(line)
	if line == "" {
		return "", ""
	}
	idx := strings.IndexAny(line, " \t=")
	if idx < 0 {
		return line, ""
	}
	key := strings.TrimSpace(line[:idx])
	rest := strings.TrimSpace(line[idx:])
	rest = strings.TrimLeft(rest, "= \t")
	if len(rest) >= 2 && rest[0] == '"' && rest[len(rest)-1] == '"' {
		rest = rest[1 : len(rest)-1]
	}
	return key, strings.TrimSpace(rest)
}

func matchHostPatterns(alias string, patterns []string) bool {
	matched := false
	for _, pat := range patterns {
		neg := false
		if strings.HasPrefix(pat, "!") {
			neg = true
			pat = pat[1:]
		}
		if wildcardMatch(pat, alias) {
			if neg {
				return false
			}
			matched = true
		}
	}
	return matched
}

func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && (pattern[pi] == '?' || pattern[pi] == s[si]) {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func (c *sshConfig) first(alias, key string) string {
	if c == nil {
		return ""
	}
	for _, sec := range c.sections {
		if matchHostPatterns(alias, sec.patterns) {
			if vals := sec.values[key]; len(vals) > 0 && vals[0] != "" {
				return vals[0]
			}
		}
	}
	return ""
}

func parseHopSpec(spec string) (userName, host string, port int, err error) {
	rest := strings.TrimSpace(spec)
	if rest == "" {
		return "", "", 0, errors.New("empty SSH host")
	}
	if u, after, ok := strings.Cut(rest, "@"); ok {
		userName = u
		rest = after
	}
	if h, p, ok := strings.Cut(rest, ":"); ok {
		pn, err := strconv.Atoi(p)
		if err != nil || pn < 1 || pn > 65535 {
			return "", "", 0, fmt.Errorf("invalid SSH port %q", p)
		}
		host = h
		port = pn
	} else {
		host = rest
	}
	if host == "" {
		return "", "", 0, errors.New("empty SSH host")
	}
	return userName, host, port, nil
}

// ResolvePlan resolves the target host and any ProxyJump chain (up to 4 hops).
func ResolvePlan(opts ResolveOptions) ([]ResolvedHop, error) {
	if strings.TrimSpace(opts.Host) == "" {
		return nil, errors.New("target SSH host is required")
	}
	home := homeDir()
	var cfg *sshConfig
	if opts.UseSSHConfig {
		cfgPath := opts.SSHConfigPath
		if cfgPath == "" && home != "" {
			cfgPath = filepath.Join(home, ".ssh", "config")
		}
		if cfgPath != "" {
			var err error
			cfg, err = loadSSHConfig(cfgPath, home, 0)
			if err != nil {
				return nil, fmt.Errorf("failed to read SSH config: %w", err)
			}
		}
	}

	defaultKnownHosts := opts.KnownHostsFiles
	if len(defaultKnownHosts) == 0 {
		if home != "" {
			defaultKnownHosts = append(defaultKnownHosts,
				filepath.Join(home, ".ssh", "known_hosts"),
				filepath.Join(home, ".ssh", "known_hosts2"),
			)
		}
		defaultKnownHosts = append(defaultKnownHosts, "/etc/ssh/ssh_known_hosts")
	}

	visiting := map[string]bool{}
	var resolveHop func(alias, userOverride string, portOverride int, jumpOverride string, depth int) ([]ResolvedHop, error)
	resolveHop = func(alias, userOverride string, portOverride int, jumpOverride string, depth int) ([]ResolvedHop, error) {
		if depth > 4 {
			return nil, errors.New("ProxyJump chain exceeds maximum depth of 4")
		}
		if visiting[alias] {
			return nil, fmt.Errorf("ProxyJump cycle detected involving %q", alias)
		}
		visiting[alias] = true
		defer delete(visiting, alias)

		hostName := alias
		if v := cfg.first(alias, "hostname"); v != "" {
			hostName = strings.ReplaceAll(v, "%h", alias)
		}
		userName := userOverride
		if userName == "" {
			userName = cfg.first(alias, "user")
		}
		if userName == "" {
			userName = currentUsername()
		}
		port := portOverride
		if port == 0 {
			if v := cfg.first(alias, "port"); v != "" {
				if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
					port = p
				}
			}
		}
		if port == 0 {
			port = 22
		}
		hostKeyAlias := cfg.first(alias, "hostkeyalias")

		khFiles := []string{}
		if len(opts.KnownHostsFiles) > 0 {
			khFiles = append(khFiles, opts.KnownHostsFiles...)
		} else {
			if v := cfg.first(alias, "userknownhostsfile"); v != "" && strings.ToLower(v) != "none" {
				for _, p := range strings.Fields(v) {
					khFiles = append(khFiles, expandHome(p, home))
				}
			}
			if v := cfg.first(alias, "globalknownhostsfile"); v != "" && strings.ToLower(v) != "none" {
				for _, p := range strings.Fields(v) {
					khFiles = append(khFiles, expandHome(p, home))
				}
			}
			khFiles = append(khFiles, defaultKnownHosts...)
		}

		jump := strings.TrimSpace(jumpOverride)
		if jump == "" {
			jump = strings.TrimSpace(cfg.first(alias, "proxyjump"))
		}
		if strings.EqualFold(jump, "none") {
			jump = ""
		}

		var chain []ResolvedHop
		if jump != "" {
			parts := strings.Split(jump, ",")
			for _, part := range parts {
				ju, jh, jp, err := parseHopSpec(part)
				if err != nil {
					return nil, err
				}
				subHops, err := resolveHop(jh, ju, jp, "", depth+1)
				if err != nil {
					return nil, err
				}
				chain = append(chain, subHops...)
			}
		}
		if len(chain) > 4 {
			return nil, errors.New("ProxyJump chain exceeds maximum depth of 4")
		}
		chain = append(chain, ResolvedHop{
			Alias:        alias,
			HostName:     hostName,
			Port:         port,
			User:         userName,
			HostKeyAlias: hostKeyAlias,
			KnownHosts:   dedupeStrings(khFiles),
		})
		return chain, nil
	}

	return resolveHop(opts.Host, opts.User, opts.Port, opts.ProxyJump, 0)
}

func dedupeStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

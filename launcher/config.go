package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Fixed layout inside the image. The volume is mounted at Home.
const (
	Home        = "/home/zap"
	ZapDir      = Home + "/.ZAP"
	CADir       = Home + "/ca"
	CAFile      = CADir + "/zap-root-ca.pem" // certificate + private key (0600)
	CACertFile  = CADir + "/zap-root-ca.crt" // public certificate only (0644)
	SessionDir  = Home + "/session"
	KeyFile     = Home + "/api-key"
	ZapJar      = "/zap/zap.jar"
	ZapInstall  = "/zap"
	ProxyPort   = 8090
	minKeyLen   = 16
	defaultDays = 1825
)

// Always permitted, whatever ZAP_API_ALLOW says: the healthcheck connects
// over loopback, and "zap" is the name browsers use through the proxy.
var builtinAllow = []string{"127.0.0.1", "localhost", "zap"}

// Private IPv4 ranges: the default when ZAP_API_ALLOW is unset.
const defaultAllow = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"

// Passive rules disabled at every start when ZAP_PSCAN_DISABLE is unset:
// Base64 Disclosure (10094) flags any long base64-looking string, and
// Fetch Metadata Request Headers (90005) checks the browser's own requests,
// not the site. Both come with the pscanrulesAlpha add-on.
const defaultPscanOff = "10094,90005"

var (
	keyChars     = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)
	sessionName  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	hostnameRule = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// AllowEntry is one entry of ZAP's api.addrs list. ZAP checks both the
// client address and the Host header of API requests against this list.
type AllowEntry struct {
	Name  string
	Regex bool
}

// Config is everything the launcher reads from the environment.
type Config struct {
	APIKey      string
	KeySource   string
	Allow       []AllowEntry
	PassThrough []string // Java regexes matched against host:port
	Session     string   // empty: ZAP's default untitled session
	StopTimeout int      // seconds
	CADays      int
	CAFile      string // CA (cert + key) ZAP loads
	PscanOff    []int  // passive rule IDs disabled at every start
	ExtraArgs   []string
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' })
}

func intEnv(name string, def, min, max int) (int, error) {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return 0, fmt.Errorf("%s=%q: need a whole number from %d to %d", name, v, min, max)
	}
	return n, nil
}

// ResolveKey returns the API key and where it came from. With create set it
// generates and persists a key when none is configured; without it (the
// healthcheck and api-key commands) a missing key is an error.
func ResolveKey(create bool) (key, source string, err error) {
	if v, ok := os.LookupEnv("ZAP_API_KEY"); ok && v != "" {
		key, source = strings.TrimSpace(v), "ZAP_API_KEY"
	} else if f := os.Getenv("ZAP_API_KEY_FILE"); f != "" {
		b, err := os.ReadFile(f)
		if err != nil {
			return "", "", fmt.Errorf("ZAP_API_KEY_FILE: %w", err)
		}
		key, source = strings.TrimSpace(string(b)), f
	} else if b, err := os.ReadFile(KeyFile); err == nil {
		key, source = strings.TrimSpace(string(b)), KeyFile
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", fmt.Errorf("%s: %w", KeyFile, err)
	} else if !create {
		return "", "", fmt.Errorf("no API key: set ZAP_API_KEY or ZAP_API_KEY_FILE, or start the container once to generate %s", KeyFile)
	} else {
		buf := make([]byte, 32)
		if _, err := rand.Read(buf); err != nil {
			return "", "", err
		}
		key = hex.EncodeToString(buf)
		if err := writeFileAtomic(KeyFile, []byte(key+"\n"), 0o600); err != nil {
			return "", "", fmt.Errorf("saving generated API key: %w", err)
		}
		source = KeyFile + " (generated)"
	}
	if err := ValidateKey(key); err != nil {
		return "", "", fmt.Errorf("API key from %s: %w", source, err)
	}
	return key, source, nil
}

// ValidateKey rejects short keys and characters that would need escaping in
// a URL query string (browsers pass the key as ?apikey=).
func ValidateKey(key string) error {
	if len(key) < minKeyLen {
		return fmt.Errorf("must be at least %d characters (got %d)", minKeyLen, len(key))
	}
	if !keyChars.MatchString(key) {
		return errors.New("may contain only letters, digits and . _ ~ -")
	}
	return nil
}

// ParseAllow turns ZAP_API_ALLOW into api.addrs entries. Accepted forms:
// an IPv4 or IPv6 address, an IPv4 CIDR range, a hostname, or re:<regex>.
func ParseAllow(s string) ([]AllowEntry, error) {
	var out []AllowEntry
	seen := map[string]bool{}
	add := func(e AllowEntry) {
		k := fmt.Sprintf("%t|%s", e.Regex, strings.ToLower(e.Name))
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	for _, b := range builtinAllow {
		add(AllowEntry{Name: b})
	}
	for _, item := range splitList(s) {
		switch {
		case strings.HasPrefix(item, "re:"):
			re := strings.TrimPrefix(item, "re:")
			if _, err := regexp.Compile(re); err != nil || re == "" {
				return nil, fmt.Errorf("ZAP_API_ALLOW: invalid regex %q", re)
			}
			if re == ".*" || re == "^.*$" || re == ".+" {
				return nil, fmt.Errorf("ZAP_API_ALLOW: %q would allow every address; list your networks instead", item)
			}
			add(AllowEntry{Name: re, Regex: true})
		case strings.Contains(item, "/"):
			re, err := CIDRRegex(item)
			if err != nil {
				return nil, fmt.Errorf("ZAP_API_ALLOW: %w", err)
			}
			add(AllowEntry{Name: re, Regex: true})
		case net.ParseIP(item) != nil:
			add(AllowEntry{Name: net.ParseIP(item).String()})
		case hostnameRule.MatchString(item):
			add(AllowEntry{Name: strings.ToLower(item)})
		default:
			return nil, fmt.Errorf("ZAP_API_ALLOW: %q is not an address, IPv4 CIDR, hostname or re:<regex>", item)
		}
	}
	return out, nil
}

const octetRe = `(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])`

// CIDRRegex returns an anchored regex that matches exactly the dotted-quad
// IPv4 addresses inside the range, in the canonical form Java prints them.
func CIDRRegex(cidr string) (string, error) {
	ip, n, err := net.ParseCIDR(cidr)
	if err != nil || ip.To4() == nil {
		return "", fmt.Errorf("%q is not an IPv4 CIDR range (IPv6 ranges are not supported; use re:<regex>)", cidr)
	}
	ones, _ := n.Mask.Size()
	if ones == 0 {
		return "", fmt.Errorf("%q would allow every address; list your networks instead", cidr)
	}
	base := n.IP.To4()
	parts := make([]string, 4)
	for i := 0; i < 4; i++ {
		bits := ones - 8*i // network bits that fall in this octet
		switch {
		case bits >= 8:
			parts[i] = strconv.Itoa(int(base[i]))
		case bits <= 0:
			parts[i] = octetRe
		default:
			lo := int(base[i])
			hi := lo + (1 << (8 - bits)) - 1
			alts := make([]string, 0, hi-lo+1)
			for v := lo; v <= hi; v++ {
				alts = append(alts, strconv.Itoa(v))
			}
			parts[i] = "(?:" + strings.Join(alts, "|") + ")"
		}
	}
	return "^" + strings.Join(parts, `\.`) + "$", nil
}

// PassThroughRegex turns a ZAP_PASSTHROUGH entry into the regex ZAP matches
// against a request's host:port. A domain covers itself and its subdomains
// on any port; re:<regex> is used as given.
func PassThroughRegex(item string) (string, error) {
	if strings.HasPrefix(item, "re:") {
		re := strings.TrimPrefix(item, "re:")
		if _, err := regexp.Compile(re); err != nil || re == "" {
			return "", fmt.Errorf("ZAP_PASSTHROUGH: invalid regex %q", re)
		}
		return re, nil
	}
	d := strings.ToLower(strings.TrimPrefix(item, "*."))
	if !hostnameRule.MatchString(d) && net.ParseIP(d) == nil {
		return "", fmt.Errorf("ZAP_PASSTHROUGH: %q is not a domain, IP address or re:<regex>", item)
	}
	return `^(?:.*\.)?` + regexp.QuoteMeta(d) + `(?::[0-9]+)?$`, nil
}

// ParseRuleIDs reads ZAP_PSCAN_DISABLE: passive rule IDs separated by commas
// or spaces.
func ParseRuleIDs(s string) ([]int, error) {
	var ids []int
	seen := map[int]bool{}
	for _, item := range splitList(s) {
		n, err := strconv.Atoi(item)
		if err != nil || n < 1 || n > 9999999 {
			return nil, fmt.Errorf("ZAP_PSCAN_DISABLE: %q is not a passive rule ID (a number such as 10094)", item)
		}
		if !seen[n] {
			seen[n] = true
			ids = append(ids, n)
		}
	}
	return ids, nil
}

// launcherOwned are ZAP options the launcher sets itself. Passing them as
// extra arguments would silently weaken or break the configuration.
var launcherOwned = []string{"api.key", "api.disablekey", "api.addrs", "api.nokeyforsafeops", "network.localServers.mainProxy"}

func checkExtraArgs(args []string) error {
	for i, a := range args {
		switch a {
		case "-host", "-port", "-dir", "-installdir", "-certload", "-session", "-newsession", "-configfile", "-cmd", "-daemon":
			return fmt.Errorf("argument %s is set by the launcher and cannot be overridden", a)
		case "-config":
			if i+1 < len(args) {
				for _, p := range launcherOwned {
					if strings.HasPrefix(strings.TrimSpace(args[i+1]), p) {
						return fmt.Errorf("-config %s: %s is set by the launcher (see the README for the environment variables)", args[i+1], p)
					}
				}
			}
		}
	}
	return nil
}

// LoadConfig reads the environment. create controls API key generation.
func LoadConfig(args []string, create bool) (*Config, error) {
	c := &Config{ExtraArgs: args}
	var err error
	if c.APIKey, c.KeySource, err = ResolveKey(create); err != nil {
		return nil, err
	}
	allow, ok := os.LookupEnv("ZAP_API_ALLOW")
	if !ok {
		allow = defaultAllow
	}
	if c.Allow, err = ParseAllow(allow); err != nil {
		return nil, err
	}
	for _, item := range splitList(os.Getenv("ZAP_PASSTHROUGH")) {
		re, err := PassThroughRegex(item)
		if err != nil {
			return nil, err
		}
		c.PassThrough = append(c.PassThrough, re)
	}
	c.Session = "passive"
	if v, ok := os.LookupEnv("ZAP_SESSION"); ok {
		c.Session = strings.TrimSpace(v)
	}
	if c.Session == "none" {
		c.Session = ""
	} else if !sessionName.MatchString(c.Session) {
		return nil, fmt.Errorf("ZAP_SESSION=%q: use a simple name (letters, digits, . _ -) or none", c.Session)
	}
	if c.StopTimeout, err = intEnv("ZAP_STOP_TIMEOUT", 45, 5, 600); err != nil {
		return nil, err
	}
	if c.CADays, err = intEnv("ZAP_CA_DAYS", defaultDays, 2, 7300); err != nil {
		return nil, err
	}
	off, ok := os.LookupEnv("ZAP_PSCAN_DISABLE")
	if !ok {
		off = defaultPscanOff
	}
	if c.PscanOff, err = ParseRuleIDs(off); err != nil {
		return nil, err
	}
	c.CAFile = CAFile
	if f := os.Getenv("ZAP_CA_FILE"); f != "" {
		c.CAFile = f
	}
	if err := checkExtraArgs(args); err != nil {
		return nil, err
	}
	return c, nil
}

// writeFileAtomic writes via a temporary file in the same directory, so a
// crash never leaves a truncated key or CA behind.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

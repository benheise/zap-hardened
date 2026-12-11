package main

// The origins log: what the egress guard saw of each site it connected to,
// for the sidecar (zap-hardened-sidecar) to turn into alerts. ZAP re-signs
// every certificate, so the real one, the negotiated TLS parameters and the
// address actually dialled are known only here. One JSON object per line in
// ZAP_SHARE_DIR/origins.jsonl, at most once per site and outcome every six
// hours; the file rolls over to origins.jsonl.1 at 8 MiB.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	originsFile     = "origins.jsonl"
	originsMaxBytes = 8 << 20
	originsRepeat   = 6 * time.Hour
)

// OriginCert describes one certificate as the site presented it.
type OriginCert struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	KeyType   string    `json:"key_type"`
	KeyBits   int       `json:"key_bits"`
	SigAlg    string    `json:"sig_alg"`
	DNSNames  []string  `json:"dns_names,omitempty"`
	SelfSig   bool      `json:"self_signed,omitempty"`
}

// OriginRecord is one line of the origins log.
type OriginRecord struct {
	Time        time.Time    `json:"time"`
	Scheme      string       `json:"scheme"`
	Host        string       `json:"host"`
	Port        string       `json:"port"`
	IP          string       `json:"ip,omitempty"`
	Error       string       `json:"error,omitempty"`
	Verified    bool         `json:"verified"`
	SkipVerify  bool         `json:"skip_verify,omitempty"`
	TLSVersion  string       `json:"tls_version,omitempty"`
	Cipher      string       `json:"cipher,omitempty"`
	ALPN        string       `json:"alpn,omitempty"`
	OCSPStapled bool         `json:"ocsp_stapled,omitempty"`
	Chain       []OriginCert `json:"chain,omitempty"`
}

type originLog struct {
	mu   sync.Mutex
	path string
	f    *os.File
	size int64
	seen map[string]time.Time
}

func openOriginLog(dir string) (*originLog, error) {
	p := filepath.Join(dir, originsFile)
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &originLog{path: p, f: f, size: fi.Size(), seen: map[string]time.Time{}}, nil
}

func (o *originLog) Close() {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.f != nil {
		o.f.Close()
		o.f = nil
	}
}

func (o *originLog) write(rec OriginRecord) {
	key := rec.Scheme + "://" + net.JoinHostPort(rec.Host, rec.Port) + "|" + rec.Error
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	line = append(line, '\n')
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.f == nil {
		return
	}
	if last, ok := o.seen[key]; ok && rec.Time.Sub(last) < originsRepeat {
		return
	}
	o.seen[key] = rec.Time
	if len(o.seen) > 50000 {
		o.seen = map[string]time.Time{key: rec.Time}
	}
	if o.size+int64(len(line)) > originsMaxBytes {
		o.f.Close()
		_ = os.Rename(o.path, o.path+".1")
		f, err := os.OpenFile(o.path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			o.f = nil
			return
		}
		o.f, o.size = f, 0
	}
	n, _ := o.f.Write(line)
	o.size += int64(n)
}

// connAddr captures the remote address of the connection a request used.
type connAddr struct {
	mu   sync.Mutex
	addr string
}

func (c *connAddr) set(a net.Addr) {
	if a == nil {
		return
	}
	c.mu.Lock()
	c.addr = a.String()
	c.mu.Unlock()
}

func (c *connAddr) get() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.addr
}

func describeCert(c *x509.Certificate) OriginCert {
	oc := OriginCert{
		Subject:   c.Subject.String(),
		Issuer:    c.Issuer.String(),
		NotBefore: c.NotBefore.UTC(),
		NotAfter:  c.NotAfter.UTC(),
		SigAlg:    c.SignatureAlgorithm.String(),
		SelfSig:   c.Subject.String() == c.Issuer.String() && c.CheckSignatureFrom(c) == nil,
	}
	if len(c.DNSNames) > 20 {
		oc.DNSNames = append(oc.DNSNames, c.DNSNames[:20]...)
	} else {
		oc.DNSNames = append(oc.DNSNames, c.DNSNames...)
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		oc.KeyType, oc.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		oc.KeyType, oc.KeyBits = "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		oc.KeyType, oc.KeyBits = "Ed25519", 256
	default:
		oc.KeyType = "unknown"
	}
	return oc
}

// observe records what one round trip revealed about its origin.
func (o *originLog) observe(req *http.Request, resp *http.Response, rtErr error, remote string, skip bool) {
	if o == nil || req == nil || req.URL == nil {
		return
	}
	rec := OriginRecord{
		Time:       time.Now().UTC(),
		Scheme:     req.URL.Scheme,
		Host:       strings.ToLower(req.URL.Hostname()),
		Port:       req.URL.Port(),
		SkipVerify: skip,
	}
	if rec.Port == "" {
		rec.Port = map[string]string{"https": "443", "http": "80"}[rec.Scheme]
	}
	if h, _, err := net.SplitHostPort(remote); err == nil {
		rec.IP = h
	}
	if rtErr != nil {
		rec.Error = describe(rtErr)
		o.write(rec)
		return
	}
	if resp == nil || resp.TLS == nil {
		o.write(rec)
		return
	}
	st := resp.TLS
	rec.Verified = !skip && len(st.VerifiedChains) > 0
	rec.TLSVersion = tls.VersionName(st.Version)
	rec.Cipher = tls.CipherSuiteName(st.CipherSuite)
	rec.ALPN = st.NegotiatedProtocol
	rec.OCSPStapled = len(st.OCSPResponse) > 0
	for _, c := range st.PeerCertificates {
		rec.Chain = append(rec.Chain, describeCert(c))
		if len(rec.Chain) == 5 {
			break
		}
	}
	o.write(rec)
}

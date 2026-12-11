// Package runner follows ZAP's history and the egress guard's origins log,
// runs the detectors and enrichment, and raises what they find in ZAP.
package runner

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/benheise/zap-hardened/sidecar/internal/detect"
	"github.com/benheise/zap-hardened/sidecar/internal/enrich"
	"github.com/benheise/zap-hardened/sidecar/internal/har"
	"github.com/benheise/zap-hardened/sidecar/internal/zapapi"
)

// Config is the sidecar's configuration (see main.go for the variables).
type Config struct {
	ZAPAddr      string
	ShareDir     string
	DataDir      string
	FilesDir     string // pinned data files and the fingerprint database
	Online       bool
	NVDKey       string
	Detectors    map[string]bool // nil: all
	Poll         time.Duration
	MaxBody      int
	MaxHAR       int64
	AlertsPerMin int
	AlertPrefix  string
	Heartbeat    string
}

// AllDetectors lists every detector name, for SIDECAR_DETECTORS.
var AllDetectors = []string{"tech", "secrets", "jwt", "oauth", "cors", "bigip", "params", "exposure", "refs", "js-endpoints", "favicon", "takeover", "tls", "cdn", "enrich"}

func (c *Config) on(name string) bool { return c.Detectors == nil || c.Detectors[name] }

// Set holds the detectors built from the data files.
type Set struct {
	Message []detect.Detector
	Origin  []detect.OriginDetector
	Enrich  *enrich.Enricher
}

func lookupCNAME(ctx context.Context, host string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupCNAME(ctx, host)
}

// hmacKey returns the key secrets are fingerprinted with, creating it on
// first use. It never leaves the data directory.
func hmacKey(dir string) ([]byte, error) {
	if dir == "" {
		k := make([]byte, 32)
		_, err := rand.Read(k)
		return k, err
	}
	p := filepath.Join(dir, "hmac.key")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return b, nil
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, os.WriteFile(p, k, 0o600)
}

// Build loads the data files and makes the enabled detectors.
func Build(c *Config) (*Set, error) {
	s := &Set{}
	var cname func(context.Context, string) (string, error)
	if c.Online {
		cname = lookupCNAME
	}
	file := func(n string) string { return filepath.Join(c.FilesDir, n) }
	if c.on("tech") {
		db, err := detect.LoadTechDB(file("technologies.json"))
		if err != nil {
			return nil, err
		}
		s.Message = append(s.Message, &detect.TechDetector{DB: db})
	}
	if c.on("secrets") {
		rules, err := detect.LoadSecretRules(file("gitleaks.toml"))
		if err != nil {
			return nil, err
		}
		key, err := hmacKey(c.DataDir)
		if err != nil {
			return nil, err
		}
		s.Message = append(s.Message, &detect.SecretsDetector{Rules: rules, HMACKey: key})
	}
	simple := map[string]detect.Detector{
		"jwt": detect.JWTDetector{}, "oauth": detect.OAuthDetector{}, "cors": detect.CORSDetector{}, "bigip": detect.BigIPDetector{},
		"params": detect.ParamsDetector{}, "exposure": detect.ExposureDetector{}, "refs": detect.ReferencesDetector{},
		"js-endpoints": detect.JSEndpointsDetector{}, "favicon": detect.FaviconDetector{},
	}
	for _, n := range AllDetectors {
		if d, ok := simple[n]; ok && c.on(n) {
			s.Message = append(s.Message, d)
		}
	}
	if c.on("takeover") {
		db, err := detect.LoadTakeoverDB(file("fingerprints.json"))
		if err != nil {
			return nil, err
		}
		s.Message = append(s.Message, detect.TakeoverDetector{DB: db, LookupCNAME: cname})
	}
	if c.on("tls") {
		s.Origin = append(s.Origin, detect.TLSDetector{})
	}
	if c.on("cdn") {
		r, err := detect.LoadCDNRanges(file("sources_data.json"))
		if err != nil {
			return nil, err
		}
		s.Origin = append(s.Origin, detect.CDNDetector{Ranges: r, LookupCNAME: cname})
	}
	if c.on("enrich") {
		dir := ""
		if c.DataDir != "" {
			dir = filepath.Join(c.DataDir, "cache")
		}
		s.Enrich = enrich.New(enrich.Config{Dir: dir, Online: c.Online, NVDKey: c.NVDKey, UserAgent: "zap-hardened-sidecar (+https://github.com/benheise/zap-hardened)"})
	}
	return s, nil
}

// Inspect runs the message detectors on m, isolating panics so one bad
// detector or message can't stop the sidecar.
func (s *Set) Inspect(ctx context.Context, m *detect.Message, emit detect.Emit) {
	for _, d := range s.Message {
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("detector %s panicked on message %d (%s): %v", d.Name(), m.ID, m.URL, r)
				}
			}()
			d.Inspect(ctx, m, emit)
		}()
	}
}

// ---------------------------------------------------------------- state --

type state struct {
	Session      string `json:"session"`
	LastID       int    `json:"last_message_id"`
	AlertOffset  int    `json:"alert_offset"`
	OriginsInode uint64 `json:"origins_inode,omitempty"`
	OriginsOff   int64  `json:"origins_offset"`
}

func (r *Runner) loadState() {
	b, err := os.ReadFile(filepath.Join(r.c.DataDir, "state.json"))
	if err == nil {
		json.Unmarshal(b, &r.st)
	}
}

func (r *Runner) saveState() {
	b, _ := json.Marshal(r.st)
	p := filepath.Join(r.c.DataDir, "state.json")
	if os.WriteFile(p+".tmp", b, 0o600) == nil {
		os.Rename(p+".tmp", p)
	}
}

// --------------------------------------------------------------- runner --

type hostMsg struct {
	id  int
	url string
}

type pendingOrigin struct {
	o     detect.Origin
	since time.Time
}

type Runner struct {
	c    *Config
	api  *zapapi.Client
	set  *Set
	sink *Sink
	st   state

	mu      sync.Mutex
	hosts   map[string]hostMsg // scheme://host:port -> newest message
	pending []pendingOrigin
	enrichQ chan detect.Finding

	origins     *os.File
	originsRd   *bufio.Reader
	messages    int
	lastSummary time.Time
}

func New(c *Config, set *Set) *Runner {
	api := zapapi.New(c.ZAPAddr, filepath.Join(c.ShareDir, "api-key"), filepath.Join(c.ShareDir, "zap-root-ca.crt"), c.MaxHAR)
	return &Runner{c: c, api: api, set: set, sink: NewSink(c.DataDir, c.AlertPrefix, c.AlertsPerMin, api),
		hosts: map[string]hostMsg{}, enrichQ: make(chan detect.Finding, 2000)}
}

// emit sends a finding to the sink, and technology findings with a
// version to enrichment.
func (r *Runner) emit(f detect.Finding) {
	r.sink.Emit(f)
	if f.Detector == "tech" && r.set.Enrich != nil {
		if v, _ := f.Data["version"].(string); v != "" {
			select {
			case r.enrichQ <- f:
			default:
			}
		}
	}
}

func (r *Runner) enrichLoop(ctx context.Context) {
	if r.set.Enrich == nil {
		return
	}
	refresh := func() {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
		err := r.set.Enrich.Refresh(cctx)
		cancel()
		switch {
		case err != nil && r.c.Online:
			log.Printf("enrichment feeds: %v", strings.ReplaceAll(err.Error(), "\n", "; "))
		case !r.set.Enrich.Ready():
			log.Printf("enrichment: offline, and no KEV or EPSS feed cached in %s yet; versions and ZAP's CVE alerts are not enriched", filepath.Join(r.c.DataDir, "cache"))
			return
		}
		log.Printf("enrichment: %s", r.set.Enrich.Status())
	}
	refresh()
	t := time.NewTicker(6 * time.Hour)
	defer t.Stop()
	done := map[string]bool{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			refresh()
		case f := <-r.enrichQ:
			k := f.Host + "|" + f.Key
			if done[k] {
				continue
			}
			done[k] = true
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			err := r.set.Enrich.Component(cctx, f, r.sink.Emit)
			cancel()
			if err != nil && !strings.Contains(err.Error(), "offline") {
				log.Printf("enrichment: %v", err)
				delete(done, k) // try again when it's seen next
			}
		}
	}
}

// Run polls until ctx ends.
func (r *Runner) Run(ctx context.Context) error {
	r.loadState()
	for {
		cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		v, err := r.api.Version(cctx)
		cancel()
		if err == nil {
			log.Printf("connected to ZAP %s at %s", v, r.c.ZAPAddr)
			break
		}
		log.Printf("waiting for ZAP at %s: %v", r.c.ZAPAddr, err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(10 * time.Second):
		}
	}
	go r.sink.RaiseLoop(ctx)
	go r.enrichLoop(ctx)
	defer r.sink.Close()
	t := time.NewTicker(r.c.Poll)
	defer t.Stop()
	for {
		if err := r.tick(ctx); err != nil && ctx.Err() == nil {
			log.Printf("poll: %v", err)
		}
		r.heartbeat()
		select {
		case <-ctx.Done():
			r.saveState()
			return nil
		case <-t.C:
		}
	}
}

func (r *Runner) heartbeat() {
	if r.c.Heartbeat != "" {
		now := time.Now()
		if os.Chtimes(r.c.Heartbeat, now, now) != nil {
			os.WriteFile(r.c.Heartbeat, nil, 0o600)
		}
	}
	if time.Since(r.lastSummary) > 15*time.Minute {
		rec, raised, dropped, queued := r.sink.Stats()
		if r.messages > 0 || rec > 0 {
			log.Printf("%d messages inspected, %d findings recorded, %d raised in ZAP, %d queued, %d not raised (queue full)", r.messages, rec, raised, queued, dropped)
		}
		r.lastSummary = time.Now()
	}
}

func (r *Runner) tick(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	loc, err := r.api.SessionLocation(cctx)
	cancel()
	if err != nil {
		return err
	}
	if loc != r.st.Session {
		if r.st.Session != "" {
			log.Printf("ZAP session changed to %s; starting over in it", loc)
		}
		r.st.Session, r.st.LastID, r.st.AlertOffset = loc, 0, 0
		r.mu.Lock()
		r.hosts = map[string]hostMsg{}
		r.mu.Unlock()
	}
	if err := r.sink.SetSession(loc); err != nil {
		return err
	}
	errM := r.pollMessages(ctx)
	errA := r.pollAlerts(ctx)
	errO := r.pollOrigins(ctx)
	r.saveState()
	return errors.Join(errM, errA, errO)
}

// pollMessages walks history IDs upward. ZAP's history list leaves out some
// message types, and IDs can have gaps, so a missing ID is skipped only when
// a newer one is known to exist.
func (r *Runner) pollMessages(ctx context.Context) error {
	visible := -1
	for n := 0; n < 1000 && ctx.Err() == nil; n++ {
		id := r.st.LastID + 1
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		e, err := r.api.MessageHAR(cctx, id)
		cancel()
		switch {
		case errors.Is(err, zapapi.ErrNotExist):
			if visible < 0 {
				cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
				visible, err = r.api.LastVisibleID(cctx)
				cancel()
				if err != nil {
					return err
				}
			}
			if id < visible {
				r.st.LastID = id // a gap
				continue
			}
			return nil
		case errors.Is(err, zapapi.ErrTooLarge):
			log.Printf("message %d is larger than SIDECAR_MAX_HAR_MB; skipped", id)
			r.st.LastID = id
			continue
		case err != nil:
			return err
		}
		r.st.LastID = id
		zid, typ := e.ZAP()
		if typ == 0 || e.Response.Status == 0 {
			continue // site-tree placeholders, not traffic
		}
		m, err := e.Message(r.c.MaxBody)
		if err != nil {
			log.Printf("message %d: %v", zid, err)
			continue
		}
		m.ID = zid
		r.messages++
		r.mu.Lock()
		r.hosts[m.Host()] = hostMsg{id: zid, url: m.URL.String()}
		r.mu.Unlock()
		r.set.Inspect(ctx, m, r.emit)
	}
	return nil
}

// pollAlerts adds KEV and EPSS context to ZAP's own alerts that name CVEs.
func (r *Runner) pollAlerts(ctx context.Context) error {
	if r.set.Enrich == nil || !r.set.Enrich.Ready() {
		return nil // until the feeds are loaded; ZAP's alerts wait for them
	}
	for ctx.Err() == nil {
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		alerts, err := r.api.Alerts(cctx, r.st.AlertOffset, 200)
		cancel()
		if err != nil {
			return err
		}
		for _, a := range alerts {
			r.st.AlertOffset++
			if a.PluginID == "-1" {
				continue // added through the API, ours included
			}
			text := a.Description + "\n" + a.OtherInfo + "\n" + a.Reference
			for k := range a.Tags {
				text += "\n" + k
			}
			if len(enrich.CVEsIn(text)) == 0 {
				continue
			}
			mid, _ := strconv.Atoi(a.MessageID)
			za := enrich.ZAPAlert{ID: a.ID, PluginID: a.PluginID, Name: a.Name, URL: a.URL, Param: a.Param, Evidence: a.Evidence, MessageID: mid, Text: text}
			r.set.Enrich.Alert(za, func(f detect.Finding) {
				if u, err := urlHost(a.URL); err == nil {
					f.Host = u
				}
				r.sink.Emit(f)
			})
		}
		if len(alerts) < 200 {
			return nil
		}
	}
	return nil
}

func urlHost(raw string) (string, error) {
	m := &detect.Message{}
	u, err := parseURL(raw)
	if err != nil {
		return "", err
	}
	m.URL = u
	return m.Host(), nil
}

// ------------------------------------------------------------- origins ---

func inode(fi os.FileInfo) uint64 { return statIno(fi) }

// pollOrigins reads new lines of the guard's origins log. The launcher
// renames a full log to origins.jsonl.1 and starts a new one; the open file
// follows the rename, so its tail is read before switching.
func (r *Runner) pollOrigins(ctx context.Context) error {
	if len(r.set.Origin) == 0 {
		return nil
	}
	p := filepath.Join(r.c.ShareDir, "origins.jsonl")
	if r.origins == nil {
		f, err := os.Open(p)
		if err != nil {
			if os.IsNotExist(err) {
				return nil // the guard is off, or nothing yet
			}
			return err
		}
		fi, _ := f.Stat()
		if inode(fi) == r.st.OriginsInode && r.st.OriginsOff <= fi.Size() {
			f.Seek(r.st.OriginsOff, io.SeekStart)
		} else {
			r.st.OriginsOff = 0
		}
		r.st.OriginsInode = inode(fi)
		r.origins, r.originsRd = f, bufio.NewReaderSize(f, 64<<10)
	}
	r.readOrigins(ctx)
	// Rotated? Finish the old file, then open the new one next time.
	if fi, err := os.Stat(p); err == nil {
		if cur, _ := r.origins.Stat(); cur != nil && !os.SameFile(fi, cur) {
			r.readOrigins(ctx)
			r.origins.Close()
			r.origins, r.st.OriginsInode, r.st.OriginsOff = nil, 0, 0
		}
	}
	r.flushOrigins(ctx)
	return nil
}

func (r *Runner) readOrigins(ctx context.Context) {
	for {
		line, err := r.originsRd.ReadBytes('\n')
		if err != nil {
			// A partial last line: rewind so it's read whole next time.
			if len(line) > 0 {
				r.origins.Seek(r.st.OriginsOff, io.SeekStart)
				r.originsRd.Reset(r.origins)
			}
			return
		}
		r.st.OriginsOff += int64(len(line))
		var o detect.Origin
		if json.Unmarshal(line, &o) != nil || o.Host == "" {
			continue
		}
		r.mu.Lock()
		r.pending = append(r.pending, pendingOrigin{o: o, since: time.Now()})
		r.mu.Unlock()
	}
}

// flushOrigins inspects origin records once ZAP has a message for the site
// to attach findings to. The guard logs before ZAP stores the message, so
// records wait up to ten minutes.
func (r *Runner) flushOrigins(ctx context.Context) {
	r.mu.Lock()
	var keep []pendingOrigin
	var ready []struct {
		o detect.Origin
		h hostMsg
	}
	for _, p := range r.pending {
		if h, ok := r.hosts[p.o.Key()]; ok {
			ready = append(ready, struct {
				o detect.Origin
				h hostMsg
			}{p.o, h})
		} else if time.Since(p.since) < 10*time.Minute {
			keep = append(keep, p)
		}
	}
	if len(keep) > 10000 {
		keep = keep[len(keep)-10000:]
	}
	r.pending = keep
	r.mu.Unlock()
	for _, x := range ready {
		o := x.o
		for _, d := range r.set.Origin {
			d.InspectOrigin(ctx, &o, x.h.id, x.h.url, r.sink.Emit)
		}
	}
}

// ------------------------------------------------------------- scan-har --

// ScanHAR runs the message detectors (and enrichment) over a HAR file and
// writes findings to w as JSON lines.
func ScanHAR(ctx context.Context, set *Set, path string, maxBody int, w io.Writer) (int, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	var l har.Log
	if err := json.Unmarshal(b, &l); err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	sink := NewSink("", "", 0, nil)
	sink.stdout = json.NewEncoder(w)
	sink.SetSession(path)
	if set.Enrich != nil {
		if err := set.Enrich.Refresh(ctx); err != nil {
			log.Printf("enrichment feeds: %v", err)
		}
	}
	n := 0
	for i := range l.Log.Entries {
		e := &l.Log.Entries[i]
		if e.Response.Status == 0 {
			continue
		}
		m, err := e.Message(maxBody)
		if err != nil {
			log.Printf("entry %d: %v", i, err)
			continue
		}
		if m.ID == 0 {
			m.ID = i + 1
		}
		n++
		set.Inspect(ctx, m, func(f detect.Finding) {
			sink.Emit(f)
			if f.Detector == "tech" && set.Enrich != nil {
				if err := set.Enrich.Component(ctx, f, sink.Emit); err != nil && !enrich.IsOffline(err) && !strings.Contains(err.Error(), "offline") {
					log.Printf("enrichment: %v", err)
				}
			}
		})
	}
	return n, nil
}

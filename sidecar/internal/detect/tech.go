package detect

// Technology detection: an original ("clean-room") engine and fingerprint
// database. Neither the code nor the data is derived from Wappalyzer,
// webappanalyzer or wappalyzergo: the fingerprints in
// fingerprints/technologies.json were written for this project from vendor
// documentation and the products' documented default behaviour (headers they
// set, cookie names, generator tags, library banners). CPE vendor:product
// names follow the NVD CPE dictionary.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"

	"golang.org/x/net/html"
)

// TechRule is one way to recognise a technology.
type TechRule struct {
	In      string `json:"in"`                // header, cookie, meta, title, html, script, url, js, css
	Key     string `json:"key,omitempty"`     // header name, cookie-name regex, meta name
	Match   string `json:"match,omitempty"`   // regex; a (?P<v>...) group captures the version
	Version string `json:"version,omitempty"` // regex for the version, tried when Match hit
	// VersionOnly rules never detect a technology by themselves: they only
	// read its version once another rule found it (for markers several
	// products share, such as Atlassian's ajs-version-number).
	VersionOnly bool `json:"version_only,omitempty"`

	key, match, version *regexp.Regexp
	lits                []litReq // the match needs one of these: a cheap check first
}

// Tech is one technology in the database.
type Tech struct {
	ID       string     `json:"id"`
	Name     string     `json:"name"`
	Category string     `json:"category"`
	Website  string     `json:"website,omitempty"`
	CPE      []string   `json:"cpe,omitempty"`   // cpe:2.3:a:vendor:product (no version)
	NPM      string     `json:"npm,omitempty"`   // package name for OSV lookups and CDN URLs
	CDNJS    string     `json:"cdnjs,omitempty"` // cdnjs/Google library name, where it isn't the npm name
	EOL      string     `json:"eol,omitempty"`   // endoflife.date product slug
	Implies  []string   `json:"implies,omitempty"`
	Basis    string     `json:"basis,omitempty"` // lab, npm or docs: how the rules were checked
	Rules    []TechRule `json:"rules"`
}

// Bases are how a fingerprint was checked: "lab" (seen in a running copy of
// the product; a fixture is in fingerprints/corpus), "npm" (checked against
// the package as published on npm), "field" (detected on public sites that
// were identified as the product independently; fingerprints/field.json has
// the counts), "docs" (vendor documentation only).
var Bases = map[string]string{
	"lab":   "seen in a running copy of the product",
	"npm":   "checked against the package published on npm",
	"field": "detected on public sites identified as the product independently",
	"docs":  "from vendor documentation",
}

// TechDB is the fingerprint database.
type TechDB struct {
	Meta  map[string]string `json:"_meta"`
	Techs []*Tech           `json:"technologies"`
	byID  map[string]*Tech
	byPkg map[string]*Tech // npm and cdnjs names, for CDN URLs
}

// LoadTechDB reads and compiles a fingerprint file.
func LoadTechDB(path string) (*TechDB, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ParseTechDB(f)
}

// ParseTechDB compiles a fingerprint database, rejecting bad entries.
func ParseTechDB(r io.Reader) (*TechDB, error) {
	var db TechDB
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&db); err != nil {
		return nil, fmt.Errorf("fingerprints: %w", err)
	}
	db.byID = map[string]*Tech{}
	db.byPkg = map[string]*Tech{}
	var err error
	for _, t := range db.Techs {
		if t.ID == "" || t.Name == "" || t.Category == "" {
			return nil, fmt.Errorf("fingerprints: entry %+v needs id, name and category", t)
		}
		if db.byID[t.ID] != nil {
			return nil, fmt.Errorf("fingerprints: duplicate id %q", t.ID)
		}
		if _, ok := Bases[t.Basis]; t.Basis != "" && !ok {
			return nil, fmt.Errorf("fingerprints: %s: basis %q is not lab, npm, field or docs", t.ID, t.Basis)
		}
		db.byID[t.ID] = t
		for _, name := range []string{t.NPM, t.CDNJS} {
			if name == "" {
				continue
			}
			if o := db.byPkg[name]; o != nil {
				return nil, fmt.Errorf("fingerprints: %s and %s both claim package %q", o.ID, t.ID, name)
			}
			db.byPkg[name] = t
		}
		for _, c := range t.CPE {
			if !strings.HasPrefix(c, "cpe:2.3:a:") && !strings.HasPrefix(c, "cpe:2.3:o:") && !strings.HasPrefix(c, "cpe:2.3:h:") {
				return nil, fmt.Errorf("fingerprints: %s: CPE %q is not cpe:2.3:[aoh]:vendor:product", t.ID, c)
			}
			if strings.Count(c, ":") != 4 {
				return nil, fmt.Errorf("fingerprints: %s: CPE %q must stop at the product (no version)", t.ID, c)
			}
		}
		for i := range t.Rules {
			r := &t.Rules[i]
			switch r.In {
			case "header", "meta":
				if r.Key == "" {
					return nil, fmt.Errorf("fingerprints: %s: a %s rule needs key", t.ID, r.In)
				}
				r.Key = strings.ToLower(r.Key)
			case "cookie":
				if r.Key == "" {
					return nil, fmt.Errorf("fingerprints: %s: a cookie rule needs key (a regex on the name)", t.ID)
				}
				if r.key, err = regexp.Compile(r.Key); err != nil {
					return nil, fmt.Errorf("fingerprints: %s: cookie key: %w", t.ID, err)
				}
			case "title", "html", "script", "url", "js", "css":
				if r.Match == "" {
					return nil, fmt.Errorf("fingerprints: %s: a %s rule needs match", t.ID, r.In)
				}
			default:
				return nil, fmt.Errorf("fingerprints: %s: unknown rule type %q", t.ID, r.In)
			}
			if r.Match != "" {
				if r.match, err = regexp.Compile(r.Match); err != nil {
					return nil, fmt.Errorf("fingerprints: %s: %w", t.ID, err)
				}
				if r.match.MatchString("") {
					return nil, fmt.Errorf("fingerprints: %s: %s rule %q matches anything", t.ID, r.In, r.Match)
				}
				r.lits = requiredLiterals(r.Match)
			}
			if r.VersionOnly && !strings.Contains(r.Match+r.Version, "(?P<v>") && r.Version == "" {
				return nil, fmt.Errorf("fingerprints: %s: a version_only rule must capture a version", t.ID)
			}
			if r.Version != "" {
				if r.version, err = regexp.Compile(r.Version); err != nil {
					return nil, fmt.Errorf("fingerprints: %s: version: %w", t.ID, err)
				}
			}
		}
	}
	for _, t := range db.Techs {
		for _, id := range t.Implies {
			if db.byID[id] == nil {
				return nil, fmt.Errorf("fingerprints: %s implies unknown %q", t.ID, id)
			}
		}
	}
	return &db, nil
}

// litReq is a literal a match must contain; fold means it is
// case-insensitive and was lower-cased.
type litReq struct {
	s    string
	fold bool
}

// requiredLiterals finds literals of which every match must contain at least
// one (each 3 characters or more), so a rule can be skipped with
// strings.Contains before the regexp runs. Alternations give one literal per
// branch; nil means no usable literal.
func requiredLiterals(pattern string) []litReq {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	shortest := func(set []litReq) int {
		n := 1 << 30
		for _, l := range set {
			n = min(n, len(l.s))
		}
		return n
	}
	var walk func(*syntax.Regexp) []litReq
	walk = func(n *syntax.Regexp) []litReq {
		switch n.Op {
		case syntax.OpLiteral:
			l := litReq{s: string(n.Rune), fold: n.Flags&syntax.FoldCase != 0}
			if l.fold {
				l.s = strings.ToLower(l.s)
			}
			if len(l.s) < 3 {
				return nil
			}
			return []litReq{l}
		case syntax.OpConcat:
			var best []litReq
			for _, c := range n.Sub {
				if set := walk(c); set != nil && (best == nil || shortest(set) > shortest(best)) {
					best = set
				}
			}
			return best
		case syntax.OpCapture, syntax.OpPlus:
			return walk(n.Sub[0])
		case syntax.OpRepeat:
			if n.Min >= 1 {
				return walk(n.Sub[0])
			}
		case syntax.OpAlternate:
			var all []litReq
			for _, c := range n.Sub {
				set := walk(c)
				if set == nil {
					return nil // one branch can match without a literal
				}
				all = append(all, set...)
			}
			return all
		}
		return nil
	}
	return walk(re.Simplify())
}

// usePrefilter is switched off only by the benchmark that measures it.
var usePrefilter = true

// cdnURL reads the package and version from a script or stylesheet URL on
// a public CDN: jsDelivr and unpkg (npm names), cdnjs and Google Hosted
// Libraries (library names).
var cdnURL = []*regexp.Regexp{
	regexp.MustCompile(`^(?:https?:)?//(?:cdn|fastly|gcore)\.jsdelivr\.net/npm/(?P<pkg>(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)@(?P<v>[0-9][\w.+-]*)/`),
	regexp.MustCompile(`^(?:https?:)?//unpkg\.com/(?P<pkg>(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)@(?P<v>[0-9][\w.+-]*)/`),
	regexp.MustCompile(`^(?:https?:)?//esm\.sh/(?:v\d+/)?(?P<pkg>(?:@[a-z0-9][\w.-]*/)?[a-z0-9][\w.-]*)@(?P<v>[0-9][\w.+-]*)`),
	regexp.MustCompile(`^(?:https?:)?//cdnjs\.cloudflare\.com/ajax/libs/(?P<pkg>[\w.-]+)/(?P<v>[0-9][\w.+-]*)/`),
	regexp.MustCompile(`^(?:https?:)?//ajax\.googleapis\.com/ajax/libs/(?P<pkg>[\w.-]+)/(?P<v>[0-9][\w.+-]*)/`),
}

func (db *TechDB) fromCDN(u string) (*Tech, string) {
	for _, re := range cdnURL {
		m := re.FindStringSubmatch(u)
		if m == nil {
			continue
		}
		pkg, v := m[re.SubexpIndex("pkg")], m[re.SubexpIndex("v")]
		if t := db.byPkg[strings.ToLower(pkg)]; t != nil && versionRe.MatchString(v) {
			return t, v
		}
		return nil, ""
	}
	return nil, ""
}

// Tech returns a technology by ID.
func (db *TechDB) Tech(id string) *Tech { return db.byID[id] }

// Detection is one technology found in a message.
type Detection struct {
	Tech    *Tech
	Version string
	Via     string // what matched, for the evidence field
	Implied bool
}

const maxScan = 1 << 20

var versionRe = regexp.MustCompile(`^[0-9][0-9A-Za-z.+_-]{0,31}$`)

func captureVersion(re *regexp.Regexp, s string) (bool, string) {
	m := re.FindStringSubmatch(s)
	if m == nil {
		return false, ""
	}
	if i := re.SubexpIndex("v"); i > 0 && i < len(m) {
		return true, m[i]
	}
	return true, ""
}

func applyRule(r *TechRule, text string) (bool, string) {
	if r.match == nil {
		return true, ""
	}
	ok, v := captureVersion(r.match, text)
	if ok && v == "" && r.version != nil {
		_, v = captureVersion(r.version, text)
		if v == "" {
			if m := r.version.FindStringSubmatch(text); len(m) > 1 {
				v = m[1]
			}
		}
	}
	if !versionRe.MatchString(v) {
		v = ""
	}
	return ok, v
}

// pageFacts is what the engine extracts from a message once.
type pageFacts struct {
	headers map[string][]string
	cookies map[string]string
	meta    map[string][]string
	scripts []string
	links   []string // stylesheet and preload hrefs
	title   string   // text of the first <title>
	html    string
	js      string
	css     string
	url     string
	lower   map[string]string // lower-cased bodies, made on first use
}

// contains reports whether text holds one of the literals.
func (f *pageFacts) contains(kind, text string, lits []litReq) bool {
	for _, l := range lits {
		hay := text
		if l.fold {
			hay = f.lowered(kind, text)
		}
		if strings.Contains(hay, l.s) {
			return true
		}
	}
	return false
}

func (f *pageFacts) lowered(kind, text string) string {
	if f.lower == nil {
		f.lower = map[string]string{}
	}
	l, ok := f.lower[kind]
	if !ok {
		l = strings.ToLower(text)
		f.lower[kind] = l
	}
	return l
}

func cookieNames(h http.Header, req http.Header) map[string]string {
	out := map[string]string{}
	for _, sc := range h.Values("Set-Cookie") {
		nv := strings.SplitN(strings.SplitN(sc, ";", 2)[0], "=", 2)
		if len(nv) == 2 {
			out[strings.TrimSpace(nv[0])] = strings.TrimSpace(nv[1])
		}
	}
	for _, line := range req.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			nv := strings.SplitN(part, "=", 2)
			if len(nv) == 2 {
				out[strings.TrimSpace(nv[0])] = strings.TrimSpace(nv[1])
			}
		}
	}
	return out
}

func clip(b []byte) string {
	if len(b) > maxScan {
		b = b[:maxScan]
	}
	return string(b)
}

func extractHTML(body string) (meta map[string][]string, scripts, links []string, title string) {
	meta = map[string][]string{}
	z := html.NewTokenizer(strings.NewReader(body))
	seenTitle := false
	for {
		switch z.Next() {
		case html.ErrorToken:
			return
		case html.StartTagToken, html.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			if string(name) == "title" && !seenTitle {
				seenTitle = true
				if z.Next() == html.TextToken {
					title = strings.Join(strings.Fields(string(z.Text())), " ")
				}
				continue
			}
			if !hasAttr {
				continue
			}
			tag := string(name)
			if tag != "meta" && tag != "script" && tag != "link" {
				continue
			}
			attrs := map[string]string{}
			for {
				k, v, more := z.TagAttr()
				attrs[strings.ToLower(string(k))] = string(v)
				if !more {
					break
				}
			}
			switch tag {
			case "meta":
				key := attrs["name"]
				if key == "" {
					key = attrs["property"]
				}
				if key == "" {
					key = attrs["http-equiv"]
				}
				if key != "" {
					k := strings.ToLower(key)
					meta[k] = append(meta[k], attrs["content"])
				}
			case "script":
				if src := attrs["src"]; src != "" {
					scripts = append(scripts, src)
				}
			case "link":
				if href := attrs["href"]; href != "" && strings.Contains(" stylesheet preload modulepreload ", " "+strings.ToLower(attrs["rel"])+" ") {
					links = append(links, href)
				}
			}
		}
	}
}

func facts(m *Message) *pageFacts {
	f := &pageFacts{headers: map[string][]string{}, url: m.URL.String()}
	for k, v := range m.RespHeader {
		f.headers[strings.ToLower(k)] = v
	}
	f.cookies = cookieNames(m.RespHeader, m.ReqHeader)
	switch {
	case m.IsHTML():
		f.html = clip(m.RespBody)
		f.meta, f.scripts, f.links, f.title = extractHTML(f.html)
	case m.IsJS():
		f.js = clip(m.RespBody)
		f.scripts = []string{f.url}
	case m.MIME == "text/css":
		f.css = clip(m.RespBody)
	}
	return f
}

// Fingerprint returns the technologies a message shows, implied ones
// included.
func (db *TechDB) Fingerprint(m *Message) []Detection {
	f := facts(m)
	found := map[string]*Detection{}
	note := func(t *Tech, v, via string) {
		d := found[t.ID]
		if d == nil {
			found[t.ID] = &Detection{Tech: t, Version: v, Via: via}
			return
		}
		// A version fills a gap, or refines a shorter one ("11" -> "11.1.2").
		if v != "" && (d.Version == "" || strings.HasPrefix(v, d.Version+".")) {
			d.Version, d.Via = v, via
		}
	}
	for _, pass := range []bool{false, true} {
		for _, t := range db.Techs {
			for i := range t.Rules {
				r := &t.Rules[i]
				if r.VersionOnly != pass {
					continue
				}
				if pass && found[t.ID] == nil {
					continue
				}
				switch r.In {
				case "header":
					for _, v := range f.headers[r.Key] {
						if ok, ver := applyRule(r, v); ok {
							note(t, ver, r.Key+": "+Truncate(v, 80))
						}
					}
				case "cookie":
					for name, val := range f.cookies {
						if !r.key.MatchString(name) {
							continue
						}
						if ok, ver := applyRule(r, val); ok {
							note(t, ver, "cookie "+name)
						}
					}
				case "meta":
					for _, v := range f.meta[r.Key] {
						if ok, ver := applyRule(r, v); ok {
							note(t, ver, "meta "+r.Key+"="+Truncate(v, 80))
						}
					}
				case "script":
					for _, s := range f.scripts {
						if ok, ver := applyRule(r, s); ok {
							note(t, ver, "script "+Truncate(s, 120))
						}
					}
				case "url":
					if ok, ver := applyRule(r, f.url); ok {
						note(t, ver, "URL")
					}
				case "title":
					if f.title == "" {
						continue
					}
					if ok, ver := applyRule(r, f.title); ok {
						note(t, ver, "title: "+Truncate(f.title, 80))
					}
				case "html", "js", "css":
					text := map[string]string{"html": f.html, "js": f.js, "css": f.css}[r.In]
					if text == "" {
						continue
					}
					if len(r.lits) > 0 && usePrefilter && !f.contains(r.In, text, r.lits) {
						continue
					}
					if ok, ver := applyRule(r, text); ok {
						via := r.In + " body"
						if loc := r.match.FindStringIndex(text); loc != nil {
							via = r.In + ": " + Truncate(text[loc[0]:loc[1]], 80)
						}
						note(t, ver, via)
					}
				}
			}
		}
	}
	// Libraries loaded from a public CDN, with the version in the URL.
	for _, u := range append(append([]string{}, f.scripts...), f.links...) {
		if t, v := db.fromCDN(u); t != nil {
			note(t, v, "CDN "+Truncate(u, 120))
		}
	}
	// Implications, transitively.
	for changed := true; changed; {
		changed = false
		for _, d := range found {
			for _, id := range d.Tech.Implies {
				if found[id] == nil {
					found[id] = &Detection{Tech: db.byID[id], Via: "implied by " + d.Tech.Name, Implied: true}
					changed = true
				}
			}
		}
	}
	out := make([]Detection, 0, len(found))
	for _, d := range found {
		out = append(out, *d)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tech.ID < out[j].Tech.ID })
	return out
}

// CPEWithVersion fills the version into a cpe:2.3 prefix.
func CPEWithVersion(prefix, version string) string {
	v := strings.NewReplacer(":", `\:`, "*", `\*`).Replace(version)
	if v == "" {
		v = "*"
	}
	return prefix + ":" + v + ":*:*:*:*:*:*:*"
}

// TechDetector reports technologies as informational findings.
type TechDetector struct{ DB *TechDB }

func (d *TechDetector) Name() string { return "tech" }

func (d *TechDetector) Inspect(_ context.Context, m *Message, emit Emit) {
	for _, det := range d.DB.Fingerprint(m) {
		t := det.Tech
		name := t.Name
		if det.Version != "" {
			name += " " + det.Version
		}
		f := Base(d.Name(), m, t.ID+"@"+det.Version)
		f.Name = "Technology Detected: " + t.Name
		f.Risk = Info
		if det.Implied {
			f.Confidence = ConfLow
		}
		f.Evidence = det.Via
		f.Description = fmt.Sprintf("%s (%s) is in use on this site.", name, t.Category)
		var cpes []string
		for _, c := range t.CPE {
			cpes = append(cpes, CPEWithVersion(c, det.Version))
		}
		var other []string
		if len(cpes) > 0 {
			other = append(other, "CPE: "+strings.Join(cpes, ", "))
		}
		if t.Website != "" {
			other = append(other, "Website: "+t.Website)
		}
		other = append(other, "Detected by: "+det.Via)
		if b := Bases[t.Basis]; b != "" {
			other = append(other, "Fingerprint: "+b)
		}
		f.OtherInfo = strings.Join(other, "\n")
		f.Data = map[string]any{"tech": t.ID, "name": t.Name, "category": t.Category, "version": det.Version,
			"cpe": cpes, "npm": t.NPM, "eol": t.EOL, "implied": det.Implied, "basis": t.Basis}
		emit(f)
	}
}

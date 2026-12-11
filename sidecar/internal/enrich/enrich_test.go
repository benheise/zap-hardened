package enrich

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/benheise/zap-hardened/sidecar/internal/detect"
)

const kevJSON = `{"catalogVersion":"2026.12.11","count":2,"vulnerabilities":[
 {"cveID":"CVE-2020-11023","vendorProject":"JQuery","product":"JQuery","vulnerabilityName":"JQuery Cross-Site Scripting (XSS) Vulnerability","dateAdded":"2025-01-23","dueDate":"2025-02-13","knownRansomwareCampaignUse":"Unknown","requiredAction":"Apply mitigations per vendor instructions."},
 {"cveID":"CVE-2021-44228","vendorProject":"Apache","product":"Log4j2","vulnerabilityName":"Log4Shell","dateAdded":"2021-12-10","dueDate":"2021-12-24","knownRansomwareCampaignUse":"Known","requiredAction":"Patch."}]}`

func epssGz() []byte {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	io.WriteString(w, "#model_version:v2026.06.15,score_date:2026-12-11T12:00:20Z\ncve,epss,percentile\nCVE-2020-11023,0.31,0.98\nCVE-2019-11358,0.02,0.80\nCVE-2024-0001,0.5,0.99\n")
	w.Close()
	return b.Bytes()
}

const nvdJSON = `{"vulnerabilities":[
 {"cve":{"id":"CVE-2020-11023","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"XSS in htmlPrefilter"}],
   "metrics":{"cvssMetricV31":[{"type":"Secondary","cvssData":{"baseScore":6.9,"baseSeverity":"MEDIUM"}},{"type":"Primary","cvssData":{"baseScore":6.1,"baseSeverity":"MEDIUM"}}]}}},
 {"cve":{"id":"CVE-2019-11358","vulnStatus":"Modified","descriptions":[{"lang":"en","value":"Prototype pollution"}],
   "metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":6.1,"baseSeverity":"MEDIUM"}}]}}},
 {"cve":{"id":"CVE-2000-0001","vulnStatus":"Rejected","descriptions":[],"metrics":{}}}]}`

const eolJSON = `{"result":{"name":"jquery","releases":[
 {"name":"3","isEol":false,"eolFrom":null,"latest":{"name":"3.8.0"}},
 {"name":"1","isEol":true,"eolFrom":"2016-06-09","latest":{"name":"1.12.4"}}]}}`

const osvJSON = `{"vulns":[{"id":"GHSA-p6mc-m468-83gw","aliases":["CVE-2020-8203"],"summary":"Prototype Pollution in lodash","database_specific":{"severity":"HIGH"}},
 {"id":"GHSA-xxxx","aliases":[],"summary":"withdrawn one","withdrawn":"2024-01-01T00:00:00Z"}]}`

type fake struct {
	srv   *httptest.Server
	calls atomic.Int32
	nvdQ  atomic.Value
}

func newFake(t *testing.T) *fake {
	f := &fake{}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		switch {
		case r.URL.Path == "/kev":
			io.WriteString(w, kevJSON)
		case r.URL.Path == "/epss":
			w.Write(epssGz())
		case r.URL.Path == "/nvd":
			f.nvdQ.Store(r.URL.RawQuery)
			io.WriteString(w, nvdJSON)
		case r.URL.Path == "/osv":
			var q struct {
				Package struct{ Name, Ecosystem string }
				Version string
			}
			json.NewDecoder(r.Body).Decode(&q)
			if q.Package.Name != "lodash" || q.Package.Ecosystem != "npm" || q.Version != "4.17.15" {
				http.Error(w, "bad query", 400)
				return
			}
			io.WriteString(w, osvJSON)
		case r.URL.Path == "/eol/jquery":
			io.WriteString(w, eolJSON)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fake) enricher(t *testing.T, dir string, online bool) *Enricher {
	u := f.srv.URL
	return New(Config{Dir: dir, Online: online, NVDKey: "k",
		Endpoints: Endpoints{KEV: u + "/kev", EPSS: u + "/epss", OSV: u + "/osv", NVD: u + "/nvd", EOL: u + "/eol/"}})
}

func techFinding(name, version string, cpe []string, npm, eol string) detect.Finding {
	return detect.Finding{Detector: "tech", MessageID: 3, URL: "https://s.test/", Host: "https://s.test:443", Key: name + "@" + version,
		Name: "Technology Detected: " + name,
		Data: map[string]any{"name": name, "version": version, "cpe": cpe, "npm": npm, "eol": eol, "implied": false}}
}

func TestFeedsAndComponent(t *testing.T) {
	f := newFake(t)
	dir := t.TempDir()
	e := f.enricher(t, dir, true)
	if err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if k, ok := e.KEVEntry("cve-2020-11023"); !ok || k.DateAdded != "2025-01-23" {
		t.Fatalf("KEV: %+v", k)
	}
	if s, ok := e.EPSSScore("CVE-2020-11023"); !ok || s.Score != 0.31 {
		t.Fatalf("EPSS: %+v", s)
	}

	got := map[string]detect.Finding{}
	emit := func(x detect.Finding) { got[x.Name] = x }
	err := e.Component(context.Background(), techFinding("jQuery", "1.8.1", []string{"cpe:2.3:a:jquery:jquery:1.8.1:*:*:*:*:*:*:*"}, "", "jquery"), emit)
	if err != nil {
		t.Fatal(err)
	}
	if q, _ := f.nvdQ.Load().(string); !strings.Contains(q, "cpeName=cpe%3A2.3%3Aa%3Ajquery%3Ajquery%3A1.8.1") || !strings.Contains(q, "isVulnerable") {
		t.Errorf("NVD query: %s", q)
	}
	kev, ok := got["Known Exploited Vulnerability (CISA KEV)"]
	if !ok || kev.Risk != detect.High || kev.Evidence != "CVE-2020-11023" || kev.MessageID != 3 {
		t.Errorf("KEV finding: %+v", kev)
	}
	vc, ok := got["Vulnerable Component: jQuery"]
	if !ok || vc.Risk != detect.High { // EPSS 0.31 >= 0.10
		t.Errorf("vulnerable component: %+v", vc)
	}
	if strings.Contains(vc.OtherInfo, "CVE-2000-0001") || !strings.HasPrefix(vc.OtherInfo, "CVE-2020-11023") {
		t.Errorf("rejected CVE kept, or KEV not first: %s", vc.OtherInfo)
	}
	if eol, ok := got["End-of-Life Software: jQuery"]; !ok || eol.Risk != detect.Medium || !strings.Contains(eol.Description, "2016-06-09") {
		t.Errorf("EOL: %+v", eol)
	}

	// Cached: no more requests, and works offline from the cache.
	before := f.calls.Load()
	off := f.enricher(t, dir, false)
	if err := off.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got = map[string]detect.Finding{}
	if err := off.Component(context.Background(), techFinding("jQuery", "1.8.1", []string{"cpe:2.3:a:jquery:jquery:1.8.1:*:*:*:*:*:*:*"}, "", "jquery"), emit); err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || f.calls.Load() != before {
		t.Errorf("offline from cache: %d findings, %d new calls", len(got), f.calls.Load()-before)
	}
	// Offline and not cached.
	err = off.Component(context.Background(), techFinding("nginx", "1.18.0", []string{"cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"}, "", ""), emit)
	if err == nil || !strings.Contains(err.Error(), "offline") {
		t.Errorf("offline uncached: %v", err)
	}
}

func TestNPMAndSupportedCycle(t *testing.T) {
	f := newFake(t)
	e := f.enricher(t, t.TempDir(), true)
	if err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[string]detect.Finding{}
	if err := e.Component(context.Background(), techFinding("Lodash", "4.17.15", nil, "lodash", ""), func(x detect.Finding) { got[x.Name] = x }); err != nil {
		t.Fatal(err)
	}
	vc, ok := got["Vulnerable Component: Lodash"]
	if !ok || len(vc.Data["vulns"].([]string)) != 1 || vc.Risk != detect.Medium {
		t.Errorf("%+v", got)
	}
	st, err := e.EOL(context.Background(), "jquery", "3.7.1")
	if err != nil || st == nil || st.EOL || st.Cycle != "3" {
		t.Errorf("3.7.1: %+v %v", st, err)
	}
	st, err = e.EOL(context.Background(), "jquery", "10.0")
	if err != nil || st != nil {
		t.Errorf("unknown cycle: %+v %v", st, err)
	}
	// No version: nothing to look up.
	n := f.calls.Load()
	e.Component(context.Background(), techFinding("jQuery", "", []string{"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*"}, "", "jquery"), func(detect.Finding) { t.Error("finding without a version") })
	if f.calls.Load() != n {
		t.Error("looked up a versionless component")
	}
}

func TestZAPAlert(t *testing.T) {
	f := newFake(t)
	e := f.enricher(t, t.TempDir(), true)
	if err := e.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	var got []detect.Finding
	emit := func(x detect.Finding) { got = append(got, x) }
	e.Alert(ZAPAlert{PluginID: "10003", Name: "Vulnerable JS Library", MessageID: 9, Evidence: "jquery-1.8.1.min.js",
		Text: "The identified library jquery, version 1.8.1 is vulnerable. CVE-2019-11358 cve-2020-11023"}, emit)
	if len(got) != 1 || got[0].Name != "Known Exploited Vulnerability (CISA KEV)" || got[0].MessageID != 9 {
		t.Fatalf("%+v", got)
	}
	got = nil
	e.Alert(ZAPAlert{PluginID: "10003", Name: "X", Text: "CVE-2024-0001"}, emit)
	if len(got) != 1 || got[0].Name != "High Exploit Probability (EPSS)" {
		t.Fatalf("%+v", got)
	}
	got = nil
	e.Alert(ZAPAlert{PluginID: "1", Name: "Y", Text: "CVE-2019-11358 only"}, emit)
	e.Alert(ZAPAlert{PluginID: "1", Name: "Z", Text: "no cves"}, emit)
	if len(got) != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestNVDSpacing(t *testing.T) {
	e := New(Config{NVDKey: "k"})
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := e.nvdWait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 1300*time.Millisecond {
		t.Errorf("3 keyed requests in %v", el)
	}
}

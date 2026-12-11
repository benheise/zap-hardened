package detect

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func loadDB(t *testing.T) *TechDB {
	t.Helper()
	db, err := LoadTechDB("../../fingerprints/technologies.json")
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func msg(t *testing.T, rawURL, mime string, hdr map[string]string, body string) *Message {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatal(err)
	}
	h := http.Header{}
	for k, v := range hdr {
		for _, part := range strings.Split(v, "\n") {
			h.Add(k, part)
		}
	}
	return &Message{ID: 7, Method: "GET", URL: u, ReqHeader: http.Header{}, Status: 200, RespHeader: h, RespBody: []byte(body), MIME: mime}
}

func found(dets []Detection) map[string]string {
	out := map[string]string{}
	for _, d := range dets {
		out[d.Tech.ID] = d.Version
	}
	return out
}

func TestTechDBLoads(t *testing.T) {
	db := loadDB(t)
	if len(db.Techs) < 150 {
		t.Fatalf("only %d technologies", len(db.Techs))
	}
	if !strings.Contains(db.Meta["provenance"], "Not derived from Wappalyzer") {
		t.Error("provenance note missing")
	}
}

func TestTechFingerprints(t *testing.T) {
	db := loadDB(t)
	cases := []struct {
		name string
		m    *Message
		want map[string]string // id -> version ("" = any)
		not  []string
	}{
		{"nginx and PHP from headers",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "nginx/1.18.0", "X-Powered-By": "PHP/7.4.3"}, "<html></html>"),
			map[string]string{"nginx": "1.18.0", "php": "7.4.3"}, []string{"apache-httpd"}},
		{"Apache with OpenSSL, not Tomcat's connector",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "Apache/2.4.49 (Unix) OpenSSL/1.1.1k"}, ""),
			map[string]string{"apache-httpd": "2.4.49", "openssl": "1.1.1k"}, []string{"tomcat"}},
		{"Apache-Coyote is Tomcat",
			msg(t, "https://a.example/", "text/html", map[string]string{"Server": "Apache-Coyote/1.1"}, ""),
			map[string]string{"tomcat": "", "java": ""}, []string{"apache-httpd"}},
		{"WordPress page with jQuery and Bootstrap from a CDN",
			msg(t, "https://blog.example/", "text/html", nil, `<html><head><meta name="generator" content="WordPress 6.4.2">
<script src="/wp-includes/js/jquery/jquery-3.7.1.min.js"></script>
<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.2/dist/js/bootstrap.bundle.min.js"></script></head></html>`),
			map[string]string{"wordpress": "6.4.2", "php": "", "jquery": "3.7.1", "bootstrap": "5.3.2", "jsdelivr": ""}, nil},
		{"Next.js",
			msg(t, "https://app.example/", "text/html", map[string]string{"X-Powered-By": "Next.js"}, `<script id="__NEXT_DATA__" type="application/json">{}</script>`),
			map[string]string{"nextjs": "", "react": ""}, nil},
		{"Angular version attribute",
			msg(t, "https://app.example/", "text/html", nil, `<app-root ng-version="17.3.1"></app-root>`),
			map[string]string{"angular": "17.3.1"}, []string{"angularjs"}},
		{"jQuery banner in a JS response",
			msg(t, "https://a.example/static/app.js", "application/javascript", nil, "/*! jQuery v1.8.1 jquery.com | jquery.org/license */"),
			map[string]string{"jquery": "1.8.1"}, nil},
		{"Lodash version needs the banner",
			msg(t, "https://a.example/vendor.js", "application/javascript", nil, "/** @license Lodash <https://lodash.com/> */\nvar VERSION = '4.17.15';"),
			map[string]string{"lodash": "4.17.15"}, nil},
		{"a VERSION constant alone is not Lodash",
			msg(t, "https://a.example/other.js", "application/javascript", nil, "var VERSION = '4.17.15';"),
			map[string]string{}, []string{"lodash"}},
		{"Jenkins and Kibana versions from headers",
			msg(t, "https://ci.example/", "text/html", map[string]string{"X-Jenkins": "2.401.3", "kbn-version": "8.11.1"}, ""),
			map[string]string{"jenkins": "2.401.3", "kibana": "8.11.1", "java": ""}, nil},
		{"Cloudflare, BIG-IP and Citrix from cookies and headers",
			msg(t, "https://www.example/", "text/html", map[string]string{"CF-RAY": "7f00-IAD", "Set-Cookie": "BIGipServerpool_web=1677787402.20480.0000; path=/\nNSC_vs_web=ffffffff09; path=/"}, ""),
			map[string]string{"cloudflare": "", "f5-bigip": "", "citrix-adc": ""}, nil},
		{"Ivanti Connect Secure path",
			msg(t, "https://vpn.example/dana-na/auth/url_default/welcome.cgi", "text/html", nil, ""),
			map[string]string{"ivanti-connect-secure": ""}, nil},
		{"Django CSRF field",
			msg(t, "https://a.example/login", "text/html", nil, `<form><input type="hidden" name="csrfmiddlewaretoken" value="x"></form>`),
			map[string]string{"django": "", "python": ""}, nil},
		{"Bootstrap CSS banner",
			msg(t, "https://a.example/css/bootstrap.min.css", "text/css", nil, "/*!\n * Bootstrap v4.6.2 (https://getbootstrap.com/)\n */"),
			map[string]string{"bootstrap": "4.6.2"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := found(db.Fingerprint(tc.m))
			for id, v := range tc.want {
				gv, ok := got[id]
				if !ok {
					t.Errorf("missing %s (got %v)", id, got)
					continue
				}
				if v != "" && gv != v {
					t.Errorf("%s version %q, want %q", id, gv, v)
				}
			}
			for _, id := range tc.not {
				if _, ok := got[id]; ok {
					t.Errorf("unexpected %s", id)
				}
			}
		})
	}
}

func TestTechDetectorFinding(t *testing.T) {
	db := loadDB(t)
	var fs []Finding
	(&TechDetector{DB: db}).Inspect(context.Background(),
		msg(t, "https://a.example/", "text/html", map[string]string{"Server": "nginx/1.18.0"}, ""), func(f Finding) { fs = append(fs, f) })
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	f := fs[0]
	if f.Name != "Technology Detected: nginx" || !strings.Contains(f.OtherInfo, "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*") || f.Key != "nginx@1.18.0" {
		t.Errorf("unexpected finding: %+v", f)
	}
}

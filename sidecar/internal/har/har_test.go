package har

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func entry(t *testing.T, js string) *Entry {
	t.Helper()
	var e Entry
	if err := json.Unmarshal([]byte(js), &e); err != nil {
		t.Fatal(err)
	}
	return &e
}

func TestBase64BodyCut(t *testing.T) {
	body := bytes.Repeat([]byte("0123456789"), 1000) // 10,000 bytes
	enc := base64.StdEncoding.EncodeToString(body)
	e := entry(t, `{"startedDateTime":"2026-12-11T21:04:23.276+00:00",
	  "request":{"method":"GET","url":"https://s.test/a.js","headers":[{"name":"Cookie","value":"a=1"}]},
	  "response":{"status":200,"headers":[{"name":"Content-Type","value":"application/javascript; charset=utf-8"}],
	    "content":{"mimeType":"","text":"`+enc+`","encoding":"base64"}},
	  "_zapMessageId":"42","_zapMessageType":"1"}`)
	for _, max := range []int{10000, 4096, 4097, 4098, 1} {
		m, err := e.Message(max)
		if err != nil {
			t.Fatalf("max %d: %v", max, err)
		}
		want := body[:min(max, len(body))]
		if !bytes.Equal(m.RespBody, want) {
			t.Fatalf("max %d: got %d bytes", max, len(m.RespBody))
		}
	}
	m, _ := e.Message(1 << 20)
	if id, typ := e.ZAP(); id != 42 || typ != 1 || m.ID != 42 {
		t.Errorf("ZAP id/type: %d %d %d", id, typ, m.ID)
	}
	if m.MIME != "application/javascript" || !m.IsJS() {
		t.Errorf("MIME %q", m.MIME)
	}
	if m.ReqHeader.Get("Cookie") != "a=1" || m.Time.IsZero() || m.Host() != "https://s.test:443" {
		t.Errorf("%+v", m)
	}
}

func TestPlainBodyAndBrowserHAR(t *testing.T) {
	// A browser export: no ZAP fields, text body, numeric fields only.
	e := entry(t, `{"startedDateTime":"2026-12-11T21:04:23Z","request":{"method":"POST","url":"http://s.test/x?a=1","headers":[],
	  "postData":{"mimeType":"application/json","text":"{\"a\":1}"}},
	  "response":{"status":404,"headers":[],"content":{"mimeType":"text/html","text":"<p>nope</p>"}}}`)
	m, err := e.Message(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	if id, typ := e.ZAP(); id != 0 || typ != -1 {
		t.Errorf("ZAP fields: %d %d", id, typ)
	}
	if string(m.RespBody) != "<p>nope</p>" || string(m.ReqBody) != `{"a":1}` || m.Status != 404 || !m.IsHTML() {
		t.Errorf("%+v", m)
	}
	bad := entry(t, `{"request":{"url":"http://s.test/"},"response":{"status":200,"content":{"text":"!!!!","encoding":"base64"}}}`)
	if _, err := bad.Message(100); err == nil || !strings.Contains(err.Error(), "body") {
		t.Errorf("corrupt base64: %v", err)
	}
}

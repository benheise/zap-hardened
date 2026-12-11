package zapapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"context"
)

// fakeZAP serves a few API paths over TLS with a certificate for "zap"
// from a test CA, as zap-hardened does.
func fakeZAP(t *testing.T, name string) (*httptest.Server, []byte, *atomic.Value, *atomic.Value) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, _ := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)

	wantKey := &atomic.Value{}
	wantKey.Store("k1")
	lastForm := &atomic.Value{}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "zap" || r.Header.Get("X-ZAP-API-Key") != wantKey.Load().(string) {
			http.Error(w, `{"code":"bad_api_key","message":"Bad API Key"}`, http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/JSON/core/view/version/":
			io.WriteString(w, `{"version":"2.17.1"}`)
		case "/OTHER/core/other/messageHar/":
			if r.URL.Query().Get("id") == "1" {
				io.WriteString(w, `{"log":{"entries":[{"request":{"method":"GET","url":"http://t/"},"response":{"status":200,"content":{"text":"aGk=","encoding":"base64"}},"_zapMessageId":"1","_zapMessageType":"1"}]}}`)
				return
			}
			io.WriteString(w, `{"code":"does_not_exist","message":"Does Not Exist"}`)
		case "/JSON/alert/action/addAlert/":
			r.ParseForm()
			lastForm.Store(r.PostForm.Encode())
			io.WriteString(w, `{"addAlert":"77"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), wantKey, lastForm
}

func TestClient(t *testing.T) {
	srv, caPEM, wantKey, lastForm := fakeZAP(t, "zap")
	dir := t.TempDir()
	keyFile, caFile := filepath.Join(dir, "api-key"), filepath.Join(dir, "ca.crt")
	os.WriteFile(keyFile, []byte("k1\n"), 0o600)
	os.WriteFile(caFile, caPEM, 0o644)
	c := New(strings.TrimPrefix(srv.URL, "https://"), keyFile, caFile, 1<<20)
	ctx := context.Background()

	if v, err := c.Version(ctx); err != nil || v != "2.17.1" {
		t.Fatalf("Version: %q %v", v, err)
	}
	e, err := c.MessageHAR(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	if id, typ := e.ZAP(); id != 1 || typ != 1 {
		t.Errorf("entry %d %d", id, typ)
	}
	if _, err := c.MessageHAR(ctx, 2); !errors.Is(err, ErrNotExist) {
		t.Errorf("missing message: %v", err)
	}
	id, err := c.AddAlert(ctx, NewAlert{MessageID: 1, Name: "Sidecar: X & Y", Risk: 3, Confidence: 2, OtherInfo: "a\nb", CWE: 798})
	if err != nil || id != "77" {
		t.Fatalf("AddAlert: %q %v", id, err)
	}
	if f := lastForm.Load().(string); !strings.Contains(f, "name=Sidecar%3A+X+%26+Y") || !strings.Contains(f, "otherInfo=a%0Ab") || !strings.Contains(f, "riskId=3") {
		t.Errorf("form: %s", f)
	}

	// The launcher regenerated the key: the next call reloads it.
	wantKey.Store("k2")
	os.WriteFile(keyFile, []byte("k2\n"), 0o600)
	if _, err := c.Version(ctx); err != nil {
		t.Errorf("after key change: %v", err)
	}
	// A key that is simply wrong fails.
	wantKey.Store("k3")
	if _, err := c.Version(ctx); err == nil {
		t.Error("wrong key accepted")
	}
}

func TestClientChecksCertificate(t *testing.T) {
	// A server whose certificate is for another name must be refused.
	srv, caPEM, _, _ := fakeZAP(t, "not-zap")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "k"), []byte("k1"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca"), caPEM, 0o644)
	c := New(strings.TrimPrefix(srv.URL, "https://"), filepath.Join(dir, "k"), filepath.Join(dir, "ca"), 1<<20)
	if _, err := c.Version(context.Background()); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("wrong-name certificate: %v", err)
	}
	// And one signed by a CA other than the shared one.
	_, otherCA, _, _ := fakeZAP(t, "zap")
	os.WriteFile(filepath.Join(dir, "ca"), otherCA, 0o644)
	c = New(strings.TrimPrefix(srv.URL, "https://"), filepath.Join(dir, "k"), filepath.Join(dir, "ca"), 1<<20)
	if _, err := c.Version(context.Background()); err == nil {
		t.Error("certificate from another CA accepted")
	}
}

func TestTooLarge(t *testing.T) {
	srv, caPEM, _, _ := fakeZAP(t, "zap")
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "k"), []byte("k1"), 0o600)
	os.WriteFile(filepath.Join(dir, "ca"), caPEM, 0o644)
	c := New(strings.TrimPrefix(srv.URL, "https://"), filepath.Join(dir, "k"), filepath.Join(dir, "ca"), 10)
	if _, err := c.MessageHAR(context.Background(), 1); !errors.Is(err, ErrTooLarge) {
		t.Errorf("got %v", err)
	}
}

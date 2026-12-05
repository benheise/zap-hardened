// Test target for ci/smoke-test.sh. HTTP on 8080, HTTPS (self-signed, HTTP/2
// capable) on 8443 and 9443. Responses trip well-known passive scan rules:
// missing security headers, a cookie without HttpOnly/Secure/SameSite, Server
// and X-Powered-By version leaks, a private IP, a suspicious comment and an
// old jQuery (Retire.js).
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"log"
	"math/big"
	"net/http"
	"time"
)

const page = `<html><head><title>smoke target</title>
<script src="/js/jquery-1.8.1.min.js"></script></head>
<body><form action="/login" method="post"><input type="password" name="p"></form>
<!-- TODO: remove debug account before release -->10.0.0.12</body></html>`

func handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Apache/2.2.15 (CentOS)")
	w.Header().Set("X-Powered-By", "PHP/5.3.3")
	w.Header().Set("X-Proto", r.Proto)
	http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: "abc123", Path: "/"})
	if r.URL.Path == "/js/jquery-1.8.1.min.js" {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("/*! jQuery v1.8.1 jquery.com | jquery.org/license */\nvar a=1;"))
		return
	}
	w.Header().Set("Content-Type", "text/html")
	_, _ = w.Write([]byte(page))
}

func main() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		log.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "target"},
		DNSNames: []string{"target"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", handler)
	for _, addr := range []string{":8443", ":9443"} {
		srv := &http.Server{Addr: addr, Handler: mux, TLSConfig: cfg, ReadHeaderTimeout: 10 * time.Second}
		go func() { log.Fatal(srv.ListenAndServeTLS("", "")) }()
	}
	srv := &http.Server{Addr: ":8080", Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	log.Fatal(srv.ListenAndServe())
}

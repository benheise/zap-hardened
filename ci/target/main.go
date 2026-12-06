// Test target for ci/smoke-test.sh. HTTP on 8080, HTTPS (self-signed, HTTP/2
// capable) on 8443 and 9443. Responses trip well-known passive scan rules:
// missing security headers, a cookie without HttpOnly/Secure/SameSite, Server
// and X-Powered-By version leaks, a private IP, a suspicious comment, an old
// jQuery (Retire.js), technology fingerprints (Technology Detection), a JPEG
// with GPS coordinates in its Exif data (Image Location and Privacy Scanner)
// and an error page that names a server path (Full Path Disclosure). The page
// also carries a long base64 string and the requests come without Fetch
// Metadata headers, which the two rules disabled by default would flag.
package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"image"
	"image/color"
	"image/jpeg"
	"log"
	"math/big"
	"net/http"
	"time"
)

const page = `<html><head><title>smoke target</title>
<meta name="generator" content="WordPress 6.4.2">
<link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css">
<script src="/js/jquery-1.8.1.min.js"></script></head>
<body><form action="/login" method="post"><input type="password" name="p">
<input type="hidden" name="state" value="U29tZSBsb25nIGJhc2U2NCBzdHJpbmcgZm9yIHRlc3RpbmcgcHVycG9zZXM="></form>
<img src="/img/photo.jpg">
<!-- TODO: remove debug account before release -->10.0.0.12</body></html>`

const errorPage = `<html><body><b>Warning</b>: include(/var/www/html/includes/config.php):
failed to open stream: No such file or directory in /var/www/html/index.php on line 12</body></html>`

// photo is a small JPEG with an Exif GPS block (40°41'21"N 74°2'40"W, a
// public landmark), built at start so the repository holds no binary file.
var photo = gpsJPEG()

func gpsJPEG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	for i := range img.Pix {
		img.Pix[i] = 0x80
	}
	img.Set(0, 0, color.Black)
	var enc bytes.Buffer
	if err := jpeg.Encode(&enc, img, nil); err != nil {
		log.Fatal(err)
	}
	// TIFF, little endian: IFD0 holds one entry pointing at the GPS IFD.
	le := binary.LittleEndian
	t := make([]byte, 128)
	copy(t, "II")
	le.PutUint16(t[2:], 42)
	le.PutUint32(t[4:], 8)
	entry := func(off int, tag, typ uint16, count, value uint32) {
		le.PutUint16(t[off:], tag)
		le.PutUint16(t[off+2:], typ)
		le.PutUint32(t[off+4:], count)
		le.PutUint32(t[off+8:], value)
	}
	le.PutUint16(t[8:], 1)
	entry(10, 0x8825, 4, 1, 26) // GPSInfo IFD at offset 26
	// GPS IFD at 26: four entries, then next-IFD 0, then the rationals at 80.
	le.PutUint16(t[26:], 4)
	entry(28, 0x0001, 2, 2, uint32('N')) // GPSLatitudeRef "N"
	entry(40, 0x0002, 5, 3, 80)          // GPSLatitude
	entry(52, 0x0003, 2, 2, uint32('W')) // GPSLongitudeRef "W"
	entry(64, 0x0004, 5, 3, 104)         // GPSLongitude
	for i, v := range []uint32{40, 41, 21, 74, 2, 40} {
		le.PutUint32(t[80+8*i:], v)
		le.PutUint32(t[84+8*i:], 1)
	}
	app1 := append([]byte("Exif\x00\x00"), t...)
	seg := []byte{0xFF, 0xE1, 0, 0}
	binary.BigEndian.PutUint16(seg[2:], uint16(len(app1)+2))
	out := append([]byte{}, enc.Bytes()[:2]...) // SOI
	out = append(out, seg...)
	out = append(out, app1...)
	return append(out, enc.Bytes()[2:]...)
}

func handler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Apache/2.2.15 (CentOS)")
	w.Header().Set("X-Powered-By", "PHP/5.3.3")
	w.Header().Set("X-Proto", r.Proto)
	http.SetCookie(w, &http.Cookie{Name: "SESSIONID", Value: "abc123", Path: "/"})
	switch r.URL.Path {
	case "/img/photo.jpg":
		w.Header().Set("Content-Type", "image/jpeg")
		_, _ = w.Write(photo)
		return
	case "/error":
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(errorPage))
		return
	}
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

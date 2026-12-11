// Package zapapi is a small client for the ZAP API as zap-hardened serves
// it: HTTPS only, the API key in a header, and a certificate for the name
// "zap" issued by ZAP's root CA, which the launcher shares in the share
// directory together with the key.
package zapapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/benheise/zap-hardened/sidecar/internal/har"
)

// ErrNotExist is ZAP's "does_not_exist" answer.
var ErrNotExist = errors.New("does not exist")

type Client struct {
	addr    string // host:port dialled for https://zap/
	keyFile string
	caFile  string
	maxResp int64

	mu   sync.Mutex
	key  string
	http *http.Client
}

// New makes a client that dials addr (e.g. "zap:8090") for the API.
func New(addr, keyFile, caFile string, maxResponse int64) *Client {
	return &Client{addr: addr, keyFile: keyFile, caFile: caFile, maxResp: maxResponse}
}

// load reads the key and CA from the share directory. They change when the
// launcher regenerates them, so a refused request reloads them.
func (c *Client) load() error {
	key, err := os.ReadFile(c.keyFile)
	if err != nil {
		return fmt.Errorf("API key: %w", err)
	}
	pem, err := os.ReadFile(c.caFile)
	if err != nil {
		return fmt.Errorf("ZAP root CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return fmt.Errorf("ZAP root CA: no certificate in %s", c.caFile)
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	tr := &http.Transport{
		// Never through a proxy: the request goes to ZAP itself.
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, c.addr)
		},
		TLSClientConfig:     &tls.Config{RootCAs: pool, ServerName: "zap", MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		ForceAttemptHTTP2:   false,
	}
	c.mu.Lock()
	if c.http != nil {
		c.http.CloseIdleConnections()
	}
	c.key = strings.TrimSpace(string(key))
	c.http = &http.Client{Transport: tr, Timeout: 120 * time.Second}
	c.mu.Unlock()
	return nil
}

func (c *Client) client() (*http.Client, string, error) {
	c.mu.Lock()
	h, k := c.http, c.key
	c.mu.Unlock()
	if h == nil {
		if err := c.load(); err != nil {
			return nil, "", err
		}
		return c.client()
	}
	return h, k, nil
}

func (c *Client) do(ctx context.Context, method, path string, form url.Values) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		h, key, err := c.client()
		if err != nil {
			return nil, err
		}
		var body io.Reader
		u := "https://zap" + path
		if method == http.MethodGet && len(form) > 0 {
			u += "?" + form.Encode()
		} else if len(form) > 0 {
			body = strings.NewReader(form.Encode())
		}
		req, err := http.NewRequestWithContext(ctx, method, u, body)
		if err != nil {
			return nil, err
		}
		req.Header.Set("X-ZAP-API-Key", key)
		if body != nil {
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		resp, err := h.Do(req)
		if err != nil {
			var uerr x509.UnknownAuthorityError
			if attempt == 0 && errors.As(err, &uerr) {
				if c.load() == nil {
					continue // the launcher made a new CA
				}
			}
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, c.maxResp+1))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > c.maxResp {
			return nil, ErrTooLarge
		}
		if (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden || bytes.Contains(b, []byte(`"bad_api_key"`))) && attempt == 0 {
			if c.load() == nil {
				continue // the key may have been regenerated
			}
		}
		if bytes.HasPrefix(b, []byte(`{"code":`)) {
			var e struct{ Code, Message string }
			json.Unmarshal(b, &e)
			if e.Code == "does_not_exist" {
				return nil, ErrNotExist
			}
			return nil, fmt.Errorf("ZAP API %s: %s (%s)", path, e.Code, e.Message)
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("ZAP API %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(b[:min(len(b), 200)])))
		}
		return b, nil
	}
}

// ErrTooLarge means the answer exceeded the configured maximum.
var ErrTooLarge = errors.New("response larger than SIDECAR_MAX_HAR_MB")

func (c *Client) view(ctx context.Context, path string, q url.Values, out any) error {
	b, err := c.do(ctx, http.MethodGet, path, q)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, out)
}

// Version returns ZAP's version.
func (c *Client) Version(ctx context.Context) (string, error) {
	var v struct{ Version string }
	return v.Version, c.view(ctx, "/JSON/core/view/version/", nil, &v)
}

// SessionLocation identifies the current session; it changes on rotation.
func (c *Client) SessionLocation(ctx context.Context) (string, error) {
	var v struct {
		Loc string `json:"sessionLocation"`
	}
	return v.Loc, c.view(ctx, "/JSON/core/view/sessionLocation/", nil, &v)
}

// LastVisibleID is the ID of the newest message in ZAP's history list
// (which leaves out some message types, so newer IDs can exist).
func (c *Client) LastVisibleID(ctx context.Context) (int, error) {
	var n struct {
		N string `json:"numberOfMessages"`
	}
	if err := c.view(ctx, "/JSON/core/view/numberOfMessages/", nil, &n); err != nil {
		return 0, err
	}
	count, _ := strconv.Atoi(n.N)
	if count == 0 {
		return 0, nil
	}
	var v struct {
		Messages []struct {
			ID string `json:"id"`
		} `json:"messages"`
	}
	// Only the ID is needed, but the view returns whole messages; asking for
	// one keeps it small.
	if err := c.view(ctx, "/JSON/core/view/messages/", url.Values{"start": {strconv.Itoa(count - 1)}, "count": {"1"}}, &v); err != nil {
		return 0, err
	}
	if len(v.Messages) == 0 {
		return 0, nil
	}
	return strconv.Atoi(v.Messages[0].ID)
}

// MessageHAR fetches one message as a HAR entry.
func (c *Client) MessageHAR(ctx context.Context, id int) (*har.Entry, error) {
	b, err := c.do(ctx, http.MethodGet, "/OTHER/core/other/messageHar/", url.Values{"id": {strconv.Itoa(id)}})
	if err != nil {
		return nil, err
	}
	var l har.Log
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	if len(l.Log.Entries) == 0 {
		return nil, ErrNotExist
	}
	return &l.Log.Entries[0], nil
}

// Alert is the part of a ZAP alert the sidecar reads.
type Alert struct {
	ID          string            `json:"id"`
	PluginID    string            `json:"pluginId"`
	Name        string            `json:"name"`
	URL         string            `json:"url"`
	Param       string            `json:"param"`
	Evidence    string            `json:"evidence"`
	MessageID   string            `json:"messageId"`
	Description string            `json:"description"`
	OtherInfo   string            `json:"other"`
	Reference   string            `json:"reference"`
	Tags        map[string]string `json:"tags"`
}

// Alerts lists alerts by position.
func (c *Client) Alerts(ctx context.Context, start, count int) ([]Alert, error) {
	var v struct {
		Alerts []Alert `json:"alerts"`
	}
	err := c.view(ctx, "/JSON/alert/view/alerts/", url.Values{"start": {strconv.Itoa(start)}, "count": {strconv.Itoa(count)}}, &v)
	return v.Alerts, err
}

// NewAlert is what AddAlert raises.
type NewAlert struct {
	MessageID                                                     int
	Name                                                          string
	Risk, Confidence                                              int
	Description, Param, OtherInfo, Solution, References, Evidence string
	CWE, WASC                                                     int
}

// AddAlert raises an alert on a message (ZAP gives it plugin ID -1).
func (c *Client) AddAlert(ctx context.Context, a NewAlert) (string, error) {
	f := url.Values{
		"messageId":    {strconv.Itoa(a.MessageID)},
		"name":         {a.Name},
		"riskId":       {strconv.Itoa(a.Risk)},
		"confidenceId": {strconv.Itoa(a.Confidence)},
		"description":  {a.Description},
		"param":        {a.Param},
		"attack":       {""},
		"otherInfo":    {a.OtherInfo},
		"solution":     {a.Solution},
		"references":   {a.References},
		"evidence":     {a.Evidence},
		"cweId":        {strconv.Itoa(a.CWE)},
		"wascId":       {strconv.Itoa(a.WASC)},
	}
	b, err := c.do(ctx, http.MethodPost, "/JSON/alert/action/addAlert/", f)
	if err != nil {
		return "", err
	}
	var v struct {
		ID string `json:"addAlert"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return "", err
	}
	return v.ID, nil
}

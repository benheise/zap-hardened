// Package har turns HAR entries (ZAP's messageHar output, or a HAR file
// exported from a browser) into the messages the detectors inspect.
package har

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/benheise/zap-hardened/sidecar/internal/detect"
)

type nv struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Entry is one HAR entry, with ZAP's extra fields.
type Entry struct {
	Started string `json:"startedDateTime"`
	Request struct {
		Method   string `json:"method"`
		URL      string `json:"url"`
		Headers  []nv   `json:"headers"`
		PostData *struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
		} `json:"postData"`
	} `json:"request"`
	Response struct {
		Status  int  `json:"status"`
		Headers []nv `json:"headers"`
		Content struct {
			Size     int64  `json:"size"`
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
	ZAPID   json.RawMessage `json:"_zapMessageId"`
	ZAPType json.RawMessage `json:"_zapMessageType"`
}

// Log is a HAR document.
type Log struct {
	Log struct {
		Entries []Entry `json:"entries"`
	} `json:"log"`
}

func rawInt(r json.RawMessage) int {
	s := strings.Trim(string(r), `"`)
	n, _ := strconv.Atoi(s)
	return n
}

// ZAPID returns ZAP's history ID and type for the entry (0, -1 if absent).
func (e *Entry) ZAP() (id, typ int) {
	if len(e.ZAPType) == 0 {
		return rawInt(e.ZAPID), -1
	}
	return rawInt(e.ZAPID), rawInt(e.ZAPType)
}

func headers(list []nv) http.Header {
	h := http.Header{}
	for _, x := range list {
		h.Add(x.Name, x.Value)
	}
	return h
}

// Message converts an entry. Response bodies longer than maxBody are cut
// (the detectors look at the start of a body only).
func (e *Entry) Message(maxBody int) (*detect.Message, error) {
	u, err := url.Parse(e.Request.URL)
	if err != nil {
		return nil, fmt.Errorf("url: %w", err)
	}
	m := &detect.Message{
		Method:     e.Request.Method,
		URL:        u,
		ReqHeader:  headers(e.Request.Headers),
		Status:     e.Response.Status,
		RespHeader: headers(e.Response.Headers),
	}
	m.ID, _ = e.ZAP()
	if t, err := time.Parse(time.RFC3339Nano, e.Started); err == nil {
		m.Time = t
	} else if t, err := time.Parse("2006-01-02T15:04:05.000-07:00", e.Started); err == nil {
		m.Time = t
	}
	if pd := e.Request.PostData; pd != nil {
		m.ReqBody = []byte(pd.Text)
	}
	c := e.Response.Content
	text := c.Text
	if strings.EqualFold(c.Encoding, "base64") {
		// Decode no more than needed: 4 base64 characters make 3 bytes.
		if limit := (maxBody/3 + 1) * 4; len(text) > limit {
			text = text[:limit]
		}
		b, err := base64.StdEncoding.DecodeString(text)
		if err != nil {
			// A cut in the middle of padding is fine; anything else isn't.
			if ce, ok := err.(base64.CorruptInputError); ok && int(ce) > 0 {
				b, _ = base64.StdEncoding.DecodeString(text[:int(ce)/4*4])
			} else {
				return nil, fmt.Errorf("body: %w", err)
			}
		}
		m.RespBody = b
	} else {
		m.RespBody = []byte(text)
	}
	if len(m.RespBody) > maxBody {
		m.RespBody = m.RespBody[:maxBody]
	}
	mt := c.MimeType
	if mt == "" {
		mt = m.RespHeader.Get("Content-Type")
	}
	if parsed, _, err := mime.ParseMediaType(mt); err == nil {
		m.MIME = strings.ToLower(parsed)
	} else {
		m.MIME = strings.ToLower(strings.TrimSpace(strings.Split(mt, ";")[0]))
	}
	return m, nil
}

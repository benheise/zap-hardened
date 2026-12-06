package main

// Session rotation: with ZAP_SESSION_ROTATE set, the session name carries
// the period (passive-2026-W49), the launcher switches ZAP to a new session
// when the period changes, and keeps only the newest ZAP_SESSION_KEEP
// sessions. Captured traffic therefore does not pile up for ever on the Pi.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

var rotations = map[string]bool{"off": true, "daily": true, "weekly": true, "monthly": true}

// periodStamp is the suffix for the period that contains t (UTC).
func periodStamp(rotate string, t time.Time) string {
	t = t.UTC()
	switch rotate {
	case "daily":
		return t.Format("2006-01-02")
	case "weekly":
		y, w := t.ISOWeek()
		return fmt.Sprintf("%04d-W%02d", y, w)
	case "monthly":
		return t.Format("2006-01")
	}
	return ""
}

// SessionName is the session to use at time t: the base name, plus the
// period when rotating. Empty means no named session.
func (c *Config) SessionName(t time.Time) string {
	if c.Session == "" || c.Rotate == "off" {
		return c.Session
	}
	return c.Session + "-" + periodStamp(c.Rotate, t)
}

var stampRe = `(?:\d{4}-\d{2}-\d{2}|\d{4}-W\d{2}|\d{4}-\d{2})`

// rotatedSessions lists the rotated sessions of base in dir, newest first
// (by the newest file of each session).
func rotatedSessions(dir, base string) ([]string, error) {
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(base) + `-` + stampRe + `\.session$`)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type sess struct {
		name string
		mod  time.Time
	}
	var list []sess
	for _, e := range entries {
		if e.IsDir() || !re.MatchString(e.Name()) {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".session")
		list = append(list, sess{name, newestFile(dir, name)})
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].mod.Equal(list[j].mod) {
			return list[i].mod.After(list[j].mod)
		}
		return list[i].name > list[j].name
	})
	out := make([]string, len(list))
	for i, s := range list {
		out[i] = s.name
	}
	return out, nil
}

func sessionFiles(dir, name string) []string {
	matches, _ := filepath.Glob(filepath.Join(dir, glob(name)+".session*"))
	var out []string
	prefix := name + ".session"
	for _, m := range matches {
		b := filepath.Base(m)
		if b == prefix || strings.HasPrefix(b, prefix+".") {
			out = append(out, m)
		}
	}
	return out
}

// glob escapes the characters filepath.Glob treats specially.
func glob(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `*`, `\*`, `?`, `\?`, `[`, `\[`)
	return r.Replace(s)
}

func newestFile(dir, name string) time.Time {
	var newest time.Time
	for _, f := range sessionFiles(dir, name) {
		if fi, err := os.Stat(f); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return newest
}

// PruneSessions deletes rotated sessions of base beyond the newest keep,
// never the current one. It returns the names it removed.
func PruneSessions(dir, base, current string, keep int) ([]string, error) {
	list, err := rotatedSessions(dir, base)
	if err != nil {
		return nil, err
	}
	kept := 0
	var removed []string
	for _, name := range list {
		if name == current || kept < keep-1 {
			if name != current {
				kept++
			}
			continue
		}
		for _, f := range sessionFiles(dir, name) {
			if err := os.RemoveAll(f); err != nil {
				return removed, fmt.Errorf("removing %s: %w", f, err)
			}
		}
		removed = append(removed, name)
	}
	return removed, nil
}

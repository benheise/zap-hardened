package main

import (
	"fmt"
	"strings"
)

// escapeProp escapes a value for a Java .properties file (ZAP's -configfile).
// Backslashes would otherwise be eaten as escapes, which breaks regexes.
func escapeProp(v string) string {
	var b strings.Builder
	for i, r := range v {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\f':
			b.WriteString(`\f`)
		case '=', ':', '#', '!':
			b.WriteRune('\\')
			b.WriteRune(r)
		case ' ':
			if i == 0 {
				b.WriteString(`\ `)
			} else {
				b.WriteRune(r)
			}
		default:
			if r < 0x20 || r > 0x7e {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}

// Properties renders the ZAP options the launcher controls. They go through
// a -configfile on tmpfs, not -config arguments, so the API key never shows
// up in the process list.
func (c *Config) Properties() string {
	var b strings.Builder
	set := func(k, v string) { fmt.Fprintf(&b, "%s=%s\n", k, escapeProp(v)) }
	b.WriteString("# Written by zap-launcher at start and deleted once ZAP is listening.\n")
	set("api.key", c.APIKey)
	set("api.disablekey", "false")
	set("api.nokeyforsafeops", "false")
	for i, e := range c.Allow {
		set(fmt.Sprintf("api.addrs.addr(%d).name", i), e.Name)
		set(fmt.Sprintf("api.addrs.addr(%d).regex", i), fmt.Sprint(e.Regex))
		set(fmt.Sprintf("api.addrs.addr(%d).enabled", i), "true")
	}
	for i, re := range c.PassThrough {
		set(fmt.Sprintf("network.localServers.passThroughs.passThrough(%d).authority", i), re)
		set(fmt.Sprintf("network.localServers.passThroughs.passThrough(%d).enabled", i), "true")
	}
	// No unsolicited requests: no update checks, no add-on downloads.
	set("start.checkForUpdates", "false")
	set("start.checkAddonUpdates", "false")
	set("start.installAddonUpdates", "false")
	set("start.installScannerRules", "false")
	return b.String()
}

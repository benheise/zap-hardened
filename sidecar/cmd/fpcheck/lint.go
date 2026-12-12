package main

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/benheise/zap-hardened/sidecar/internal/detect"
)

// Verified records which metadata was checked against its source, and when.
type Verified struct {
	Note string            `json:"_note"`
	CPE  map[string]string `json:"cpe"` // cpe:2.3:a:vendor:product -> date checked
	EOL  map[string]string `json:"eol"` // endoflife.date slug -> date
	NPM  map[string]string `json:"npm"` // package name -> date
}

func loadVerified(path string) (*Verified, error) {
	v := &Verified{CPE: map[string]string{}, EOL: map[string]string{}, NPM: map[string]string{}}
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return v, nil
}

func saveVerified(path string, v *Verified) error {
	v.Note = "Written by fpcheck verify: each CPE was found in the NVD CPE dictionary, each EOL slug at endoflife.date and each npm name in the npm registry on the date given."
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Categories keep the database consistent; add one here when needed.
var Categories = map[string]bool{
	"Programming language": true, "Runtime": true, "Library": true, "Web server": true, "Reverse proxy": true,
	"Cache": true, "Load balancer": true, "Web framework": true, "JavaScript framework": true,
	"JavaScript library": true, "UI framework": true, "CSS framework": true, "Font library": true,
	"Static site generator": true, "CMS": true, "Blog": true, "Wiki": true, "Forum": true, "E-commerce": true,
	"Learning management": true, "Development tool": true, "CI/CD": true, "Source control": true,
	"Issue tracker": true, "Artifact repository": true, "Code quality": true, "Monitoring": true,
	"Analytics": true, "Tag manager": true, "Marketing": true, "Advertising": true, "Live chat": true,
	"Customer support": true, "Error monitoring": true, "Security": true, "WAF": true,
	"CDN": true, "Script CDN": true, "Hosting": true, "PaaS": true, "Payments": true, "Maps": true,
	"Video player": true, "Rich text editor": true, "Database": true,
	"Search engine": true, "Message broker": true, "Object storage": true, "Container management": true,
	"Orchestration": true, "Secrets management": true, "Service discovery": true, "API gateway": true,
	"Webmail": true, "Mail server": true, "Collaboration": true, "File sharing": true, "Remote access": true,
	"VPN": true, "Network appliance": true, "Firewall": true, "Virtualization": true, "Hosting panel": true,
	"Application server": true, "Business intelligence": true, "Media server": true, "Home automation": true,
	"Password manager": true, "Managed file transfer": true, "Printing": true,
	"Data science": true, "Documentation": true, "Photo gallery": true, "Accessibility": true,
	"Cookie consent": true, "A/B testing": true, "Feature flags": true, "Fonts": true, "Comments": true,
	"Workflow automation": true, "Storage appliance": true, "IT management": true, "ERP": true, "CRM": true,
	"Help desk": true, "Status page": true, "Development server": true, "Low-code": true,
	"Website builder": true, "API documentation": true, "DevOps platform": true, "Application delivery": true,
	"Database administration": true, "DNS filtering": true, "Notebook server": true, "Identity provider": true,
}

var idRe = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

func lintFiles(db, verified, field string) ([]string, error) {
	f, err := os.Open(db)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	tdb, err := detect.ParseTechDB(f)
	if err != nil {
		return nil, err
	}
	v, err := loadVerified(verified)
	if err != nil {
		return nil, err
	}
	fr, err := loadField(field)
	if err != nil {
		return nil, err
	}
	return lint(tdb, v, fr), nil
}

// lint returns the problems ParseTechDB doesn't catch.
func lint(db *detect.TechDB, v *Verified, f *Field) []string {
	var out []string
	add := func(id, format string, a ...any) { out = append(out, id+": "+fmt.Sprintf(format, a...)) }
	for id := range f.Techs {
		if db.Tech(id) == nil {
			add(id, "in %s but not in the database", fieldPath)
		}
	}
	implied := map[string]bool{}
	for _, t := range db.Techs {
		for _, id := range t.Implies {
			implied[id] = true
		}
	}
	prev := ""
	for _, t := range db.Techs {
		if !idRe.MatchString(t.ID) {
			add(t.ID, "id must be lower-case words joined by hyphens")
		}
		if t.ID < prev {
			add(t.ID, "out of order (entries are sorted by id; after %s)", prev)
		}
		prev = t.ID
		if !Categories[t.Category] {
			add(t.ID, "unknown category %q (see Categories in cmd/fpcheck/lint.go)", t.Category)
		}
		if t.Website != "" && !strings.HasPrefix(t.Website, "https://") {
			add(t.ID, "website must be https")
		}
		if t.Basis == "" {
			add(t.ID, "basis missing (lab, npm, field or docs)")
		}
		if t.Basis == "field" {
			if r, ok := f.Techs[t.ID]; !ok || r.Confirmed < fieldMinConfirmed || r.FalsePositive > 0 {
				add(t.ID, "basis field needs %d or more confirmed hosts and no false positives in %s", fieldMinConfirmed, fieldPath)
			}
		}
		if len(t.Rules) == 0 && !implied[t.ID] && t.NPM == "" && t.CDNJS == "" {
			add(t.ID, "no rules, not implied and no package name: it can never be detected")
		}
		for _, c := range t.CPE {
			if v.CPE[c] == "" {
				add(t.ID, "CPE %s not verified (run fpcheck verify)", c)
			}
		}
		if t.EOL != "" && v.EOL[t.EOL] == "" {
			add(t.ID, "EOL slug %s not verified (run fpcheck verify)", t.EOL)
		}
		if t.NPM != "" && v.NPM[t.NPM] == "" {
			add(t.ID, "npm package %s not verified (run fpcheck verify)", t.NPM)
		}
		for _, r := range t.Rules {
			if strings.HasPrefix(r.Match, ".*") || strings.HasPrefix(r.Match, "(?i).*") {
				add(t.ID, "%s rule starts with .* (slow, and adds nothing)", r.In)
			}
			if r.In == "html" || r.In == "js" || r.In == "css" {
				if len(r.Match) < 8 {
					add(t.ID, "%s rule %q is too short to be specific", r.In, r.Match)
				}
			}
			if strings.Contains(r.Match, "(?P<") && !strings.Contains(r.Match, "(?P<v>") {
				add(t.ID, "named groups other than v are not used")
			}
		}
	}
	sort.Strings(out)
	return out
}

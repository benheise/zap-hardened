package main

import "testing"

// TestShippedDatabase lints the database as shipped, against the record of
// verified CPEs, EOL slugs and npm names.
func TestShippedDatabase(t *testing.T) {
	problems, err := lintFiles("../../"+dbPath, "../../"+verifiedPath, "../../"+fieldPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestExcerptKeepsUTF8(t *testing.T) {
	body := "/*! lib v1.2.3 © 2026 */" + string(make([]byte, 5000)) + "version:\"1.2.3\"" + string(make([]byte, 5000))
	ex := excerpt(body, "1.2.3")
	if len(ex) >= len(body) || !containsAll(ex, "© 2026", "version:\"1.2.3\"") {
		t.Errorf("excerpt lost content: %d bytes", len(ex))
	}
}

func containsAll(s string, subs ...string) bool {
	for _, x := range subs {
		found := false
		for i := 0; i+len(x) <= len(s); i++ {
			if s[i:i+len(x)] == x {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

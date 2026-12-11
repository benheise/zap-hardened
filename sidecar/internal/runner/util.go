package runner

import (
	"net/url"
	"os"
	"syscall"
)

func parseURL(raw string) (*url.URL, error) { return url.Parse(raw) }

func statIno(fi os.FileInfo) uint64 {
	if fi == nil {
		return 0
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

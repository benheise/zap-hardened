package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// JVM options. MaxRAMPercentage sizes the heap from the container memory
// limit; set JDK_JAVA_OPTIONS (for example -Xmx1g) to override.
var jvmArgs = []string{
	"-XX:MaxRAMPercentage=75",
	"-XX:+ExitOnOutOfMemoryError",
	"-XX:-UsePerfData",
	"-Djava.awt.headless=true",
	"-Djava.util.prefs.userRoot=" + Home + "/.java",
	// Netty (network add-on) still uses sun.misc.Unsafe; JDK 24+ warns.
	"--sun-misc-unsafe-memory-access=allow",
}

func apiURL(path string) string { return fmt.Sprintf("http://127.0.0.1:%d%s", ProxyPort, path) }

// apiGet calls ZAP's API over loopback with the key in a header.
func apiGet(ctx context.Context, key, path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL(path), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-ZAP-API-Key", key)
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return body, fmt.Errorf("%s: HTTP %d", path, resp.StatusCode)
	}
	return body, nil
}

func checkWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".write-test-*")
	if err != nil {
		return err
	}
	name := f.Name()
	f.Close()
	return os.Remove(name)
}

func prepareDirs() error {
	if err := checkWritable(Home); err != nil {
		return fmt.Errorf("%s is not writable (mount a volume owned by UID 65532 there): %w", Home, err)
	}
	if err := checkWritable(os.TempDir()); err != nil {
		return fmt.Errorf("%s is not writable (with a read-only root filesystem, mount a tmpfs there): %w", os.TempDir(), err)
	}
	for _, d := range []string{ZapDir, CADir, SessionDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// sessionArgs opens the named session if it exists and creates it otherwise,
// so history and alerts survive restarts.
func sessionArgs(name string) []string {
	if name == "" {
		return nil
	}
	path := filepath.Join(SessionDir, name)
	if _, err := os.Stat(path + ".session"); err == nil {
		return []string{"-session", path}
	}
	return []string{"-newsession", path}
}

// Run prepares the volume, starts ZAP and supervises it until it exits.
func Run(args []string) int {
	if err := prepareDirs(); err != nil {
		logf("%v", err)
		return 1
	}
	c, err := LoadConfig(args, true)
	if err != nil {
		logf("%v", err)
		return 1
	}
	// Until ZAP runs, a stop signal just ends the launcher (and cancels the
	// one-time CA generation). As PID 1 it would otherwise be ignored.
	prepCtx, prepDone := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	ca, err := EnsureCA(prepCtx, c, jvmArgs)
	interrupted := prepCtx.Err() != nil
	prepDone()
	sigs := make(chan os.Signal, 2)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	if interrupted {
		logf("stopped before ZAP started")
		return 0
	}
	if err != nil {
		logf("root CA: %v", err)
		return 1
	}
	now := time.Now()
	logf("root CA %q, SHA-256 %s", ca.Cert.Subject.CommonName, ca.Fingerprint)
	switch left := ca.DaysLeft(now); {
	case !now.Before(ca.Cert.NotAfter):
		logf("root CA expired on %s. Browsers reject every certificate ZAP issues. Delete %s (and re-import the new CA) or set ZAP_CA_FILE.", ca.Cert.NotAfter.Format(time.DateOnly), c.CAFile)
		return 1
	case left < 30:
		logf("WARNING: root CA expires in %d days (%s). Plan a replacement.", left, ca.Cert.NotAfter.Format(time.DateOnly))
	default:
		logf("root CA valid until %s; public copy in %s", ca.Cert.NotAfter.Format(time.DateOnly), CACertFile)
	}
	logf("API key from %s; API allowed for %d address entries; %d pass-through rule(s)", c.KeySource, len(c.Allow), len(c.PassThrough))
	if strings.HasSuffix(c.KeySource, "(generated)") {
		logf("show the generated API key with: docker exec <container> zap-launcher api-key")
	}

	propsFile, err := os.CreateTemp(os.TempDir(), "zap-launcher-*.properties")
	if err != nil {
		logf("writing ZAP options: %v", err)
		return 1
	}
	propsPath := propsFile.Name()
	defer os.Remove(propsPath)
	if _, err := propsFile.WriteString(c.Properties()); err != nil {
		propsFile.Close()
		logf("writing ZAP options: %v", err)
		return 1
	}
	propsFile.Close()

	zapArgs := []string{"-jar", ZapJar, "-daemon", "-silent", "-notel",
		"-installdir", ZapInstall, "-dir", ZapDir,
		"-host", "0.0.0.0", "-port", fmt.Sprint(ProxyPort),
		"-certload", c.CAFile, "-configfile", propsPath}
	zapArgs = append(zapArgs, sessionArgs(c.Session)...)
	zapArgs = append(zapArgs, c.ExtraArgs...)

	cmd := exec.Command("java", append(append([]string{}, jvmArgs...), zapArgs...)...)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		logf("starting java: %v", err)
		return 1
	}
	logf("started ZAP (pid %d), proxy and API on port %d", cmd.Process.Pid, ProxyPort)

	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	// Delete the options file (it holds the API key) once ZAP has read it.
	ready := make(chan struct{})
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		for ctx.Err() == nil {
			rctx, rcancel := context.WithTimeout(ctx, 3*time.Second)
			_, err := apiGet(rctx, c.APIKey, "/JSON/core/view/version/")
			rcancel()
			if err == nil {
				_ = os.Remove(propsPath)
				close(ready)
				return
			}
			time.Sleep(2 * time.Second)
		}
	}()

	select {
	case err := <-exited:
		return exitCode(err, "ZAP exited")
	case <-ready:
		logf("ZAP is ready")
		disableRules(c)
	case sig := <-sigs:
		return stop(cmd, exited, c, sig)
	}
	select {
	case err := <-exited:
		return exitCode(err, "ZAP exited")
	case sig := <-sigs:
		return stop(cmd, exited, c, sig)
	}
}

// disableRules turns off the passive rules in ZAP_PSCAN_DISABLE. It runs on
// every start, so a rule stays off whatever the saved settings say; rules not
// listed are left as they are. A failure only costs noise, so it is logged
// and ZAP keeps running.
func disableRules(c *Config) {
	if len(c.PscanOff) == 0 {
		return
	}
	ids := make([]string, len(c.PscanOff))
	for i, id := range c.PscanOff {
		ids[i] = fmt.Sprint(id)
	}
	list := strings.Join(ids, ",")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := apiGet(ctx, c.APIKey, "/JSON/pscan/action/disableScanners/?ids="+list); err != nil {
		logf("WARNING: could not disable passive rules %s: %v", list, err)
		return
	}
	logf("passive rules disabled: %s", list)
}

// stop asks ZAP to shut down through its API, which saves state and closes
// the session database cleanly, then falls back to signals.
func stop(cmd *exec.Cmd, exited chan error, c *Config, sig os.Signal) int {
	logf("received %v: asking ZAP to shut down (up to %ds)", sig, c.StopTimeout)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, err := apiGet(ctx, c.APIKey, "/JSON/core/action/shutdown/")
	cancel()
	if err != nil {
		logf("API shutdown failed (%v); sending SIGTERM to ZAP", err)
		_ = cmd.Process.Signal(syscall.SIGTERM)
	}
	select {
	case err := <-exited:
		return exitCode(err, "ZAP stopped")
	case <-time.After(time.Duration(c.StopTimeout) * time.Second):
	}
	logf("ZAP did not stop within %ds; sending SIGTERM", c.StopTimeout)
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		return exitCode(err, "ZAP stopped")
	case <-time.After(10 * time.Second):
	}
	logf("ZAP still running; killing it")
	_ = cmd.Process.Kill()
	return exitCode(<-exited, "ZAP killed")
}

func exitCode(err error, what string) int {
	if err == nil {
		logf("%s (exit 0)", what)
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			logf("%s on signal %v", what, ws.Signal())
			return 128 + int(ws.Signal())
		}
		logf("%s (exit %d)", what, ee.ExitCode())
		return ee.ExitCode()
	}
	logf("%s: %v", what, err)
	return 1
}

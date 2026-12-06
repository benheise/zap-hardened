# zap-hardened

[OWASP ZAP](https://www.zaproxy.org/) as a passive-scanning HTTP(S) proxy for a home network, built for a Raspberry Pi 5 (arm64) and amd64. Point a browser, or one Firefox container, at it: traffic flows straight through with no interception prompts, ZAP's passive rules analyse every request and response, and the detections are available from ZAP's API and a live HTML report.

The image runs ZAP in daemon mode on Chainguard's free JRE image. It has no shell and no package manager, runs as UID 65532, and works with a read-only root filesystem, all capabilities dropped and `no-new-privileges`. A small Go launcher (`zap-launcher`) is PID 1. It gives ZAP a root CA and session that survive restarts, and turns `docker stop` into a clean ZAP shutdown.

## What's different from `zaproxy/zap-stable`

Measured 2026-12-05 on amd64 with the scanners pinned in `ci/scan.sh`. Vulnerability counts change with the scanner databases; every CI run publishes its own.

| | `zaproxy/zap-stable:latest` (ZAP 2.17.1) | zap-hardened (ZAP 2.17.1) |
|---|---|---|
| Base | Debian 12, 522 deb packages | Chainguard JRE (Wolfi), 44 apk packages |
| Java | OpenJDK 17 | OpenJDK 27 (Chainguard's free `jre:latest`) |
| Contents | Firefox ESR, Xvfb, x11vnc, xterm, gcc and make, Python and pip, Webswing, 54 add-ons | ZAP core and 13 pinned add-ons |
| Shell, package manager | bash, apt | none |
| setuid/setgid files | 10 | 0 |
| User | 1000, with a login shell | 65532 |
| Size (uncompressed) | 3.49 GB | 615 MB |
| Trivy | 10 critical, 380 high | none critical or high (4 medium, 1 low) |
| Grype | 20 critical, 193 high | none critical or high (5 medium, 1 low) |
| Netty inside the network add-on (the proxy engine) | 4.1.134.Final: 1 critical and 8 high advisories with fixes, invisible to scanners | 4.1.141.Final |
| Root CA after `docker stop` | regenerated, unless ZAP happened to shut down cleanly; every browser must re-import it | kept |
| Captured traffic and alerts after a restart | gone (new session each start) | kept (named session in the volume) |

The upstream counts are an undercount: scanners don't open ZAP's `.zap` add-on archives, so the libraries packed inside them (such as that Netty) aren't scanned at all. This image copies each add-on's own CycloneDX SBOM to `/zap/sbom/`, where Trivy, Grype and Syft find them.

Removed add-ons include every browser and webdriver (`selenium`, `webdriverlinux`, `spiderAjax`, `client`), the active scanner rules (`ascanrules`), spiders, fuzzers, the HUD, scripting engines (`graaljs`, `zest`) and the GUI-only helpers. With no active rules and no spider, nothing in the image can attack a site; it only watches.

## How it works

- **Passive only.** ZAP runs headless with no breakpoints, so requests are never held. The passive scanner reads a copy of each message in the background, with the rule sets listed under [What it detects](#what-it-detects). The other pinned add-ons are alert filters, reports and WebSockets.
- **HTTPS needs decryption.** To analyse HTTPS, ZAP terminates TLS and re-signs each site's certificate with its own root CA, which the browser must trust. Without that, ZAP sees only the hostname of each connection and passive rules have nothing to read. `ZAP_PASSTHROUGH` lists sites that are tunnelled untouched instead.
- **One port.** 8090 is both the HTTP proxy and ZAP's API. Through the proxy, `http://zap/` (or `https://zap/`) reaches the API, whatever host it runs on.
- **State in one volume** (`/home/zap`): the root CA and its private key, the API key, ZAP's settings, and the session database holding every request and response that went through the proxy.

## What it detects

| Rule set (add-on) | Finds |
|---|---|
| Passive rules, release (55) and beta (6) | Missing or weak security headers (CSP, HSTS, X-Content-Type-Options, anti-clickjacking, Permissions-Policy), cookie flags, version leaks in headers and pages, private IPs, suspicious comments, error and debug output, card numbers, mixed content, missing SRI, cross-domain scripts, reflected input in HTML attributes, script events and redirects, source code disclosure, and more |
| Retire.js (`retire`) | JavaScript libraries with known vulnerabilities, by version |
| Technology Detection (`wappalyzer`) | The frameworks, servers, CMSs, JavaScript libraries and CDNs each site uses, with versions where they can be read. One informational alert per technology, and a per-site list with a CPE for each through the API |
| Image Location and Privacy Scanner (`imagelocationscanner`) | GPS coordinates, camera serial numbers, owner names and similar metadata left in served images |
| Passive rules, alpha (`pscanrulesAlpha`) | Full Path Disclosure: server file paths in error responses. The add-on's other two rules, Base64 Disclosure (10094) and Fetch Metadata Request Headers (90005), are switched off at every start by `ZAP_PSCAN_DISABLE`: the first flags any long base64-looking string, the second checks the browser's own requests rather than the site |

Server-side version findings (rule 20020) and Retire.js tie versions to known vulnerabilities. Technology Detection's CPEs let you look up the rest, for example against the NVD or CISA KEV.

## Deploy on a Raspberry Pi (Portainer)

1. Verify the published image and note its index digest (see [Verifying an image](#verifying-an-image)):

   ```sh
   scripts/verify-image.sh ghcr.io/benheise/zap-hardened:latest
   ```

2. In Portainer: Stacks > Add stack > name `zap` > Web editor. Paste `deploy/portainer-stack.yml` and replace `REPLACE_WITH_VERIFIED_INDEX_DIGEST` with the digest (`sha256:...` included once, after the `@`).
3. Optional: under *Environment variables*, add `ZAP_API_KEY` (16 or more characters: letters, digits, `.` `_` `~` `-`; for example `openssl rand -hex 32`). Without it, the first start generates one.
4. Set `ZAP_PASSTHROUGH` for anything you never want decrypted (banking, health, work SSO). Deploy the stack.
5. First start takes 15 to 30 seconds longer than later ones: the launcher has ZAP generate a root CA (valid 5 years) and stores it in the volume. Then:

   ```sh
   docker exec zap zap-launcher healthcheck   # healthy: ZAP 2.17.1, passive scan queue 0, root CA expires ...
   docker exec zap zap-launcher api-key       # if you didn't set one
   docker exec zap zap-launcher ca > zap-root-ca.crt
   ```

The stack publishes 8090 on every interface of the Pi. The proxy has no authentication: anyone who can reach the port can browse through it and reach whatever the Pi can reach, including other containers' published ports. Bind it to the Pi's LAN address (`"192.168.1.3:8090:8090"`) or firewall it. Keep the same port number on both sides; ZAP uses the port to tell requests for its API apart from requests to forward.

To update: verify the new digest, paste it into the stack's Editor tab, and Update the stack. The volume keeps the CA, so browsers keep trusting the proxy.

## Set up Firefox

**Route one container through the proxy.** In Multi-Account Containers, open the container's settings, choose *Advanced proxy settings*, and enter `http://<pi-address>:8090`. The field accepts `http`, `https`, `socks` and `socks4` URLs; ZAP is an HTTP proxy, so use `http://`. Traffic from other containers goes direct. If the built-in field gives you trouble, the "Container proxy" extension does the same job.

**Trust the root CA.** Firefox > Settings > Privacy & Security > Certificates > View Certificates > Authorities > Import `zap-root-ca.crt`, and tick *Trust this CA to identify websites*. You can also open `http://zap/` in a tab of the proxied container and use the *ZAP Root CA certificate* link there.

Two consequences to accept knowingly:

- Firefox trusts a CA for the whole profile, not per container. Only the proxied container's traffic is actually re-signed by ZAP, but anyone holding the CA's private key (it's in the Pi's volume) could impersonate any site to every container in that profile. If that matters to you, use a dedicated Firefox profile for the analysis container.
- Everything you do in that container (session cookies, bearer tokens, form posts, passwords) is stored decrypted in the session database on the Pi.

Firefox talks HTTP/1.1 to ZAP (ZAP doesn't offer HTTP/2 to clients); sites behave normally. Sites that pin certificates will refuse ZAP's; add them to `ZAP_PASSTHROUGH`.

## Viewing detections

From a tab in the proxied container (the API key goes in the query string here, so it ends up in that container's history):

| What | URL |
|---|---|
| Live HTML report (all alerts, with requests and evidence) | `https://zap/OTHER/core/other/htmlreport/?apikey=KEY` |
| Alert counts by risk | `https://zap/JSON/alert/view/alertsSummary/?apikey=KEY` |
| Alerts as JSON (paged) | `https://zap/JSON/alert/view/alerts/?start=0&count=100&apikey=KEY` |
| Sites with detected technologies | `https://zap/JSON/wappalyzer/view/listSites/?apikey=KEY` |
| Technologies on one site (name, version, category, CPE) | `https://zap/JSON/wappalyzer/view/listSite/?site=https://example.com&apikey=KEY` |
| ZAP's API browser | `https://zap/UI/` |
| Markdown and JSON reports | `https://zap/OTHER/core/other/mdreport/?apikey=KEY`, `.../jsonreport/...` |

From a shell, through the proxy, with the key in a header:

```sh
curl -s -x http://<pi>:8090 -H "X-ZAP-API-Key: $KEY" http://zap/JSON/alert/view/alertsSummary/
curl -s -x http://<pi>:8090 -H "X-ZAP-API-Key: $KEY" http://zap/OTHER/core/other/jsonreport/ > zap-report.json
```

To feed a SIEM (an EFK stack, for example), poll `/JSON/alert/view/alerts/` on a timer and index the JSON.

The API refuses requests without the key, and requests from clients outside `ZAP_API_ALLOW`, by closing the connection (curl reports an empty reply). ZAP checks the client address and, for direct requests, the Host header against that list.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `ZAP_API_KEY` | unset | API key. If neither this nor `ZAP_API_KEY_FILE` is set, the first start generates a 64-character key in `/home/zap/api-key` (`docker exec zap zap-launcher api-key` prints it). |
| `ZAP_API_KEY_FILE` | unset | Read the key from a file instead (a Docker secret, for example). |
| `ZAP_API_ALLOW` | `10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | Who may use the API: IPv4 addresses or CIDR ranges, IPv6 addresses, hostnames, `re:<regex>`. `127.0.0.1`, `localhost` and `zap` are always added. A pattern that matches everything is refused. The proxy is not restricted by this. |
| `ZAP_PASSTHROUGH` | empty | Sites not to decrypt. A domain covers itself and its subdomains on any port; `re:<regex>` is matched against `host:port`. Separate entries with commas or spaces. |
| `ZAP_PSCAN_DISABLE` | `10094,90005` | Passive rule IDs to switch off at every start (commas or spaces). Empty switches nothing off; rules already off stay off until re-enabled through the API (`/JSON/pscan/action/enableScanners/?ids=...`). Rule IDs are listed by `/JSON/pscan/view/scanners/`. Technology Detection isn't in that list; to drop it, remove it from `addons.lock` and rebuild. |
| `ZAP_SESSION` | `passive` | Name of the persistent session in `/home/zap/session`. `none` gives a fresh, temporary session on every start. |
| `ZAP_STOP_TIMEOUT` | `45` | Seconds to wait for ZAP's API shutdown before signalling it. Keep the stack's `stop_grace_period` above this. |
| `ZAP_CA_DAYS` | `1825` | Validity of a newly generated root CA. |
| `ZAP_CA_FILE` | unset | Use your own root CA: a PEM file with the certificate and its unencrypted PKCS#8 RSA key. ZAP accepts only RSA root CAs. |
| `JDK_JAVA_OPTIONS` | unset | Extra JVM options, for example `-Xmx1g`. By default the heap is 75% of the container's memory limit. |

`regex` entries are checked with Go's RE2 syntax before use, which is a subset of the Java syntax ZAP applies, and must not contain commas or spaces.

Further ZAP options can be passed as the container command, after `run`, for example `command: ["run", "-config", "pscans.maxAlertsPerRule=10"]`. The launcher refuses options it controls (`api.*` keys, `-host`, `-port`, `-dir`, `-session` and similar) rather than let them silently weaken the setup. Settings changed through the API (alert filters, passive rule thresholds) are saved in the volume when ZAP shuts down cleanly.

The launcher fails closed: a short or malformed key, an allowlist that matches every address, an expired root CA, a non-writable `/home/zap` or `/tmp`, or a forbidden extra option stops the container with a message saying what to fix.

## The volume

| Path | Contents |
|---|---|
| `/home/zap/ca/zap-root-ca.pem` | Root CA certificate and private key (0600) |
| `/home/zap/ca/zap-root-ca.crt` | Public certificate, for browsers |
| `/home/zap/api-key` | Generated API key (0600), only if you didn't set one |
| `/home/zap/session/` | Session database: every request, response and alert |
| `/home/zap/.ZAP/` | ZAP's home: settings, logs |

The session grows with use. To start a fresh one without restarting, while keeping the CA and settings:

```sh
curl -s -x http://<pi>:8090 -H "X-ZAP-API-Key: $KEY" \
  "http://zap/JSON/core/action/newSession/?name=/home/zap/session/passive&overwrite=true"
```

Back up the volume with the stack stopped. Treat backups like the live volume: they hold the CA key and captured credentials.

### Root CA lifecycle

ZAP keeps its root CA in `config.xml` and only saves that on a clean shutdown, so a container that is ever killed comes back with a new CA. The launcher avoids this: on first start it has ZAP generate a CA with `-certfulldump`, saves it in the volume, and loads it with `-certload` on every start. The smoke test checks that the CA survives both `docker stop` and `docker kill`.

The healthcheck reports the days left. The launcher warns 30 days before expiry and refuses to start once the CA has expired. To replace it: stop the stack, delete `ca/zap-root-ca.pem` from the volume (or set `ZAP_CA_FILE`), start it, and import the new certificate into Firefox.

## Launcher commands

```sh
docker exec zap zap-launcher healthcheck   # API answers with the key; queue length; CA expiry
docker exec zap zap-launcher api-key       # print the API key
docker exec zap zap-launcher ca            # print the root CA certificate (PEM)
docker run --rm IMAGE version              # launcher and ZAP versions
```

There is no shell. For anything else, read the logs (`docker logs zap`) or inspect the volume from a throwaway container.

## Build

```sh
docker buildx build -t zap-hardened .
docker compose up -d        # local build and run, from compose.yaml
```

Behind a TLS-inspecting proxy, pass its CA as a BuildKit secret; it is used only in build stages and never reaches the final image:

```sh
docker buildx build --secret id=ca,src=/path/to/corp-ca.pem -t zap-hardened .
```

Only the build stages run commands, and they run on the build platform: the final stage only copies files. An arm64 image therefore builds on an amd64 machine without emulation (`--platform linux/arm64`), and the reverse. `MAVEN_REPO` points the Netty downloads at a mirror if Maven Central is unreachable or rate-limited.

### Supply chain

- **ZAP**: the Linux release archive from GitHub, checked against the SHA-256 that ZAP publishes in `ZapVersions.xml` (pinned as `ZAP_SHA256`). Every bundled add-on is deleted.
- **Add-ons**: exactly the ones in `addons.lock`, each downloaded from the zap-extensions releases and checked against the marketplace SHA-256. The build fails if a URL doesn't match the add-on's ID and version, or if the count is off.
- **Netty**: the network add-on (the proxy engine) shades Netty 4.1.134.Final, which has fixable critical and high advisories in the HTTP, HTTP/2 and TLS handlers, the code that parses whatever sites send. The build removes that copy, unpacks the modules pinned in `netty.lock` (4.1.141.Final, same 4.1 line, each checked against its SHA-256) in its place, and corrects the add-on's SBOM to match. The build fails if the add-on's SBOM lists a Netty module that `netty.lock` doesn't cover. Empty `netty.lock` once a network release ships a fixed Netty; `scripts/bump-versions.sh` tells you when.
- **SBOMs**: each add-on's CycloneDX SBOM goes to `/zap/sbom/`, so scanners see the libraries inside the add-ons.
- **Launcher**: Go standard library only, static, built with `-trimpath`. `go vet`, the unit tests and govulncheck run in the build; govulncheck fails it on any reachable vulnerability (override deliberately with `--build-arg GOVULNCHECK=0`).
- **Runtime base**: Chainguard's free `jre:latest`, rebuilt continuously by Chainguard. The weekly CI rebuild picks up its fixes.

### Keeping it current

```sh
scripts/bump-versions.sh           # pinned vs latest: ZAP, every add-on, Netty, and every tool pin
scripts/bump-versions.sh --apply   # rewrite ZAP_VERSION/ZAP_SHA256, addons.lock and netty.lock
```

After `--apply`, rebuild, run the smoke test and re-scan before publishing.

## CI

`.github/workflows/build.yml` runs on pull requests, on pushes to `main`, every Monday at 05:23 UTC, and on demand. The weekly run rebuilds from scratch (no cache), so the image picks up fixes in the Chainguard JRE and build images even when nothing in the repository changed.

| Job | Pull request | `main` (push, schedule, manual) |
|---|---|---|
| Lint | hadolint, shellcheck, launcher `go vet`/tests, actionlint, zizmor (pedantic) | same |
| Build (amd64 and arm64, native runners) | build, smoke test, scan, gate; nothing pushed | fresh build pushed **by digest only**, then pulled back and smoke-tested, scanned and gated as pushed |
| Publish | — | index, sign, attest, verify, then move tags |

The smoke test (`ci/smoke-test.sh`) needs no internet. It starts a local target (`ci/target`) that serves HTTP and HTTPS responses built to trip passive rules, then runs the image read-only with no capabilities and checks:

- the image itself: the user, no shell, the version label;
- health and process users; that the API key is not on the java command line; volume and key file permissions;
- the API: refused without the key; refused, even with the key, for a client outside `ZAP_API_ALLOW`;
- the root CA export, and that ZAP serves the same CA;
- proxying: HTTP; HTTPS intercepted and trusted through the exported CA; HTTP/2 fallback; a pass-through host left untouched;
- passive alerts on HTTP and on decrypted HTTPS (including the Retire.js finding), no alerts for the pass-through host, and the HTML report;
- the added rule sets: Technology Detection names jQuery and WordPress and its API lists jQuery 1.8.1, the image scanner flags a JPEG carrying GPS Exif data (built by the target at start), Full Path Disclosure flags an error page, and the two rules switched off by default stay quiet;
- a clean `docker stop` (exit 0 through ZAP's API shutdown);
- restarts: the same API key, CA and alerts after a restart, and the same CA after `docker kill`;
- that the launcher refuses to start on bad configuration.

The vulnerability gate (`ci/gate.sh`) fails on any HIGH or CRITICAL finding from Trivy or Grype that has a fix. Unfixed findings are reported but don't fail. To accept a finding, add it to `ci/allowlist.txt` with an expiry date and a reason; expired entries stop applying.

Publishing happens only if every platform passed. `ci/publish.sh` then:

1. Creates the multi-platform index with only a `sha-<commit>` tag, and checks that it references exactly the digests that were tested and scanned.
2. Signs the index and each platform image with keyless cosign (the GitHub OIDC identity of this workflow on `main`).
3. Attests each platform's SPDX SBOM (Syft) and vulnerability report (Trivy, cosign-vuln format), and adds GitHub build provenance for the index.
4. Runs `scripts/verify-image.sh` against the digest. Only if every signature and attestation verifies does it move `latest`, `zap-<version>` and `<YYYY-MM-DD>`, and it then checks that each tag resolves to the signed digest.

Where the results go:

- **Images and attestations:** GHCR. Signatures, SBOMs and vulnerability reports are attached to each image as OCI referrers, or as `sha256-…` tags on registries without the referrers API.
- **Code scanning:** Trivy and Grype SARIF per platform, in the Security tab.
- **Workflow artifacts** (90 days): `scan-<arch>` holds all scan outputs, both SBOM formats (SPDX and CycloneDX) and the gate summary. `verified-attestations` holds the SBOMs and reports as extracted from the signed attestations.
- **Run summary:** per-platform scan counts, digests and tags, plus the `scripts/bump-versions.sh` drift report.

### Verifying an image

```sh
scripts/verify-image.sh ghcr.io/benheise/zap-hardened:latest ./attestations
```

This checks the keyless signature on the index and each platform, the SBOM and vulnerability attestations, and the GitHub build provenance (needs `gh`, logged in). It accepts only signatures from `build.yml` on `refs/heads/main` of the repository in the image path, and rejects provenance from self-hosted runners. With a directory argument, it writes each platform's verified SBOM and vulnerability report there. It needs docker (buildx), cosign 3.x and jq. On the Pi, a wrapper that runs the cosign image works.

### Setting up the repository

- Actions only needs the default read-only `GITHUB_TOKEN`; each job requests what it uses. The workflow sets `permissions: {}` and pins every action to a commit SHA, and Dependabot (`.github/dependabot.yml`) keeps those pins current with a 7-day cooldown.
- The first publish creates a private GHCR package. Make it public in the package settings if you want anonymous pulls. It links to the repository through the `org.opencontainers.image.source` label.
- `ubuntu-24.04-arm` runners are free on public repositories. On private repositories they have 2 vCPUs and use the plan's included Actions minutes.
- Code scanning needs a public repository or GitHub Advanced Security. Without it the SARIF upload is skipped, and the SARIF is still in the artifact.
- Require the `Lint`, `Build amd64` and `Build arm64` checks in branch protection for `main`.
- GitHub disables scheduled workflows after 60 days without repository activity. Re-enable the workflow from the Actions tab if that happens.
- On `main`, each build pushes platform images by digest before testing them. A run that fails the smoke test or gate leaves those untagged, unsigned digests in GHCR. Nothing references them; a GHCR retention policy or cleanup action can remove untagged versions.
- Harden-Runner runs in `audit` mode. After a few runs, its insights list the endpoints the jobs reach, and you can switch to `egress-policy: block` with those as `allowed-endpoints`.

### Running the CI steps locally

```sh
docker buildx build -t zap-hardened:local .
ci/smoke-test.sh zap-hardened:local
ci/scan.sh zap-hardened:local scan && ci/gate.sh scan
```

The scanners run as digest-pinned containers, so local results match CI.

## Caveats

- **Java version floats.** Chainguard's free tier offers only `jre:latest`, currently OpenJDK 27, a non-LTS release; it moves to each new Java release. ZAP 2.17 requires Java 17 or later and runs cleanly on 27, but a future JDK could break it. The weekly rebuild's smoke test would fail before anything is published.
- **The Netty replacement is a deviation from upstream.** The network add-on runs with Netty modules it wasn't released with. They are patch releases of the same 4.1 line, and the smoke test exercises HTTP, HTTPS interception and pass-through through them, but report problems here first, not to ZAP.
- **Not yet run on the Pi itself.** CI builds and smoke-tests arm64 on a native GitHub runner before anything is published, and that passed from the first run; a run on the Pi is still to come.
- **Technology Detection costs CPU and memory.** It matches thousands of fingerprints against every response. Measured on amd64 with the container held to one CPU: 600 responses took the passive scanner 19 s to clear instead of 8 s, and memory in use rose from 450 MiB to 1.1 GiB under a 2 GB limit (850 MiB under 1 GB). A Pi 5 core is slower, so expect the queue to lag behind heavy browsing and catch up between pages; `zap-launcher healthcheck` shows its length.
- **Technology Detection's fingerprints are GPL-3.0.** The add-on (Apache-2.0) ships fingerprint data from [enthec/webappanalyzer](https://github.com/enthec/webappanalyzer), licensed GPL-3.0; the image carries it unmodified inside the add-on.
- **Remaining findings** (none fixable at HIGH or above): `alsa-lib` in the Chainguard base (3 medium, no fix); `commons-lang` 2.6, `commons-configuration` 1.10 and `json-lib` 2.4 in ZAP's core libraries (no fix); `commons-httpclient` 3.1 in ZAP core (fixed only in the 4.x rewrite); `ognl` 3.3.4 inside the reports add-on (medium, fixed in 3.4.13). They are reported in every scan and gated only if they become HIGH or CRITICAL with a fix.
- **The HTML report endpoints** (`/OTHER/core/other/htmlreport/` and friends) are ZAP's older built-in reports. The newer `reports` add-on writes files inside the container instead of serving them, so the old endpoints are the convenient live view.
- **`ZAP_API_ALLOW` covers IPv4 ranges only.** IPv6 clients need exact addresses or `re:` entries; Docker's default bridge is IPv4.

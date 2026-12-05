# Security policy

## Reporting a vulnerability

**In this repository** (the Dockerfile, the launcher, workflows, scripts or
deployment files): use GitHub's private vulnerability reporting, under this
repository's **Security** tab → **Report a vulnerability**. Please don't open
a public issue.

**In ZAP itself** (ZAP core or an add-on): report it to the ZAP project
following their security policy
(https://github.com/zaproxy/zaproxy/security/policy). Fixes reach this image
through `scripts/bump-versions.sh` and the next build. One exception: the
Netty modules in the network add-on are replaced by this build
(`netty.lock`), so report problems that appear only with those here first.

## Supported versions

Only the latest image is supported. It is rebuilt at least weekly; deploy it
by digest after verifying it with `scripts/verify-image.sh`.

## Accepting a vulnerability

A HIGH or CRITICAL finding with a fix fails the build. To accept one that
doesn't affect this image, add it to `ci/allowlist.txt` through a reviewed
pull request, with an expiry date and the reason. Expired entries stop
applying, so every waiver is revisited.

## What the image protects, and what it doesn't

The volume at `/home/zap` holds the root CA's private key and every request
and response that passed through the proxy, decrypted. Anyone who can read it
can impersonate any site to a browser that trusts the CA, and replay captured
sessions. The proxy port has no authentication. Keep the port on your LAN and
the volume (and its backups) private.

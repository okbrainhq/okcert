# okcert

Simple zero-dependency Go CLI to create a local Root CA accepted by macOS
browsers (Safari, Chrome, Edge, Firefox, `curl`), issue HTTPS server
certificates for hostnames and LAN IPs, and trust the CA across two (or more)
Macs.

- **Zero external dependencies.** Built strictly with the Go standard library
  and native macOS `security` / `scutil` tools.
- **Browser-compliant and post-quantum ready.** ECDSA P-384 certificates (aligned
  with NSA PQC interim guidance and browser P-256 CA deprecation), X.509 v3 Basic
  Constraints, `ServerAuth` EKU, DNS + IP SANs (including `.local`, wildcards,
  IPv4, IPv6), clock-skew padding, and lifetime within Apple's 825-day TLS limit
  (default 397 days).
- **PQ hybrid TLS 1.3 only.** `okcert serve` and the menu bar HTTPS proxy strictly
  require TLS 1.3 with RFC 10024 post-quantum hybrid key exchange
  (`X25519MLKEM768`, `SecP384r1MLKEM1024`, `SecP256r1MLKEM768`), rejecting TLS 1.2
  and classical-only handshakes.
- **Built for two Macs.** Create the CA once on Mac 1, copy **only** `ca.crt`
  to Mac 2, and run `okcert trust ca.crt` on Mac 2. Never copy `ca.key`.
- **Built-in HTTPS server / reverse proxy.** `okcert serve` lets you test HTTPS
  immediately or put HTTPS in front of any local HTTP web server.

## Menu Bar App + Web UI (macOS)

OkCert includes a lightweight macOS menu bar app (`OkCert.app`) that runs a
loopback-only Web UI on `http://127.0.0.1:4791/` so you can do everything from
your browser:

- **Server mode:**
  1. **Initialize Local CA** — creates the Root CA and shows a copyable
     Terminal command to trust it in macOS System Keychain (auto-detected and
     marked Done once run; supports Re-initialize).
  2. **Download CA (`.crt`)** — one-click download to copy to your other Mac.
  3. **HTTPS Server** — enter a target like `prodbox.local:3000`, pick port
     `443` (default, giving a clean `https://<this-mac>.local` URL) or a custom
     port, and start the HTTPS reverse proxy.
  4. **Auto-start** — toggle macOS login LaunchAgent + automatic HTTPS server
     startup on launch.
- **Client mode:**
  - Drag and drop `.crt` files exported from any Server Mac to import them,
    copy the one-line Terminal command to trust them in macOS System Keychain,
    view live trust status, and untrust/remove anytime.

### Build & Run the Menu Bar App

```bash
# Build macos/dist/OkCert.app (bundles Swift menu bar shell + Go backend)
./macos/scripts/build.sh --prod

# Launch OkCert.app (builds automatically if needed)
./macos/scripts/run.sh --prod

# Or run the Web UI directly from CLI without the menu bar shell:
./okcert.sh app --open
```

## Build CLI Binaries

```bash
scripts/build-go.sh
```

This writes static binaries to `dist/` (`okcert-darwin-arm64`,
`okcert-darwin-amd64`, plus Linux targets) and `dist/SHA256SUMS`. Run via
`./okcert.sh <command>` or copy the matching `dist/okcert-darwin-*` binary onto
your `PATH` (and onto Mac 2 — Mac 2 does not need Go installed).

## Two-Mac HTTPS Quick Start

### On Mac 1 (the Mac running your web server)

**1. Create your local CA** (stored in `~/.okcert/ca.crt` and `~/.okcert/ca.key`):

```bash
./okcert.sh ca init
```

**2. Trust the CA on Mac 1** (optional, if you also open HTTPS from Mac 1):

```bash
./okcert.sh trust
```

**3. Issue a server certificate for Mac 1** (auto-detects `<LocalHostName>.local`,
`localhost`, and active LAN IPv4 addresses, or pass explicit hosts/IPs):

```bash
./okcert.sh issue --this-mac --out-dir ./certs
# Or explicitly:
./okcert.sh issue mac-mini.local 192.168.1.50 --out-dir ./certs
```

**4. Export the public CA certificate** to transfer to Mac 2 (public cert only,
never `ca.key`):

```bash
./okcert.sh ca export --out okcert-ca.crt
```

**5. Serve HTTPS on Mac 1:**

Either pass the `.crt` and `.key` files directly to your web server (Node, Go,
Vite, Caddy, nginx, etc.), or wrap an existing local HTTP server (e.g. on port
3000) with `okcert serve`:

```bash
# Reverse proxy in front of an existing local HTTP server:
./okcert.sh serve --cert ./certs/<name>.crt --key ./certs/<name>.key \
  --listen :8443 --target http://127.0.0.1:3000

# Or run the built-in HTTPS test page:
./okcert.sh serve --cert ./certs/<name>.crt --key ./certs/<name>.key --listen :8443
```

### On Mac 2 (the Mac opening the site in a browser)

**1. Copy `okcert-ca.crt` from Mac 1** (via AirDrop, `scp`, USB, etc.) and trust it:

```bash
./okcert.sh trust ./okcert-ca.crt
```

This adds `okcert-ca.crt` to `/Library/Keychains/System.keychain` (prompts once
for `sudo`). Pass `--user` to install into your login keychain without `sudo`.

**2. Open `https://<mac1>.local:8443` (or `https://<mac1-lan-ip>:8443`)** in
Safari, Chrome, Edge, or Firefox — no certificate warnings.

> If a browser tab already showed a certificate error before you ran `trust`,
> restart the browser so it reloads macOS trust settings.

## Commands

| Command | Purpose |
|---|---|
| `okcert ca init [--dir DIR] [--name NAME] [--days N] [--force]` | Create a local Root CA (`ca.crt` + `ca.key`, mode `0600`) |
| `okcert ca info [--dir DIR]` | Show CA details, SHA-256 fingerprint, and macOS trust status |
| `okcert ca export [--dir DIR] [--out FILE]` | Export only the public `ca.crt` PEM |
| `okcert issue [--this-mac] [--out-dir DIR] [--cert FILE --key FILE] [--days N] [HOST\|IP ...]` | Issue a browser-accepted TLS server certificate (`1..825` days, default `397`) |
| `okcert trust [--user] [CA_CERT_FILE]` | Trust a CA in macOS Keychain (default: `~/.okcert/ca.crt`) |
| `okcert untrust [--user] [CA_CERT_FILE]` | Remove CA trust and delete the CA from macOS Keychain |
| `okcert verify [--ca FILE] [--host HOST] CERT_FILE` | Verify compliance and chain against `--ca` or macOS trust store |
| `okcert inspect CERT_FILE` | Print details, SANs, validity, and SHA-256 fingerprint of a PEM cert |
| `okcert serve --cert CERT --key KEY [--listen :8443] [--target URL \| --dir PATH]` | Run an HTTPS reverse proxy, static server, or test page |
| `okcert version` | Print version |

## Test

```bash
gofmt -l cmd internal
go vet ./...
go test -race -count=1 ./...
```

All tests use temporary directories, isolated loopback ports, and read-only
`security verify-cert -N -L` checks — they never modify your Mac's keychains.

## License

MIT

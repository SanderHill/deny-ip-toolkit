# Optional local web interface

The browser UI is optional and uses the CLI's `normalize` engine, report schema,
source-size limits, ZIP checks, IP/CIDR parser and export formats. It does not
connect to a NAS, change firewall rules, or upload data to a hosted service.
Only use lists whose terms permit your intended use. No licensed, donor-only or
private list is included in this repository.

## Start locally

With Python 3.10–3.14, install `requirements.txt` in your virtual environment
(needed for Python 3.10) and run from the project directory:

```sh
python3 web_ui.py --port 8765
```

Open `http://127.0.0.1:8765/`. The server binds to **127.0.0.1 only**;
there is no remote-listening option. Do not expose it through a public reverse
proxy or a shared SSH tunnel. The local browser page is not an authentication
boundary against other processes on your computer. Remote access needs a
separate design with authentication and TLS before it can be enabled.

For Linux Docker hosts, build from the current source checkout and use host
networking so the container's loopback is the host loopback:

```sh
docker build -t deny-ip-toolkit:web .
docker run --rm --network host --entrypoint python3 deny-ip-toolkit:web \
  /app/web_ui.py --port 8765
```

The existing Compose CLI service is unchanged. Docker Desktop host-network
support varies by version/configuration; the direct Python start is the
portable option. The previously published v0.2.0 image does not include this
unreleased UI; build the current source until a new version is released.

## Workflow

1. Add one or more local text/ZIP files or direct HTTP(S) URLs, with optional
   licence, permitted-use and expected SHA-256 metadata. Confirm source rights.
   A password-protected Synology share is **not** a supported direct URL.
2. Select **Find duplicates**. Inspect exact repeats, individual IPs covered by
   CIDR ranges, nested ranges and source/line provenance. The browser shows up
   to 100 findings per category; the downloaded report contains all findings.
3. Explicitly choose **Keep all entries**, **Deduplicate single IPs**, or
   **Deduplicate ranges**. The last option can substantially shrink blocked
   coverage and requires a separate acknowledgement. Choose text, CSV, JSON
   denylist, ipset, nftables or conservative Synology Auto Block output.
4. Download the export and its distinct JSON run report. Review the report's
   warnings, counts, source metadata and output hash. Nothing is imported into
   a firewall automatically.

For repeatable jobs, previous-output comparisons and loss thresholds, keep
using the CLI and TOML configuration. Browser jobs are temporary first runs,
not replacements for scheduled processing. A new analysis removes the previous
job's temporary files; completed jobs expire after 30 minutes or on shutdown.
Uploaded input files are removed as soon as the chosen export succeeds.

## Local safeguards

- Only loopback Host/Origin values are accepted. Mutating requests also require
  a per-server CSRF token; the response carries no permissive CORS headers.
- Source URLs must be HTTP(S), never local paths. The CLI's SSRF protection
  rejects non-public source addresses and unsafe redirects. No private-source
  opt-in is exposed by this UI.
- Request bodies are limited to 50 MiB, total staged sources to 100 MiB, and
  a job to 12 sources. The CLI's per-download and ZIP expansion limits still
  apply. The UI accepts one active job at a time.
- Uploaded names are display labels only; temporary storage uses generated
  names. All untrusted content is rendered as text, never as HTML. Input URLs
  have credentials and query values redacted in reports and errors.
- Exports and reports are kept locally for download, with `Cache-Control:
  no-store`. Temporary jobs are removed on expiry, replacement or shutdown.

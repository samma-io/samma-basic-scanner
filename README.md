# samma-basic-scanner

The base Samma scanner, written in Go. It collects host, network and web facts about one target,
in a stable form, so that two runs can be compared and a change can raise an alert.

Scan only hosts you own or are allowed to test.

```bash
docker run --rm -e TARGET=example.com ghcr.io/samma-io/samma-basic-scanner
```

## Modules

| Module | Compared between runs (`raw.facts`) | Stored only (`raw.info`) |
|---|---|---|
| `dns` | `cname`, `mx`, `ns`, `txt`, `spf`, `dmarc`, `caa` | TTLs |
| `ip` | `ipv4_prefixes` (/24), `ipv6_prefixes` (/48) | exact addresses, the one connected to |
| `ports` | `open` (fixed port list, TCP connect) | the list checked |
| `tls` (443) | `protocols`, `ciphers`, `alpn`, `cert_issuer`, `cert_names`, `cert_key`, `cert_sha256`, `cert_trust` | expiry, days left, serial, subject |
| `ssh` (22) | `banner`, `host_keys` (type and fingerprint) | |
| `redirects` | `http`, `https`: the chain from `/`, without query strings | |
| `headers` | security headers, `server`, `x-powered-by` | all headers except cookies, status |
| `cookies` | `cookies`: name (generated parts masked) and flags, never values | |
| `web` | `script_origins`, `scripts`, `styles`, `sri`, `inline_scripts`, `generator`, `favicon_sha256` | page title |

The web modules request `/`, redirects that stay on the target, and the favicon. They never request
third-party hosts. Bundler file names (`/_next/`, `/chunks/`) are reduced to `*.js`.

## Output

`samma.io/scan/v2`, the same contract as [detect](https://github.com/samma-io/detect): JSON lines on
stdout, NATS when `NATS_ENABLED=true`, and exactly one `kind: run` message at the end.

- `SAMMA-BASIC-FACT-<MODULE>` (INFO): one per module. `raw.facts` is a map of key to a sorted list
  of strings.
- Every other `SAMMA-BASIC-*` id is a problem with a severity.

### Rules for comparing

- A key that is **present and empty** means the thing is gone.
- A key that is **missing** means this run could not tell. Do not report it as a change.
- A module that fails emits nothing; its name and error are in the run message.
- Lists longer than 200 are cut after sorting and named in `raw.truncated`.

## Environment

`TARGET` (required), `SAMMA_IO_ID`, `SAMMA_IO_TAGS`, `SAMMA_IO_JSON`, `SAMMA_IO_SCANNER`,
`SAMMA_RUN_ID`, `NATS_ENABLED`, `NATS_URL`, `NATS_SUBJECT`, `NATS_USER`, `NATS_PASSWORD`,
`WRITE_TO_FILE`, `OUT_DIR`.

Exit codes: 0 succeeded, 1 failed, 2 no target, 143 timed out.

## Limits

No raw sockets, so no ICMP, traceroute or OS fingerprint. The image runs as uid 1000 with a
read-only root filesystem and no capabilities.

## Fingerprint rules

`internal/fingerprint/rules/*.yaml` are embedded in the binary. A rule has matchers (`header`, `cookie`,
`body`, `title`, `generator`, `script`, `favicon`, `notfound_header`, `notfound_body`), each with a regex and
a weight; the rule matches when the weights add up to its threshold (default 100). A named group
`(?P<version>...)` extracts the version. Every rule must carry fixtures (`tests:`), at least one that
matches and one that does not, and `go test` runs them. The result is the fact `technologies`
(sorted `name@version`); confidence and evidence are in `raw.info.matches`.

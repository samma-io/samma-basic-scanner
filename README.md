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

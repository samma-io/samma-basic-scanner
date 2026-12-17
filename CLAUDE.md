# samma-basic-scanner

Build and test (no local Go needed):

    docker run --rm -u $(id -u):$(id -g) -e HOME=/tmp -v $PWD:/src -w /src golang:1.26 sh -c 'gofmt -l . && go vet ./... && go test ./...'
    docker build -t samma-basic-scanner .

Rules:

- **Facts must be deterministic.** Two runs against an unchanged target give byte-identical
  `raw.facts`. No timestamps, counters, durations, nonces or random values there; they go in `raw.info`.
- Changing what a fact key holds, or the port list, alerts every user. Treat facts as a contract.
- Missing key = unknown, empty list = gone. Never turn a failure into an empty list.
- Never put a credential, cookie value or response body in a message.
- Only contact the target (and the resolver and NATS). No third-party hosts.

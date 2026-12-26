# web

The web gateway ([web-gateway.md](../docs/components/web-gateway.md), [#548](https://github.com/GetFelix/ninelives/issues/548)): an address for an app. What is here answers without asking a program anything, and nothing listens yet.

| Call | Does |
|---|---|
| `site::Site::fetched(tar, sha256)` | The files of an address from the tar its decision names, or why it isn't a site |
| `files::answer(site, method, target, if_none_match)` | A browser's request to a file: status, headers, body |
| `live::View`, `live::Follower` | A program's view, and each page that follows it as server-sent events |
| `headers` | What every answer carries |
| `certs::order::obtain` | A checked certificate for a host name, from an authority that speaks ACME, over HTTP-01; `obtain_by` with `Proof::Record` shows the name by DNS-01 instead |
| `certs::dns` | DNS-01's record, which observed records the DNS provider's workload may act on (`read`), and what it sends Cloudflare (`cloudflare`) |
| `request::parse` | A browser's request head, read strictly: what two readers could read two ways is refused |
| `call` | A request under a `calls` path as felixd's call, and its answer as what the browser gets |
| `serve::Gateway` | One connection: files, calls and their answers, and the limits a stranger meets, with the log behind a trait |
| `certs::kept` | Keys and certificates on disk |
| `certs::plan` | Which name is due, and when a failure is tried again |
| `certs::port80` | What port 80 answers |

`nl-web` (`src/bin/nl-web/`) is the service: `nl-web <config.json>` serves every address admission opened (`ninelives:web/open@1`), to anyone, over TLS with each name's certificate from `nl-web-certs`' directory, and sends calls to programs on the log with its own Felix token ([As built](../docs/components/web-gateway.md#as-built-piece-2)). Outside `certs` and that service, everything is a function of its arguments: no socket, no clock, no file. A site's tar and a request's path come from outside the cluster, so both are read with limits, and what is unclear is refused.

```
cargo test
cargo clippy --all-targets -- -D warnings
../scripts/web_certs_test.sh    # certificates from Pebble, in docker
```

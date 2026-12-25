# web

The web gateway ([web-gateway.md](../docs/components/web-gateway.md), [#548](https://github.com/GetFelix/ninelives/issues/548)): an address for an app. What is here answers without asking a program anything, and nothing listens yet.

| Call | Does |
|---|---|
| `site::Site::fetched(tar, sha256)` | The files of an address from the tar its decision names, or why it isn't a site |
| `files::answer(site, method, target, if_none_match)` | A browser's request to a file: status, headers, body |
| `live::View`, `live::Follower` | A program's view, and each page that follows it as server-sent events |
| `headers` | What every answer carries |

Everything is a function of its arguments: no socket, no clock, no file. A site's tar and a request's path come from outside the cluster, so both are read with limits, and what is unclear is refused.

```
cargo test
cargo clippy --all-targets -- -D warnings
```

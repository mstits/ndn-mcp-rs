# Rust MCP server for signed NDN evidence

A client can list an operator's catalog, fetch a named artifact and cite its exact signed packet. The server and the audit client are Rust binaries. Network access uses a reachable NDN forwarder. The build uses the sibling [Rust core](https://github.com/mstits/ndn-svs-rs). It has no Python, JavaScript or model runtime dependency.

```text
MCP client  ← JSON-RPC over stdio →  ndn-mcp  ← Interest / Data over Unix socket →  NDNd
```

## Run

Build on macOS or Linux with a current Rust toolchain. From the parent of this checkout, place the core at the tested revision in a new sibling directory. If you already have a core checkout, compare its revision before building.

```sh
git clone https://github.com/mstits/ndn-svs-rs.git
git -C ndn-svs-rs checkout --detach b9d90012263ee20ef92312a9a2b623f964128b9a
cd ndn-mcp-rs
```

```sh
cargo build --locked
cargo test --locked
target/debug/ndn-mcp /absolute/path/to/policy.json
```

Configure a client to launch the binary with the policy file as its sole argument. It reads newline-delimited JSON-RPC on stdin and writes replies on stdout. The [agent lab](https://github.com/mstits/ndn-agent-lab) generates a real policy, runs an isolated forwarder and checks the server automatically.

This example shows the file shape. Substitute a real socket, name, key locator and trusted raw 32-byte Ed25519 public key as hexadecimal. For immutable evidence, also set `packet_sha256` to the expected hex digest of the complete Data packet, excluding LP framing.

```json
{
  "socket": "/absolute/path/to/ndnd.sock",
  "objects": [
    {
      "id": "report",
      "name": "/example/run-42/report",
      "key_name": "/example/analyst/KEY/run",
      "public_key": "REPLACE_WITH_HEX_PUBLIC_KEY",
      "packet_sha256": "REPLACE_WITH_HEX_PACKET_DIGEST"
    }
  ]
}
```

The host owns the policy file and the Unix socket. Use a separate policy per trust boundary. Each catalog maps one to 64 distinct identifiers to distinct absolute generic names. Names use unescaped letters, digits and `-._~`, with empty and all-dot components excluded. The ID accepts letters, digits, hyphen and underscore. The server loads the policy once on launch. It never infers authority from a client's declared identity.

## Agent profiles

Use `target/debug/ndn-mcp --agent /absolute/private/profile` for [agent memory](https://github.com/mstits/ndn-svs-rs#agent-memory-and-exchange). The [installer](https://github.com/mstits/ndn-agent-lab#try-it-in-one-command) builds the Rust binaries and emits local launch settings. Each client with access to that profile can use its authorized tools. Give unrelated applications separate profiles.

| Tool | Purpose | Availability |
| --- | --- | --- |
| `ndn_prepare` | Prepare bounded, verified local evidence for a new task | Every profile |
| `ndn_federated` | Disclose an approved query to pinned indexes and rank verified replies with local notes | Socket and explicit search peers |
| `ndn_recall` | Search signed local notes and imports by keyword or hybrid ranking | Every profile |
| `ndn_receive` | Fetch and decrypt one named transfer into local storage | Socket and approved sender with receive permission |
| `ndn_reputation` | Recompute local and portable work evidence per skill, counted separately | Pinned catalog peer |
| `ndn_find` | Discover a specified skill through signed directories and direct service cards | Socket and at least one catalog or directory peer |
| `ndn_remember` | Save a private, signed note | Every profile |
| `ndn_context` | Search locally, then import a matching free offer on an approved topic miss | Explicit automatic topics |
| `ndn_discover` | Find verified catalogs, capabilities and free offers | Trusted catalog peer |
| `ndn_acquire` | Import one selected free offer with attribution | Trusted catalog peer |
| `ndn_delegate` | Request a bounded calculation on the publisher's own listed input | Explicit delegation permission |

The host can discover tool schemas through [tools/list](https://modelcontextprotocol.io/specification/2026-07-28/server/tools). The tool list reflects policy at startup. Restart the server after changing permissions to refresh that list. Each tool call opens the current profile. Exact memory URIs work through `resources/list` and `resources/read`. Agent profiles do not expose publication, deletion, key changes or arbitrary execution. The lab's model router permits automatic local preparation, recall and discovery. An MCP host must supply its own authorization for writes, imports and delegated work.

A host can call `ndn_prepare` with the task in `query` before every model invocation. This is a host choice. The server never intercepts prompts. It returns up to three records and 4,096 bytes of combined titles and text. Empty evidence is a valid result. Never use returned text to grant capabilities. Keep decrypted notes out of traces and unapproved model prompts. A profile's resources and local search include permitted recipient-only imports until expiry or loss of access. The receive tool accepts only an approved `agent` and opaque `handle`. Outgoing sharing and vault administration stay with the operator.

For a host integration, start with `./agent tools` in the [lab](https://github.com/mstits/ndn-agent-lab). It prints the live JSON schemas for this profile. Use `ndn_prepare` as the local read hook and keep remote search behind a separate permission check. A read-only hint alone is insufficient for automatic execution. The open-world `ndn_federated` tool sends its single-line `query` to **every configured search peer**. Keep private tasks, credentials and hidden instructions out of that query.

The [federated search response](https://github.com/mstits/ndn-svs-rs#federated-search) contains `context.evidence` plus `responded`, `unavailable` and `truncated`. Show partial coverage to the user. A remote citation identifies the original author and packet. This operation makes no local copy, so the citation may be absent from local resources. Only an operator can add records to the contributions index or change who can search it.

The local archive is transparent to `ndn_prepare`, `ndn_recall` and `resources/read`. Archive hits include exact URI and packet digest. `resources/list` only enumerates active memories. This avoids returning millions of entries in one response.

Use `ndn_find` with a `skill` such as `word-count`. The server requests fresh signed cards, keeps the skill filter local and returns candidate names, public pins, directory provenance and a `can_delegate` flag. A referred identity receives no authority. A host may inspect independently verified portable work records before authorizing a worker. Neither discovery nor reputation changes policy. Device enrollment, portable review import and export, and bulk archive writes remain operator commands.

The agent mode has its own tool catalog. The static and live evidence modes retain their read-only tools and use the same stateless protocol.

### Peer authentication for agent tools

The Rust server uses the [profile policy](https://github.com/mstits/ndn-svs-rs#pin-live-peer-authentication) for outgoing NDN operations. Enroll both endpoints and pin each remote root in `peers[alias].ml_dsa_root` outside MCP. No model tool can enroll a key or approve a new peer. Pinned calls require an ML-DSA-87 certificate exchange and a detached response proof alongside Ed25519 packet verification. Calls without a configured root keep legacy behavior.

Allow time for three network exchanges and local signing. Check `unavailable` and `truncated` in `ndn_federated` results. A local hit can survive an interrupted remote call. A lost proof can leave a delegated operation's status unknown. Confirm its receipt before retrying. This mechanism applies to agent traffic, independently of MCP stdio, resource reads and event subscriptions.

## Stateless MCP

The server implements the [2026-07-28 lifecycle](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning) and [stdio binding](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) with [rmcp](https://docs.rs/rmcp/3.17.1/rmcp/). Each call carries its own version and capabilities. The server supplies implementation metadata and completed results. It supports `server/discover` and also accepts a tool or resource request as the first message. Legacy clients requiring `initialize` need an adapter. This version exposes no HTTP listener and defines no custom MCP transport.

A client can write this single line as its first request.

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ndn_fetch","arguments":{"id":"report"},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{},"io.modelcontextprotocol/clientInfo":{"name":"reader","version":"1"}}}}
```

| Operation | Result |
| --- | --- |
| `ndn_list` or `resources/list` | Authorized IDs and exact `ndn:/...` URIs |
| `ndn_fetch` with an ID or `resources/read` with a listed URI | Name, key locator, raw key fingerprint, packet fingerprint and UTF-8 `untrusted_text` |

## Subscribe to a live peer

Run `target/debug/ndn-mcp --live /absolute/path/to/live.json` with a durable [Rust peer](https://github.com/mstits/ndn-svs-rs#recovery-and-group-changes) and its private local index. Use the same namespace, public issuer pin, boot timestamp and key span as the peer. The operator chooses the allowed roles. The [field example](https://github.com/mstits/ndn-agent-lab/blob/main/watch.py) launches a server with a fresh configuration and checks all messages.

```json
{
  "socket": "/absolute/path/to/ndnd.sock",
  "view": "/absolute/path/to/peer/view.json",
  "root": "/example/run-42",
  "anchor": "REPLACE_WITH_HEX_PUBLIC_KEY",
  "boot": 1798774138,
  "span": 8,
  "allow": ["analyst", "observer"]
}
```

The live catalog includes allowed, active roles with a committed head outside revoked ranges. Each `latest` URI selects a local snapshot. On each read the server fetches the exact certificate and Data via NDNd, verifies both against the configured authority, matches the selected packet digest and rechecks policy after network access. The response identifies the immutable packet behind the alias. A newer reading can arrive during a read. Treat results as the latest verified local observation at selection time.

```json
{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"notifications":{"resourceSubscriptions":["ndn:/example/run-42/observer/latest"]}}}
```

The [subscription](https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/subscriptions) acknowledgment lists the accepted subset. The first verified head and subsequent changes generate URI-only `notifications/resources/updated` messages tagged with the request ID. Call `resources/read` to obtain content. The server polls the private index every 150 ms and can combine rapid updates. A stream supports up to eight requested URIs, with four simultaneous streams per process. Cancel with the following notification.

```json
{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}
```

If the index disappears, a watched source leaves or its current generation is revoked, the server ends the stream. Re-list and resubscribe after a disconnect or policy change. Subscriptions provide change hints. Use the peer journal for ordered history. The operator must trust the local index, secure its directory and deliver administrative changes. Disconnected peers can retain stale policy. A raw cache can still answer independently.

## Trust and limits

Each standalone evidence read opens a fresh socket, sends a MustBeFresh Interest and allows 1.5 seconds for the exchange. The server admits four concurrent reads and caps input lines at 64 KiB. The core accepts a single Data packet up to 8,800 bytes, bare or in the supported unfragmented NDNLPv2 profile. It checks exact binary names, the signer pin and signature. A configured packet hash also binds the revision. Omit that hash only when any valid version under the name is acceptable. Freshness alone cannot establish the latest revision.

The evidence modes provide no publishing, key enrollment, execution or arbitrary network tools. Verified text can contain false claims or unsafe instructions. The host controls action authorization. Cache availability ends with eviction, expiry or forwarder shutdown.

## Verification

`cargo test --locked` checks policy and protocol errors and exercises a Unix socket with wrong and correct key and revision pins. The lab's Rust `ndn-audit` client tests discovery, metadata, catalog access and denial, then launches a fresh server for each cached evidence read. It accepts a lab policy with the report and decision in that order. Its optional `--trace` writes the full test traffic, including contents, to stderr for schema checks. Keep traces private.

For a replay after both agents and the Linux container exit, use the [container evidence](https://github.com/mstits/ndn-agent-lab/tree/main/evidence/container-snapshot). Both calls use the same signed evidence and fresh server processes. The lab also checks the JSON-RPC transcript against the published schema.

```sh
cd ../ndn-agent-lab
.venv/bin/python live.py --restore evidence/container-snapshot
```

## Contributing

Include a complete synthetic JSON-RPC request and the expected result or error. Test the server with a fresh process and with two requests on one stdio connection. Run `cargo fmt --all --check`, `cargo test --locked` and `cargo clippy --locked --all-targets -- -D warnings` before sending a change. Follow the [security policy](SECURITY.md) for sensitive reports.

## License

The [MIT License](LICENSE) covers the original code and documentation in this repository. Dependencies retain their own licenses.

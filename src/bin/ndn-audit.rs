//! Interoperability check for the agent lab. Use an independent JSON-RPC wire
//! client so the test observes actual stdio messages, including all metadata.
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
};

const VERSION: &str = "2026-07-28";
const INFO: &str = "io.modelcontextprotocol/serverInfo";
const PROTOCOL: &str = "io.modelcontextprotocol/protocolVersion";
const CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";

struct Client {
    child: Child,
    output: BufReader<ChildStdout>,
    id: u32,
}

impl Client {
    fn start(policy: &Path) -> Self {
        let server = std::env::current_exe().unwrap().with_file_name("ndn-mcp");
        let mut child = Command::new(server)
            .arg(policy)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("cannot start ndn-mcp");
        let output = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            output,
            id: 0,
        }
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        let request = json!({"jsonrpc":"2.0", "id":self.id, "method":method, "params":params});
        writeln!(self.child.stdin.as_mut().unwrap(), "{request}").unwrap();
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        let response: Value = serde_json::from_str(&line).expect("expected one JSON-RPC reply");
        if std::env::args_os()
            .nth(2)
            .is_some_and(|flag| flag == "--trace")
        {
            eprintln!("{request}");
            eprintln!("{response}");
        }
        assert_eq!(response["jsonrpc"], "2.0");
        assert_eq!(response["id"], self.id);
        response
    }

    fn call(&mut self, method: &str, mut params: Value) -> Value {
        params["_meta"] = json!({
            (PROTOCOL):VERSION, (CAPABILITIES):{},
            "io.modelcontextprotocol/clientInfo":{"name":"ndn-audit","version":env!("CARGO_PKG_VERSION")}
        });
        let response = self.request(method, params);
        assert!(response.get("error").is_none(), "{response}");
        let result = &response["result"];
        assert_eq!(result["resultType"], "complete");
        assert_eq!(result["_meta"][INFO]["name"], "ndn-mcp");
        if method != "tools/call" {
            assert_eq!(result["ttlMs"], 0);
            assert!(matches!(
                result["cacheScope"].as_str(),
                Some("private" | "public")
            ));
        }
        result.clone()
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.child.stdin.take();
        let _ = self.child.wait();
    }
}

fn main() {
    let path = std::env::args_os()
        .nth(1)
        .expect("usage: ndn-audit POLICY.json [--trace]");
    let path = Path::new(&path);
    let policy: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let objects = policy["objects"].as_array().unwrap();
    assert_eq!(objects.len(), 2);
    let mut client = Client::start(path);
    let discovery = client.call("server/discover", json!({}));
    assert_eq!(discovery["supportedVersions"], json!([VERSION]));
    let tools = client.call("tools/list", json!({}));
    let tools = tools["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);
    for name in ["ndn_list", "ndn_fetch"] {
        assert!(
            tools
                .iter()
                .any(|t| t["name"] == name && t["annotations"]["readOnlyHint"] == true)
        );
    }
    let catalog = client.call("tools/call", json!({"name":"ndn_list","arguments":{}}));
    let resources = client.call("resources/list", json!({}));
    for (idx, obj) in objects.iter().enumerate() {
        let uri = format!("ndn:{}", obj["name"].as_str().unwrap());
        assert_eq!(resources["resources"][idx]["uri"], uri);
        assert_eq!(
            catalog["structuredContent"]["objects"][idx],
            json!({"id": obj["id"], "uri": uri})
        );
    }
    let denied = client.call(
        "tools/call",
        json!({"name":"ndn_fetch","arguments":{"id":"/localhost/nfd/status"}}),
    );
    assert_eq!(denied["isError"], true);
    assert!(denied.get("structuredContent").is_none());
    drop(client);

    // No discovery, initialize, prior request, or inherited process memory for either fetch.
    let report = Client::start(path).call(
        "tools/call",
        json!({"name":"ndn_fetch","arguments":{"id":"report"}}),
    );
    assert_eq!(report["isError"], false, "{report}");
    let report = &report["structuredContent"];
    let decision = Client::start(path).call(
        "resources/read",
        json!({"uri":resources["resources"][1]["uri"]}),
    );
    let decision: Value =
        serde_json::from_str(decision["contents"][0]["text"].as_str().unwrap()).unwrap();
    for (object, record) in objects.iter().zip([report, &decision]) {
        for field in ["packet_sha256", "name", "key_name"] {
            assert_eq!(object[field], record[field]);
        }
    }
    let verdict: Value =
        serde_json::from_str(decision["untrusted_text"].as_str().unwrap()).unwrap();
    assert_eq!(verdict["accepted"], true);
    assert_eq!(verdict["reportSha256"], report["packet_sha256"]);
    println!(
        "{}",
        json!({
            "server":discovery["_meta"][INFO]["name"],"protocol":VERSION,
            "tools":["ndn_list","ndn_fetch"],"unknownIdRejected":true,
            "verifiedAfterAgentExit":[report["name"],decision["name"]],
            "independentReadProcesses":2,
        })
    );
}

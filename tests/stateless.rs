use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

#[test]
fn each_request_is_self_contained() {
    let mut server = Command::new(env!("CARGO_BIN_EXE_ndn-mcp"))
        .arg("tests/fixture.json")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = server.stdin.take().unwrap();
    let mut output = BufReader::new(server.stdout.take().unwrap());
    let mut id = 0;
    let mut invoke = |method, params| {
        id += 1;
        let msg = json!({"jsonrpc":"2.0","method":method,"params":params,"id":id});
        writeln!(input, "{msg}").unwrap();
        let mut line = String::new();
        output.read_line(&mut line).unwrap();
        let res: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(res["id"], id);
        res
    };
    let version = "io.modelcontextprotocol/protocolVersion";
    let caps = "io.modelcontextprotocol/clientCapabilities";
    let meta = json!({(version):"2026-07-28",(caps):{}});
    let params = json!({"_meta":meta});
    assert_eq!(
        invoke("tools/list", params.clone())["result"]["tools"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    for bad in [
        json!({}),
        json!({"_meta":{(version):"2026-07-28"}}),
        json!({"_meta":{(caps):{}}}),
    ] {
        assert_eq!(invoke("tools/list", bad)["error"]["code"], -32602);
    }
    for v in ["2025-11-25", "2099-01-01"] {
        let rejected = invoke("server/discover", json!({"_meta":{(version):v,(caps):{}}}));
        assert_eq!(rejected["error"]["code"], -32022);
        assert_eq!(
            rejected["error"]["data"],
            json!({"requested":v,"supported":["2026-07-28"]})
        );
    }
    assert_eq!(
        invoke(
            "initialize",
            json!({"protocolVersion":"2025-11-25","capabilities":{},
        "clientInfo":{"name":"legacy","version":"0"}})
        )["error"]["code"],
        -32601
    );
    assert_eq!(invoke("ping", params.clone())["error"]["code"], -32601);
    let denied = invoke("resources/read", json!({"_meta":meta,"uri":"ndn:/other"}));
    assert_eq!(denied["error"]["code"], -32602);
    let discovery = invoke("server/discover", params);
    assert_eq!(
        discovery["result"]["supportedVersions"],
        json!(["2026-07-28"])
    );
    assert_eq!(discovery["result"]["resultType"], "complete");
    drop(input);
    assert!(server.wait().unwrap().success());
}

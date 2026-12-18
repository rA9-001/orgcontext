use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_orgctx");

fn path(p: &str) -> String {
    format!("{}/{p}", env!("CARGO_MANIFEST_DIR"))
}

fn orgctx(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN).arg("--standards").arg(path("examples/standards.yaml")).args(args).output().unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8(out.stdout).unwrap(), String::from_utf8(out.stderr).unwrap())
}

#[test]
fn validates_the_standards_file() {
    let (code, out, _) = orgctx(&["validate"]);
    assert_eq!(code, 0);
    assert!(out.contains("valid (2 environments, 7 naming rules, 3 modules)"), "{out}");

    let bad = std::env::temp_dir().join(format!("orgctx-bad-{}.yaml", std::process::id()));
    let text = std::fs::read_to_string(path("examples/standards.yaml")).unwrap().replace("locations: [westeurope]", "locations: [eastus]");
    std::fs::write(&bad, text).unwrap();
    let out = Command::new(BIN).args(["--standards", bad.to_str().unwrap(), "validate"]).output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("location eastus has no entry in naming.regionCodes"));
    let _ = std::fs::remove_file(bad);
}

#[test]
fn suggests_names() {
    assert_eq!(orgctx(&["name", "Microsoft.Storage/storageAccounts", "--app", "Shop-1", "--env", "prod"]).1.trim(), "stshop1prdweu");
    assert_eq!(orgctx(&["name", "Microsoft.Web/sites", "--app", "shop", "--env", "prod", "--location", "northeurope"]).1.trim(), "app-shop-prd-neu");
    let (code, _, err) = orgctx(&["name", "Microsoft.KeyVault/vaults", "--app", "averyveryverylongname", "--env", "dev"]);
    assert_eq!(code, 1);
    assert!(err.contains("allows 24"), "{err}");
}

#[test]
fn checks_an_ai_generated_deployment() {
    let (code, out, _) = orgctx(&["check", &path("tests/fixtures/whatif_ai_generated.json"), "--env", "prod", "-f", "json"]);
    assert_eq!(code, 2, "high-severity violations fail the check");
    let findings: Vec<Value> = serde_json::from_str(&out).unwrap();
    let mut rules: Vec<(String, String)> = findings
        .iter()
        .map(|f| (f["rule"].as_str().unwrap().to_string(), f["address"].as_str().unwrap().rsplit('/').next().unwrap().to_string()))
        .collect();
    rules.sort();
    let expected = [
        ("location", "stshopprod"),
        ("naming", "stshopprod"),
        ("private-endpoint-required", "stshopprod"),
        ("public-access", "stshopprod"),
        ("reference-dns-zone", "default"),
        ("reference-dns-zone", "privatelink.vaultcore.azure.net"),
        ("reference-hub", "to-legacy"),
        ("reference-log-analytics", "diag"),
        ("reference-log-analytics", "log-shop"),
        ("required-tags", "stshopprod"),
        ("sku", "asp-shop-prd-weu"),
        ("tag-value", "log-shop"),
    ];
    assert_eq!(rules, expected.map(|(a, b)| (a.to_string(), b.to_string())));
    assert!(!out.contains("app-api-prd-weu"), "compliant resources have no findings");

    let (_, text, _) = orgctx(&["check", &path("tests/fixtures/whatif_ai_generated.json"), "--env", "prod", "-f", "azure"]);
    assert!(text.contains("##vso[task.logissue type=error]HIGH"));
}

#[test]
fn writes_the_ai_instruction_file() {
    let out_file = std::env::temp_dir().join(format!("orgctx-{}/copilot-instructions.md", std::process::id()));
    let (code, _, _) = orgctx(&["instructions", "--out", out_file.to_str().unwrap()]);
    assert_eq!(code, 0);
    let md = std::fs::read_to_string(&out_file).unwrap();
    for part in [
        "# Contoso Azure infrastructure standards",
        "vnet-hub-prd-weu",
        "| Microsoft.Storage/storageAccounts | `stshopdevweu` (max 24 chars) |",
        "Every resource needs: `owner`, `costCenter`, `environment`.",
        "`br:contosoacr.azurecr.io/bicep/storage-account:2.1`",
        "PSRule",
    ] {
        assert!(md.contains(part), "missing {part:?} in\n{md}");
    }
    let _ = std::fs::remove_dir_all(out_file.parent().unwrap());
}

struct Client {
    stdin: std::process::ChildStdin,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Client {
    fn notify(&mut self, method: &str) {
        writeln!(self.stdin, "{}", json!({"jsonrpc": "2.0", "method": method})).unwrap();
    }

    fn call(&mut self, id: u64, method: &str, params: Value) -> Value {
        writeln!(self.stdin, "{}", json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).unwrap();
        let reply: Value = serde_json::from_str(&self.lines.next().unwrap().unwrap()).unwrap();
        assert_eq!(reply["id"], id);
        reply
    }
}

/// Talks to the MCP server the way an AI assistant does.
#[test]
fn mcp_server_answers_an_assistant() {
    let mut child = Command::new(BIN)
        .args(["--standards", &path("examples/standards.yaml"), "mcp"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut c = Client { stdin: child.stdin.take().unwrap(), lines: BufReader::new(child.stdout.take().unwrap()).lines() };
    let mut call = |id: u64, method: &str, params: Value| c.call(id, method, params);

    let init = call(1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}}));
    assert_eq!(init["result"]["serverInfo"]["name"], "orgctx");
    assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

    let tools = call(2, "tools/list", json!({}));
    let names: Vec<&str> = tools["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["get_standards", "resolve_reference", "suggest_name", "list_modules", "check_deployment"]);

    let text = |r: &Value| r["result"]["content"][0]["text"].as_str().unwrap().to_string();
    let hub = call(3, "tools/call", json!({"name": "resolve_reference", "arguments": {"kind": "hubVnet", "environment": "prod"}}));
    assert!(text(&hub).ends_with("/virtualNetworks/vnet-hub-prd-weu"));

    let name = call(4, "tools/call", json!({"name": "suggest_name", "arguments": {"resourceType": "Microsoft.KeyVault/vaults", "app": "shop", "environment": "prod"}}));
    assert_eq!(text(&name), "kv-shop-prd-weu");

    let modules = call(5, "tools/call", json!({"name": "list_modules", "arguments": {"resourceType": "microsoft.web/sites"}}));
    assert!(text(&modules).contains("web-app:3.0"));

    let check = call(6, "tools/call", json!({"name": "check_deployment", "arguments": {
        "environment": "prod", "whatIfPath": path("tests/fixtures/whatif_ai_generated.json")}}));
    assert!(text(&check).contains("private-endpoint-required"));

    let bad = call(7, "tools/call", json!({"name": "resolve_reference", "arguments": {"kind": "firewall", "environment": "prod"}}));
    assert_eq!(bad["result"]["isError"], true);
    assert!(text(&bad).contains("known: hubVnet, logAnalytics, privateDnsZones"));

    let unknown = call(8, "resources/list", json!({}));
    assert_eq!(unknown["error"]["code"], -32601);

    c.notify("notifications/initialized"); // notifications get no reply...
    let after = c.call(9, "ping", json!({})); // ...so the next reply is the ping's
    assert_eq!(after["result"], json!({}));
    drop(c);
    assert!(child.wait().unwrap().success());
}

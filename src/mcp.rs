//! A minimal MCP server (JSON-RPC 2.0 over stdio, one message per line) that lets AI
//! assistants ask about the organization's standards. Deterministic: no AI inside.

use crate::standards::Standards;
use crate::{check, instructions, naming};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

fn tools() -> Value {
    json!([
        {
            "name": "get_standards",
            "description": "The organization's Azure standards (shared resources, naming, tags, network rules, approved modules) as Markdown. Read this before writing Bicep or Terraform.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "resolve_reference",
            "description": "Resource id of a shared platform resource to use, e.g. kind 'hubVnet', 'logAnalytics' or 'privateDnsZones' in environment 'prod'.",
            "inputSchema": { "type": "object", "required": ["kind", "environment"], "properties": {
                "kind": { "type": "string" }, "environment": { "type": "string" } } }
        },
        {
            "name": "suggest_name",
            "description": "The name a new resource must get under the naming convention.",
            "inputSchema": { "type": "object", "required": ["resourceType", "app", "environment"], "properties": {
                "resourceType": { "type": "string", "description": "ARM type, e.g. Microsoft.Storage/storageAccounts" },
                "app": { "type": "string" }, "environment": { "type": "string" }, "location": { "type": "string" } } }
        },
        {
            "name": "list_modules",
            "description": "Approved internal Bicep modules, optionally for one resource type. Prefer these over writing resources by hand.",
            "inputSchema": { "type": "object", "properties": { "resourceType": { "type": "string" } } }
        },
        {
            "name": "check_deployment",
            "description": "Checks a Bicep what-if result (JSON from `az deployment ... what-if --no-pretty-print`) against the standards.",
            "inputSchema": { "type": "object", "required": ["environment"], "properties": {
                "environment": { "type": "string" },
                "whatIfPath": { "type": "string", "description": "Path to the what-if JSON file" },
                "whatIfJson": { "type": "string", "description": "The what-if JSON itself" } } }
        }
    ])
}

fn arg<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing argument '{key}'"))
}

/// Runs one tool; `Err` becomes a tool error the assistant can read.
pub fn call_tool(s: &Standards, name: &str, args: &Value) -> Result<String, String> {
    match name {
        "get_standards" => Ok(instructions::render(s)),
        "resolve_reference" => {
            let (kind, env) = (arg(args, "kind")?, arg(args, "environment")?);
            let e = s.environment(env).map_err(|e| e.to_string())?;
            e.references.get(kind).cloned().ok_or_else(|| {
                format!("no '{kind}' reference for {env}; known: {}", e.references.keys().cloned().collect::<Vec<_>>().join(", "))
            })
        }
        "suggest_name" => naming::suggest(s, arg(args, "resourceType")?, arg(args, "app")?, arg(args, "environment")?, args.get("location").and_then(Value::as_str))
            .map_err(|e| e.to_string()),
        "list_modules" => {
            let filter = args.get("resourceType").and_then(Value::as_str);
            let modules: Vec<&crate::standards::Module> =
                s.modules.iter().filter(|m| filter.is_none_or(|f| m.resource_type.eq_ignore_ascii_case(f))).collect();
            Ok(serde_json::to_string_pretty(&modules).unwrap_or_default())
        }
        "check_deployment" => {
            let env = arg(args, "environment")?;
            let bytes = match (args.get("whatIfJson").and_then(Value::as_str), args.get("whatIfPath").and_then(Value::as_str)) {
                (Some(j), _) => j.as_bytes().to_vec(),
                (None, Some(p)) => std::fs::read(p).map_err(|e| format!("reading {p}: {e}"))?,
                _ => return Err("pass whatIfPath or whatIfJson".into()),
            };
            let set = plansentry::input::parse(&bytes, plansentry::input::InputKind::Whatif, false).map_err(|e| e.to_string())?;
            let findings = check::check(s, &set, env).map_err(|e| e.to_string())?;
            Ok(if findings.is_empty() {
                "No violations of the standards.".to_string()
            } else {
                serde_json::to_string_pretty(&findings).unwrap_or_default()
            })
        }
        other => Err(format!("unknown tool {other}")),
    }
}

/// Answers one JSON-RPC message; `None` for notifications.
pub fn handle(s: &Standards, msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result = match msg.get("method").and_then(Value::as_str).unwrap_or_default() {
        "initialize" => json!({
            "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or("2025-06-18"),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "orgctx", "version": env!("CARGO_PKG_VERSION") },
            "instructions": format!(
                "Standards of {}. Call get_standards before writing infrastructure code, use resolve_reference for shared resources and suggest_name for names.",
                s.organization
            )
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools() }),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or_default();
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let (text, is_error) = match call_tool(s, name, &args) {
                Ok(t) => (t, false),
                Err(e) => (e, true),
            };
            json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
        }
        method => {
            return Some(json!({ "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": format!("method not found: {method}") } }));
        }
    };
    Some(json!({ "jsonrpc": "2.0", "id": id, "result": result }))
}

pub fn serve(s: &Standards) -> anyhow::Result<()> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(s, &msg),
            Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": format!("parse error: {e}") } })),
        };
        if let Some(r) = reply {
            writeln!(stdout, "{r}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

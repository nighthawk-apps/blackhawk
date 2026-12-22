//! Bounded stdio JSON-RPC 2.0 server implementing the Model Context Protocol (MCP).

use std::io::{self, BufRead, Read, Write};

use serde::Deserialize;
use serde_json::{json, Map, Value};

use crate::backend::DarkfiBackend;
use crate::policy::MAX_MCP_LINE_BYTES;
use crate::tools::{
    dispatch_tool, read_resource, resource_definitions, tool_definitions, ToolDispatchResult,
};

/// MCP protocol revisions supported by `blackhawk-mcp`, newest first.
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] =
    &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// Short guide that hosts add to the model's context after `initialize`.
const INSTRUCTIONS: &str = "DarkFi network and local wallet tools. Start with darkfi_network_info. \
With a wallet, wait until darkfi_wallet_sync_status reports synced=true before trusting balances or \
sending. The wallet syncs by trial decryption on this machine, the standard method; UnifOMR is \
experimental. Amounts are decimal strings, 1 DRK = 100000000 atomic units. Never repeat a transfer \
after a timeout or error without checking darkfi_wallet_transactions first.";

const JSONRPC_PARSE_ERROR: i64 = -32700;
const JSONRPC_INVALID_REQUEST: i64 = -32600;
const JSONRPC_METHOD_NOT_FOUND: i64 = -32601;
const JSONRPC_INVALID_PARAMS: i64 = -32602;

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: Option<String>,
    params: Option<Value>,
}

/// Stdio JSON-RPC 2.0 MCP server dispatching to a [`DarkfiBackend`].
pub struct McpServer<B: DarkfiBackend> {
    backend: B,
}

impl<B: DarkfiBackend> McpServer<B> {
    /// Wrap a backend in an MCP protocol server.
    pub fn new(backend: B) -> Self {
        Self { backend }
    }

    /// Borrow the underlying backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Handle one JSON-RPC line, returning `None` when nothing needs an answer.
    ///
    /// Protocol `2025-03-26` requires servers to accept batches, so a JSON array
    /// is answered with an array.
    pub fn handle_message(&self, line: &str) -> Option<Value> {
        match serde_json::from_str::<Value>(line) {
            Ok(Value::Array(batch)) if !batch.is_empty() => {
                let replies: Vec<Value> = batch
                    .into_iter()
                    .filter_map(|msg| self.handle_request(msg))
                    .collect();
                (!replies.is_empty()).then_some(Value::Array(replies))
            }
            Ok(msg) => self.handle_request(msg),
            Err(e) => Some(error_response(
                Value::Null,
                JSONRPC_PARSE_ERROR,
                &format!("invalid JSON: {e}"),
            )),
        }
    }

    fn handle_request(&self, msg: Value) -> Option<Value> {
        // serde reads an array as a struct field by field, so check first.
        let parsed = if msg.is_object() {
            serde_json::from_value::<JsonRpcRequest>(msg).map_err(|e| e.to_string())
        } else {
            Err("expected an object".to_string())
        };
        let req = match parsed {
            Ok(r) => r,
            Err(e) => {
                return Some(error_response(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &format!("invalid request: {e}"),
                ));
            }
        };

        let is_notification = req.id.is_none();
        let id = req.id.clone().unwrap_or(Value::Null);

        if req.jsonrpc.as_deref() != Some("2.0") {
            return Some(error_response(
                id,
                JSONRPC_INVALID_REQUEST,
                "jsonrpc field must be \"2.0\"",
            ));
        }
        let Some(method) = req.method.as_deref() else {
            return Some(error_response(
                id,
                JSONRPC_INVALID_REQUEST,
                "missing request method",
            ));
        };

        if method == "notifications/initialized"
            || (is_notification && method.starts_with("notifications/"))
        {
            return None;
        }
        if is_notification {
            return None;
        }

        let resp = match method {
            "initialize" => self.handle_initialize(id, req.params.as_ref()),
            "ping" => ok_response(id, json!({})),
            "tools/list" => ok_response(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(id, req.params.as_ref()),
            "resources/list" => ok_response(id, json!({ "resources": resource_definitions() })),
            "resources/read" => self.handle_resources_read(id, req.params.as_ref()),
            other => error_response(
                id,
                JSONRPC_METHOD_NOT_FOUND,
                &format!("method `{other}` not found"),
            ),
        };
        Some(resp)
    }

    /// Process newline-delimited JSON-RPC messages from `reader` and write responses to `writer`.
    ///
    /// Reads each line using a hard byte bound ([`MAX_MCP_LINE_BYTES`]) before allocating so an
    /// oversized line cannot cause unbounded heap growth, drains the rest of an oversized line to
    /// the newline boundary, emits `-32600`, and continues serving subsequent lines.
    pub fn run_stdio<R: BufRead, W: Write>(&self, mut reader: R, mut writer: W) -> io::Result<()> {
        let mut buf = Vec::with_capacity(4096);
        loop {
            buf.clear();
            let read_bytes = (&mut reader)
                .take((MAX_MCP_LINE_BYTES + 1) as u64)
                .read_until(b'\n', &mut buf)?;
            if read_bytes == 0 {
                break;
            }

            if buf.len() > MAX_MCP_LINE_BYTES {
                if !buf.ends_with(b"\n") {
                    drain_until_newline(&mut reader)?;
                }
                let err = error_response(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    &format!("request exceeds maximum line size of {MAX_MCP_LINE_BYTES} bytes"),
                );
                write_json_line(&mut writer, &err)?;
                continue;
            }

            let line = match std::str::from_utf8(&buf) {
                Ok(s) => s.trim(),
                Err(_) => {
                    let err = error_response(
                        Value::Null,
                        JSONRPC_PARSE_ERROR,
                        "request must be valid UTF-8",
                    );
                    write_json_line(&mut writer, &err)?;
                    continue;
                }
            };

            if line.is_empty() {
                continue;
            }

            if let Some(resp) = self.handle_message(line) {
                write_json_line(&mut writer, &resp)?;
            }
        }
        Ok(())
    }

    fn handle_initialize(&self, id: Value, params: Option<&Value>) -> Value {
        let requested_version = params
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("protocolVersion"))
            .and_then(|v| v.as_str());

        let negotiated_version = match requested_version {
            Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
            _ => SUPPORTED_PROTOCOL_VERSIONS[0],
        };

        ok_response(
            id,
            json!({
                "protocolVersion": negotiated_version,
                "capabilities": {
                    "tools": {
                        "listChanged": false
                    },
                    "resources": {
                        "subscribe": false,
                        "listChanged": false
                    }
                },
                "serverInfo": {
                    "name": "blackhawk-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": INSTRUCTIONS
            }),
        )
    }

    fn handle_tools_call(&self, id: Value, params: Option<&Value>) -> Value {
        let Some(obj) = params.and_then(|v| v.as_object()) else {
            return error_response(
                id,
                JSONRPC_INVALID_PARAMS,
                "tools/call params must be an object",
            );
        };
        let Some(name) = obj.get("name").and_then(|v| v.as_str()) else {
            return error_response(
                id,
                JSONRPC_INVALID_PARAMS,
                "tools/call requires string `name`",
            );
        };

        let empty_args = Map::new();
        let args = match obj.get("arguments") {
            None | Some(Value::Null) => &empty_args,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return error_response(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tools/call `arguments` must be an object",
                );
            }
        };

        match dispatch_tool(&self.backend, name, args) {
            ToolDispatchResult::Success(val) => {
                let text = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                ok_response(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": text }],
                        "structuredContent": val,
                        "isError": false
                    }),
                )
            }
            ToolDispatchResult::ToolError(msg) | ToolDispatchResult::InvalidParams(msg) => {
                ok_response(
                    id,
                    json!({
                        "content": [{ "type": "text", "text": msg }],
                        "isError": true
                    }),
                )
            }
            ToolDispatchResult::UnknownTool(msg) => {
                error_response(id, JSONRPC_INVALID_PARAMS, &msg)
            }
        }
    }

    fn handle_resources_read(&self, id: Value, params: Option<&Value>) -> Value {
        let Some(uri) = params
            .and_then(|v| v.as_object())
            .and_then(|m| m.get("uri"))
            .and_then(|v| v.as_str())
        else {
            return error_response(
                id,
                JSONRPC_INVALID_PARAMS,
                "resources/read requires string `uri`",
            );
        };

        match read_resource(&self.backend, uri) {
            Ok(result) => ok_response(id, result),
            Err(msg) => error_response(id, JSONRPC_INVALID_PARAMS, &msg),
        }
    }
}

fn drain_until_newline<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            reader.consume(pos + 1);
            break;
        }
        let len = avail.len();
        reader.consume(len);
    }
    Ok(())
}

fn write_json_line<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

fn ok_response(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn error_response(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

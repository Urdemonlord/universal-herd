use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Protocol version. Bumped 1.0 -> 1.1 when the G1 (park/link) and G4
/// (services) methods were added, 1.1 -> 1.2 for the G2 (isolate) and
/// G3 (secure) methods, 1.2 -> 1.3 for the PR-1 proxy methods, 1.3
/// -> 1.4 for the PR-2 DNS methods, 1.4 -> 1.5 for the
/// `system.shutdown` method, 1.5 -> 1.6 for the PR-3 TLS
/// termination (`proxy.start` tls_port) and trust methods, and 1.6
/// -> 1.7 for the PR-A runtime install/uninstall methods and the
/// `runtimes.list` `source`/`defaults` fields, and 1.7 -> 1.8 for
/// the PR-B `runtimes.use`/`runtimes.which` methods, and 1.8 ->
/// 1.9 for the PR-C `projects.serve`/`projects.unserve` methods
/// and the `projects.list` `serving` field, and 1.9 -> 1.10 for
/// the managed database methods (`db.*`) and the `db_services`
/// table, and 1.10 -> 1.11 for the Redis database service
/// (`db.install redis`, Redis backup/restore without a
/// `database` parameter, `db.connection` for redis), and
/// 1.11 -> 1.12 for the `db.wire_env` method, and 1.12 ->
/// 1.13 for the `mail.*` methods (Mailpit SMTP sink,
/// `mail.install`/`mail.wire_env`), and 1.13 -> 1.14 for the
/// `share.*` methods (Cloudflare Quick Tunnel sharing,
/// `share.start`/`share.stop`/`share.list`/`share.url`/
/// `share.status`), and 1.14 -> 1.15 for the `dumps.*`
/// methods (dump viewer, `dumps.capture`/`dumps.list`/
/// `dumps.clear`/`dumps.status`), and 1.15 -> 1.16 for the
/// Expose share provider (`share.set_token`, the expose
/// `provider`/`server`/`subdomain`/`basic_auth` params, and
/// the per-provider `share.status` shape), 1.16 -> 1.17 for
/// generic serve (Node.js projects in `projects.serve`, the
/// `command`/`port`/`warning` result fields, the
/// `projects.list` `serve_command` field, and the service
/// `env` in `services.list`), 1.17 -> 1.18 for the log
/// tail `offset`/`next_offset`/`truncated` fields in
/// `services.logs`, and 1.18 -> 1.19 for the managed
/// search and storage methods (`search.*` Meilisearch,
/// `storage.*` MinIO-compatible object storage), and
/// 1.19 -> 1.20 for the DB admin methods
/// (`db.admin_install`/`db.admin_uninstall`/
/// `db.admin_start`/`db.admin_stop`/`db.admin_status`/
/// `db.admin_config`, Adminer on loopback 8081 with a
/// generated `herd_admin` database user), and 1.20 ->
/// 1.21 for the per-project Reverb methods
/// (`reverb.status`/`reverb.start`/`reverb.stop`/
/// `reverb.wire_env`, Laravel Reverb on loopback with an
/// auto-shifted port, plus the `projects.list` `reverb`
/// field), and 1.21 -> 1.22 for the managed MongoDB
/// methods (`mongo.install`/`mongo.uninstall`/
/// `mongo.start`/`mongo.stop`/`mongo.status`/
/// `mongo.config`/`mongo.wire_env`, MongoDB Community on
/// loopback 27017 without auth, wire writes
/// `MONGODB_URI` only); see BSD:
/// method or field changes must raise the protocol version, not
/// just the app version.
pub const PROTOCOL_VERSION: &str = "1.22";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub jsonrpc: String,
    pub id: Value,
    pub method: String,
    #[serde(default)]
    pub params: Value,
    pub token: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Response {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
}

impl Response {
    pub fn success(id: Value, result: Value) -> Self {
        Self { jsonrpc: "2.0".into(), id, result: Some(result), error: None }
    }

    pub fn error(id: Value, code: i32, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(RpcError { code, message: message.into() }),
        }
    }
}

#![cfg_attr(windows, windows_subsystem = "windows")]
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::{BufRead, Read, Write},
    process::Command,
    net::{Ipv4Addr, SocketAddr, TcpStream},
    time::Duration,
};
use tiny_http::{Header, Method, Response, Server};

const LISTEN: &str = "127.0.0.1:1001";
const MAX_BODY: usize = 2 * 1024 * 1024;

#[derive(serde::Deserialize)]
struct Endpoint {
    port: u16,
    token: String,
}

fn main() {
    if std::env::args().any(|a| a == "--uninstall-startup") { uninstall_startup(); return; }
    if let Err(e) = install_startup() { log(&format!("Startup registration failed: {e}")); }
    log(&format!("IDM2MDM Bridge 0.1.0 starting; listener {LISTEN}"));
    let server = match Server::http(LISTEN) {
        Ok(s) => s,
        Err(e) => {
            log(&format!("Cannot listen on {LISTEN}: {e}. Close IDM's local integration server if it owns port 1001."));
            std::process::exit(1);
        }
    };

    for mut request in server.incoming_requests() {
        let method = request.method().clone();
        let path = request.url().to_owned();

        if method == Method::Options {
            let _ = request.respond(cors_response(String::new()));
            continue;
        }

        if method != Method::Post || !path.starts_with("/client/") {
            let _ = request.respond(cors_response("unsupported endpoint".into()).with_status_code(404));
            continue;
        }

        let mut body = Vec::new();
        let read_result = request.as_reader().take((MAX_BODY + 1) as u64).read_to_end(&mut body);
        let response = match read_result {
            Ok(_) if body.len() > MAX_BODY => "request too large".to_owned(),
            Ok(_) => match parse_idm_message(&body) {
                Ok(message) => match forward_to_mdm(&message) {
                    Ok(()) => message.ack,
                    Err(e) => {
                        log(&format!("MDM forwarding failed: {e}"));
                        format!("MSG#{}#13#1#{}:0;", message.sequence, message.sequence)
                    }
                },
                Err(e) => {
                    log(&format!("IDM protocol parse failed: {e}"));
                    "ERR#invalid-message".to_owned()
                }
            },
            Err(e) => format!("ERR#read-body:{e}"),
        };
        let _ = request.respond(cors_response(response));
    }
}

fn cors_response(body: String) -> Response<std::io::Cursor<Vec<u8>>> {
    let mut response = Response::from_string(body);
    for (name, value) in [
        ("Access-Control-Allow-Origin", "*"),
        ("Access-Control-Allow-Methods", "POST, OPTIONS"),
        ("Access-Control-Allow-Headers", "Content-Type"),
        ("Access-Control-Allow-Private-Network", "true"),
        ("Cache-Control", "no-store"),
    ] {
        if let Ok(h) = Header::from_bytes(name, value) {
            response.add_header(h);
        }
    }
    response
}

struct IdmMessage {
    sequence: String,
    fields: HashMap<u32, String>,
    size: Option<u64>,
    ack: String,
}

fn parse_idm_message(body: &[u8]) -> Result<IdmMessage, String> {
    let text = std::str::from_utf8(body).map_err(|e| format!("body is not UTF-8: {e}"))?;
    let (prefix, payload) = text.split_once(',').ok_or("missing IDM field separator")?;
    if !prefix.starts_with("MSG#") {
        return Err("missing MSG header".into());
    }
    let sequence = prefix.split('#').nth(1).ok_or("missing sequence")?.to_owned();
    if sequence.is_empty() || !sequence.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid sequence".into());
    }

    let size = prefix.rsplit_once('#').and_then(|(_, tail)| tail.split(':').nth(7)).and_then(|s| s.parse::<u64>().ok());
    let fields = parse_length_fields(payload.as_bytes())?;
    let ack = format!("MSG#{sequence}#13#1#{sequence}:3;");
    Ok(IdmMessage { sequence, fields, size, ack })
}

// IDM's field values are byte-length-prefixed: key=byte_count:value.
// Reading by byte count (rather than splitting on commas) keeps URLs, headers and names intact.
fn parse_length_fields(input: &[u8]) -> Result<HashMap<u32, String>, String> {
    let mut out = HashMap::new();
    let mut pos = 0;
    while pos < input.len() {
        while pos < input.len() && matches!(input[pos], b',' | b';' | b'\r' | b'\n' | b' ') {
            pos += 1;
        }
        if pos >= input.len() { break; }

        let eq = input[pos..].iter().position(|b| *b == b'=').ok_or("field has no '='")? + pos;
        let key = std::str::from_utf8(&input[pos..eq]).map_err(|_| "invalid field key")?
            .parse::<u32>().map_err(|_| "invalid field key")?;
        let colon = input[eq + 1..].iter().position(|b| *b == b':').ok_or("field has no ':'")? + eq + 1;
        let len = std::str::from_utf8(&input[eq + 1..colon]).map_err(|_| "invalid field length")?
            .parse::<usize>().map_err(|_| "invalid field length")?;
        let start = colon + 1;
        let end = start.checked_add(len).ok_or("field length overflow")?;
        if end > input.len() { return Err("field exceeds message".into()); }
        let value = std::str::from_utf8(&input[start..end]).map_err(|_| "field value is not UTF-8")?;
        out.insert(key, value.to_owned());
        pos = end;
        if pos < input.len() && !matches!(input[pos], b',' | b';' | b'\r' | b'\n') {
            return Err("invalid field delimiter".into());
        }
    }
    Ok(out)
}

fn forward_to_mdm(message: &IdmMessage) -> Result<(), String> {
    let appdata = std::env::var_os("APPDATA").ok_or("APPDATA is not set")?;
    let endpoint_path = std::path::PathBuf::from(appdata)
        .join("misterdownloadmanager")
        .join("ipc.json");
    let endpoint_bytes = std::fs::read(&endpoint_path)
        .map_err(|e| format!("MDM is not running or ipc.json is unavailable: {e}"))?;
    let endpoint: Endpoint = serde_json::from_slice(&endpoint_bytes)
        .map_err(|e| format!("invalid MDM ipc.json: {e}"))?;

    let url = field(message, 6).ok_or("IDM message has no URL (field 6)")?;
    if !(url.starts_with("http://") || url.starts_with("https://") || url.starts_with("magnet:")) {
        return Err("unsupported URL scheme".into());
    }
    let name = field(message, 100).filter(|s| !s.is_empty());
    let referer = field(message, 7).filter(|s| !s.is_empty());
    let headers = field(message, 11).unwrap_or_default();
    let parsed_headers = parse_headers(&headers);

    let referer = parsed_headers.get("referer").cloned().or(referer);
    let origin = parsed_headers.get("origin").cloned();
    let cookies = parsed_headers.get("cookie").cloned();
    let user_agent = parsed_headers.get("user-agent").cloned();
    let size = message.size;

    let mut command = json!({
        "url": url,
        "name": name,
        "referer": referer,
        "origin": origin,
        "cookies": cookies,
        "user_agent": user_agent,
        "size": size,
        "silent": true
    });
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, endpoint.port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .map_err(|e| format!("cannot connect to MDM IPC: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    let mut envelope = json!({"token": endpoint.token});
    if let (Some(dst), Some(src)) = (envelope.as_object_mut(), command.as_object()) {
        for (key, value) in src {
            if !value.is_null() { dst.insert(key.clone(), value.clone()); }
        }
    }
    let mut line = serde_json::to_vec(&envelope).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stream.write_all(&line).map_err(|e| e.to_string())?;
    let mut answer = String::new();
    std::io::BufReader::new(stream).read_line(&mut answer).map_err(|e| e.to_string())?;
    if answer.trim() == "ok" {
        Ok(())
    } else {
        Err(format!("MDM rejected the task: {}", answer.trim()))
    }
}

fn field(message: &IdmMessage, id: u32) -> Option<String> {
    message.fields.get(&id).cloned()
}

fn parse_headers(raw: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    for line in raw.lines() {
        if let Some((name, value)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            if !key.is_empty() {
                headers.insert(key, value.trim().to_owned());
            }
        }
    }
    headers
}


#[cfg(test)]
mod tests {
    use super::*;

    fn encode_field(id: u32, value: &str) -> String {
        format!("{id}={}:{}", value.as_bytes().len(), value)
    }

    #[test]
    fn parses_length_prefixed_fields_with_commas_and_unicode() {
        let url = "https://example.test/a,b.zip";
        let name = "中文,文件.zip";
        let body = format!(
            "MSG#42#13#1#10241:1042:0:1700000000:0:1:2:12345:0,{},{};",
            encode_field(6, url),
            encode_field(100, name),
        );
        let msg = parse_idm_message(body.as_bytes()).unwrap();
        assert_eq!(msg.sequence, "42");
        assert_eq!(field(&msg, 6).as_deref(), Some(url));
        assert_eq!(field(&msg, 100).as_deref(), Some(name));
        assert_eq!(msg.size, Some(12345));
        assert_eq!(msg.ack, "MSG#42#13#1#42:3;");
    }

    #[test]
    fn parses_common_request_headers() {
        let raw = "Referer: https://example.test/page\r\nUser-Agent: test-agent\r\nCookie: a=b";
        let h = parse_headers(raw);
        assert_eq!(h.get("referer").map(String::as_str), Some("https://example.test/page"));
        assert_eq!(h.get("user-agent").map(String::as_str), Some("test-agent"));
        assert_eq!(h.get("cookie").map(String::as_str), Some("a=b"));
    }
}

fn log(message: &str) {
    let Some(base) = std::env::var_os("LOCALAPPDATA") else { return; };
    let dir = std::path::PathBuf::from(base).join("IDM2MDM-Bridge");
    if std::fs::create_dir_all(&dir).is_err() { return; }
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("bridge.log")) {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or_default();
        let _ = writeln!(file, "[{now}] {message}");
    }
}

fn install_startup() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let command = format!("\"{}\"", exe.display());
    let status = Command::new("reg.exe").args([
        "add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "/v", "IDM2MDMBridge", "/t", "REG_SZ", "/d", &command, "/f"
    ]).status().map_err(|e| e.to_string())?;
    if status.success() { Ok(()) } else { Err(format!("reg.exe exited with {status}")) }
}

fn uninstall_startup() {
    let _ = Command::new("reg.exe").args([
        "delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
        "/v", "IDM2MDMBridge", "/f"
    ]).status();
    log("Startup registration removed");
}
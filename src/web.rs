//! Web版（iPhoneなどのブラウザ用）
//!
//! `anonchat --web [ポート]` でHTTP+WebSocketサーバーを起動する。
//! ブラウザで開くとアカウント作成（言語・ID）→ 部屋パスワード → チャット。
//! WebSocketの先で通常のP2Pノードを1つ起動するので、CLI/GUI版のピアとも
//! そのままつながる（接続先IP:ポート指定、または同じ部屋パスワードの
//! Web利用者同士は自動で接続される）。
//!
//! 注意: ブラウザとこのサーバーの間は平文HTTP/WebSocket。部屋パスワードが
//! 流れるので、信頼できるLAN内での利用を想定。インターネット公開する場合は
//! TLS対応のリバースプロキシの後ろに置くこと。

use crate::*;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::mpsc;

const HTML: &str = include_str!("web.html");
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 同じ部屋（パスワード）のWeb利用者を自動接続するための登録簿
static REGISTRY: Mutex<Vec<(u64, u16)>> = Mutex::new(Vec::new());

fn room_key(password: &str) -> u64 {
    let mut h = DefaultHasher::new();
    password.hash(&mut h);
    h.finish()
}

fn valid_id(id: &str) -> bool {
    (2..=32).contains(&id.chars().count()) && id.chars().all(|c| c.is_ascii_alphanumeric())
}

// ---------- SHA-1 / Base64（WebSocketハンドシェイク用） ----------

fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for i in 0..5 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n as usize & 63] as char } else { '=' });
    }
    out
}

// ---------- 簡易JSON ----------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// {"key":"value"} 形式から文字列を取り出す（簡易パーサ）
fn json_get_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let start = json.find(&pat)? + pat.len();
    let rest = json[start..].trim_start().strip_prefix(':')?.trim_start();
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        out.push(ch);
                    }
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

fn json_get_bool(json: &str, key: &str) -> bool {
    let pat = format!("\"{}\"", key);
    if let Some(start) = json.find(&pat) {
        let rest = json[start + pat.len()..].trim_start();
        if let Some(rest) = rest.strip_prefix(':') {
            return rest.trim_start().starts_with("true");
        }
    }
    false
}

// ---------- WebSocketフレーム ----------

fn ws_send(writer: &Mutex<TcpStream>, opcode: u8, payload: &[u8]) -> bool {
    let mut frame = vec![0x80 | opcode];
    if payload.len() < 126 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= 0xFFFF {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    let mut w = writer.lock().unwrap();
    w.write_all(&frame).is_ok() && w.flush().is_ok()
}

fn ws_send_text(writer: &Mutex<TcpStream>, text: &str) -> bool {
    ws_send(writer, 0x1, text.as_bytes())
}

/// 1フレーム読む。戻り値: (opcode, payload)
fn ws_read(reader: &mut BufReader<TcpStream>) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    reader.read_exact(&mut head).ok()?;
    let opcode = head[0] & 0x0F;
    let masked = head[1] & 0x80 != 0;
    let mut len = (head[1] & 0x7F) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        reader.read_exact(&mut b).ok()?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        reader.read_exact(&mut b).ok()?;
        len = u64::from_be_bytes(b);
    }
    if len > 1_000_000 {
        return None;
    }
    let mut mask = [0u8; 4];
    if masked {
        reader.read_exact(&mut mask).ok()?;
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload).ok()?;
    if masked {
        for i in 0..payload.len() {
            payload[i] ^= mask[i % 4];
        }
    }
    Some((opcode, payload))
}

// ---------- クライアント処理 ----------

fn members_json(state: &Arc<State>) -> String {
    let mut members: Vec<(String, bool)> = state
        .peers
        .lock()
        .unwrap()
        .values()
        .filter_map(|p| p.name.clone().map(|n| (n, p.admin)))
        .collect();
    members.sort();
    members.dedup();
    let mut banned: Vec<String> = state.bans.lock().unwrap().keys().cloned().collect();
    banned.sort();
    let members_str = members
        .iter()
        .map(|(n, a)| format!("{{\"name\":\"{}\",\"admin\":{}}}", json_escape(n), a))
        .collect::<Vec<_>>()
        .join(",");
    let banned_str = banned
        .iter()
        .map(|n| format!("\"{}\"", json_escape(n)))
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{{\"type\":\"members\",\"members\":[{}],\"banned\":[{}]}}",
        members_str, banned_str
    )
}

fn handle_ws(mut reader: BufReader<TcpStream>, writer: Arc<Mutex<TcpStream>>) {
    // 最初の join メッセージを待つ
    let join = loop {
        match ws_read(&mut reader) {
            Some((0x1, payload)) => break String::from_utf8_lossy(&payload).to_string(),
            Some((0x9, payload)) => {
                ws_send(&writer, 0xA, &payload);
            }
            _ => return,
        }
    };
    let id = json_get_str(&join, "id").unwrap_or_default();
    let password = json_get_str(&join, "password").unwrap_or_default();
    let target = json_get_str(&join, "target").unwrap_or_default();
    let want_admin = json_get_bool(&join, "admin");
    let admin_pw = json_get_str(&join, "adminPassword").unwrap_or_default();

    if !valid_id(&id) {
        ws_send_text(&writer, "{\"type\":\"error\",\"text\":\"ID must be 2-32 letters/digits\"}");
        return;
    }
    if password.is_empty() {
        ws_send_text(&writer, "{\"type\":\"error\",\"text\":\"Room password required\"}");
        return;
    }
    // Web版では管理者パスワードの初回設定はさせない（公開時に第三者が先に設定するのを防ぐ）。
    // 初回設定はCLI/GUIをローカルで起動して行うこと。
    let is_admin = want_admin && admin_file_exists() && verify_or_setup_admin(&admin_pw);

    let (tx, rx) = mpsc::channel::<UiEvent>();
    let state = match start_node(id.clone(), is_admin, 0, &[], &password, Some(tx)) {
        Ok(s) => s,
        Err(e) => {
            ws_send_text(
                &writer,
                &format!("{{\"type\":\"error\",\"text\":\"{}\"}}", json_escape(&e)),
            );
            return;
        }
    };
    let my_port = state.listen_port;
    ws_send_text(
        &writer,
        &format!("{{\"type\":\"joined\",\"admin\":{},\"port\":{}}}", is_admin, my_port),
    );
    sys(&state, format!("[web] {} がWeb版から参加しました（待受ポート {}）", id, my_port));

    // 同じ部屋のWeb利用者と自動接続
    let key = room_key(&password);
    {
        let mut reg = REGISTRY.lock().unwrap();
        let others: Vec<u16> = reg.iter().filter(|(k, _)| *k == key).map(|(_, p)| *p).collect();
        reg.push((key, my_port));
        drop(reg);
        for port in others {
            connect_to(&state, &format!("127.0.0.1:{}", port));
        }
    }
    if !target.trim().is_empty() {
        connect_to(&state, target.trim());
    }

    // イベント転送スレッド（P2P -> ブラウザ）
    let alive = Arc::new(Mutex::new(true));
    {
        let writer = Arc::clone(&writer);
        let state = Arc::clone(&state);
        let alive = Arc::clone(&alive);
        thread::spawn(move || {
            let mut last_members = String::new();
            loop {
                match rx.recv_timeout(Duration::from_millis(500)) {
                    Ok(UiEvent::Chat { author, admin, text, announce }) => {
                        let json = format!(
                            "{{\"type\":\"msg\",\"author\":\"{}\",\"admin\":{},\"announce\":{},\"text\":\"{}\"}}",
                            json_escape(&author),
                            admin,
                            announce,
                            json_escape(&text)
                        );
                        if !ws_send_text(&writer, &json) {
                            break;
                        }
                    }
                    Ok(UiEvent::System(s)) => {
                        let json = format!(
                            "{{\"type\":\"system\",\"text\":\"{}\"}}",
                            json_escape(&s)
                        );
                        if !ws_send_text(&writer, &json) {
                            break;
                        }
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                if !*alive.lock().unwrap() {
                    break;
                }
                let members = members_json(&state);
                if members != last_members {
                    last_members = members.clone();
                    if !ws_send_text(&writer, &members) {
                        break;
                    }
                }
            }
        });
    }

    // ブラウザ -> P2P
    let mut counter: u64 = 0;
    let mut fragment = Vec::new();
    loop {
        match ws_read(&mut reader) {
            Some((0x1, payload)) => {
                fragment = payload;
                let text = String::from_utf8_lossy(&fragment).to_string();
                if json_get_str(&text, "type").as_deref() == Some("chat") {
                    if let Some(line) = json_get_str(&text, "text") {
                        handle_input(&state, &line, &mut counter);
                    }
                }
            }
            Some((0x0, payload)) => {
                fragment.extend_from_slice(&payload);
            }
            Some((0x9, payload)) => {
                ws_send(&writer, 0xA, &payload);
            }
            _ => break,
        }
    }

    // 後片付け: 登録簿から外し、ピア接続を切る
    *alive.lock().unwrap() = false;
    REGISTRY.lock().unwrap().retain(|(k, p)| !(*k == key && *p == my_port));
    let writers: Vec<TcpStream> = state
        .peers
        .lock()
        .unwrap()
        .values()
        .filter_map(|p| p.writer.try_clone().ok())
        .collect();
    for w in writers {
        let _ = w.shutdown(Shutdown::Both);
    }
    println!("[web] {} がWeb版から退出しました", id);
}

fn handle_http(stream: TcpStream) {
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    // リクエストヘッダを読む
    let mut head = String::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {
                head.push_str(&line);
                if line == "\r\n" || head.len() > 16384 {
                    break;
                }
            }
        }
    }
    let raw_path = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .unwrap_or("/")
        .to_string();
    // リバースプロキシ配下（例: /chat/）でも動くよう、末尾で判定する
    let path = raw_path.split('?').next().unwrap_or("/").to_string();
    let writer = Arc::new(Mutex::new(stream));

    if path == "/ws" || path.ends_with("/ws") {
        let key = head
            .lines()
            .find_map(|l| {
                let (name, value) = l.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("sec-websocket-key") {
                    Some(value.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let accept = base64_encode(&sha1(format!("{}{}", key, WS_GUID).as_bytes()));
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
            accept
        );
        {
            let mut w = writer.lock().unwrap();
            if w.write_all(response.as_bytes()).is_err() {
                return;
            }
            let _ = w.flush();
        }
        handle_ws(reader, writer);
        return;
    }

    let (status, content_type, body): (&str, &str, &[u8]) = if path.ends_with("/health") {
        ("200 OK", "text/plain", b"ok")
    } else if path == "/" || path.ends_with('/') || path.ends_with("/index.html") || !path.contains('.')
    {
        ("200 OK", "text/html; charset=utf-8", HTML.as_bytes())
    } else {
        ("404 Not Found", "text/plain", b"not found")
    };
    let response = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        content_type,
        body.len()
    );
    let mut w = writer.lock().unwrap();
    let _ = w.write_all(response.as_bytes());
    let _ = w.write_all(body);
    let _ = w.flush();
}

pub(crate) fn run(port: u16) {
    let listener = match TcpListener::bind(("0.0.0.0", port)) {
        Ok(l) => l,
        Err(e) => {
            println!("Webサーバーをポート {} で起動できません: {}", port, e);
            return;
        }
    };
    println!("[web] Web版を起動しました。ブラウザで開いてください:");
    println!("[web]   このPC:      http://127.0.0.1:{}/", port);
    println!("[web]   iPhoneなど:  http://<このPCのIPアドレス>:{}/ （同じWi-Fi内）", port);
    println!("[web] 部屋パスワードが平文で流れるので、信頼できるネットワーク内だけで使ってください。");
    for stream in listener.incoming() {
        if let Ok(stream) = stream {
            thread::spawn(move || handle_http(stream));
        }
    }
}

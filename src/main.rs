//! anonchat - P2P匿名チャット（Rust版）
//!
//! - 中央サーバーなし。ピア同士がTCPで直接つながる
//! - 登録不要。名前は自動生成の匿名名
//! - 通信はAES-256-GCMで暗号化。鍵は共有パスワードからPBKDF2で導出
//! - 管理者: --admin で起動し、初回にパスワードを設定（以降は照合）
//! - Windows / Mac / Linux 共通（標準ライブラリ中心、OS依存コードなし）
//!
//! 使い方:
//! anonchat [--admin] [待受ポート] [接続先IP:ポート...]
//! 例) 1人目: anonchat 5555
//! 2人目: anonchat 5556 127.0.0.1:5555

mod gui;
mod web;

use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Key, KeyInit, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Shutdown, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub(crate) const PBKDF2_ITERATIONS: u32 = 100_000;
pub(crate) const ROOM_SALT: &[u8] = b"anonchat-room-v1";

pub(crate) struct Peer {
pub(crate) writer: TcpStream,
pub(crate) name: Option<String>,
pub(crate) admin: bool,
pub(crate) addr: Option<IpAddr>,
}

pub(crate) struct State {
pub(crate) peers: Mutex<HashMap<usize, Peer>>,
pub(crate) seen: Mutex<HashSet<String>>,
pub(crate) next_id: AtomicUsize,
pub(crate) my_name: String,
pub(crate) is_admin: bool,
pub(crate) cipher: Aes256Gcm,
/// GUIへイベントを送るチャンネル（CLI時は None）
pub(crate) events: Mutex<Option<mpsc::Sender<UiEvent>>>,
pub(crate) listen_port: u16,
/// banリスト: 匿名名 -> 直接接続していた相手のIP（分かれば）
pub(crate) bans: Mutex<HashMap<String, Option<IpAddr>>>,
pub(crate) bans_path: PathBuf,
/// タイムアウト中: 匿名名 -> 終了時刻
pub(crate) timeouts: Mutex<HashMap<String, Instant>>,
/// 自分がタイムアウトされている場合の終了時刻
pub(crate) self_timeout: Mutex<Option<Instant>>,
}

/// GUIに表示するイベント
pub(crate) enum UiEvent {
    Chat { author: String, admin: bool, text: String, announce: bool },
    System(String),
}

pub(crate) fn emit(state: &Arc<State>, ev: UiEvent) {
    if let Some(tx) = state.events.lock().unwrap().as_ref() {
        let _ = tx.send(ev);
    }
}

/// システムメッセージ（CLIでは標準出力、GUIでは画面にも出す）
pub(crate) fn sys(state: &Arc<State>, msg: String) {
    println!("{}", msg);
    let _ = std::io::stdout().flush();
    emit(state, UiEvent::System(msg));
}

pub(crate) fn chat_event(state: &Arc<State>, author: &str, admin: bool, text: &str, announce: bool) {
    emit(state, UiEvent::Chat {
        author: author.to_string(),
        admin,
        text: text.to_string(),
        announce,
    });
}

// ---------- 小道具 ----------

fn hex_encode(bytes: &[u8]) -> String {
bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
if s.len() % 2!= 0 {
return None;
}
(0..s.len())
.step_by(2)
.map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
.collect()
}

/// PBKDF2-HMAC-SHA256（パスワードから鍵を作る）
pub(crate) fn pbkdf2(password: &[u8], salt: &[u8], iterations: u32, out_len: usize) -> Vec<u8> {
let mut out = Vec::new();
let mut block_index: u32 = 1;
while out.len() < out_len {
let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
mac.update(salt);
mac.update(&block_index.to_be_bytes());
let mut u = mac.finalize().into_bytes().to_vec();
let mut t = u.clone();
for _ in 1..iterations {
let mut mac = <HmacSha256 as Mac>::new_from_slice(password).expect("HMAC key");
mac.update(&u);
u = mac.finalize().into_bytes().to_vec();
for i in 0..t.len() {
t[i] ^= u[i];
}
}
out.extend_from_slice(&t);
block_index += 1;
}
out.truncate(out_len);
out
}

pub(crate) fn anon_name() -> String {
let colors = ["aka", "ao", "midori", "kiiro", "murasaki", "shiro", "kuro", "gin", "kin", "sora"];
let animals = ["neko", "inu", "tori", "kitsune", "tanuki", "usagi", "kuma", "panda", "pengin", "ryu"];
let mut rng = rand::thread_rng();
format!(
"{}-{}-{:04}",
colors[(rng.next_u32() as usize) % colors.len()],
animals[(rng.next_u32() as usize) % animals.len()],
rng.next_u32() % 10000
)
}

// ---------- 暗号化（AES-256-GCM） ----------

/// 平文1行 -> hex文字列（nonce 12バイト + 暗号文）
fn encrypt_line(cipher: &Aes256Gcm, plaintext: &str) -> String {
let mut nonce_bytes = [0u8; 12];
rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
let nonce = Nonce::from_slice(&nonce_bytes);
let ciphertext = cipher
.encrypt(nonce, plaintext.as_bytes())
.expect("encrypt");
let mut wire = nonce_bytes.to_vec();
wire.extend_from_slice(&ciphertext);
hex_encode(&wire)
}

/// hex文字列 -> 平文1行（パスワードが違うと None）
fn decrypt_line(cipher: &Aes256Gcm, hex: &str) -> Option<String> {
let wire = hex_decode(hex.trim())?;
if wire.len() < 12 {
return None;
}
let (nonce_bytes, ciphertext) = wire.split_at(12);
let nonce = Nonce::from_slice(nonce_bytes);
let plaintext = cipher.decrypt(nonce, ciphertext).ok()?;
String::from_utf8(plaintext).ok()
}

// ---------- 管理者パスワード（初回設定・以降照合） ----------

pub(crate) fn admin_file_path() -> PathBuf {
std::env::var("ANONCHAT_ADMIN_FILE")
.map(PathBuf::from)
.unwrap_or_else(|_| PathBuf::from("anonchat-admin.txt"))
}

pub(crate) fn admin_file_exists() -> bool {
    admin_file_path().exists()
}

/// 管理者パスワードの設定（初回）または照合。成功したら true。
pub(crate) fn verify_or_setup_admin(pw: &str) -> bool {
    let path = admin_file_path();
    if pw.is_empty() {
        return false;
    }
    if !path.exists() {
        let mut salt = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut salt);
        let hash = pbkdf2(pw.as_bytes(), &salt, PBKDF2_ITERATIONS, 32);
        let content = format!("{}:{}\n", hex_encode(&salt), hex_encode(&hash));
        match std::fs::write(&path, content) {
            Ok(_) => {
                println!("[admin] 管理者パスワードを設定しました（{}）", path.display());
                true
            }
            Err(e) => {
                println!("[admin] 設定ファイルを作れませんでした: {}", e);
                false
            }
        }
    } else {
        let content = std::fs::read_to_string(&path).unwrap_or_default();
        let mut parts = content.trim().split(':');
        let (salt_hex, hash_hex) = match (parts.next(), parts.next()) {
            (Some(a), Some(b)) => (a.to_string(), b.to_string()),
            _ => {
                println!("[admin] 設定ファイルが壊れています。");
                return false;
            }
        };
        let salt = hex_decode(&salt_hex).unwrap_or_default();
        let hash = pbkdf2(pw.as_bytes(), &salt, PBKDF2_ITERATIONS, 32);
        if hex_encode(&hash) == hash_hex {
            println!("[admin] 管理者として入りました。");
            true
        } else {
            println!("[admin] パスワードが違います。一般参加者として続けます。");
            false
        }
    }
}

/// 管理者として入れるか確認する（CLI用：対話入力）。ファイルが無ければ初回設定。
fn authenticate_admin() -> bool {
    if let Ok(p) = std::env::var("ANONCHAT_ADMIN_PASSWORD") {
        if !p.is_empty() {
            return verify_or_setup_admin(&p);
        }
    }
    if !admin_file_exists() {
        println!("[admin] 初回設定です。管理者パスワードを決めてください。");
        let p1 = rpassword::prompt_password("管理者パスワード: ").unwrap_or_default();
        let p2 = rpassword::prompt_password("もう一度: ").unwrap_or_default();
        if p1.is_empty() || p1 != p2 {
            println!("[admin] パスワードが一致しません。管理者なしで続けます。");
            return false;
        }
        verify_or_setup_admin(&p1)
    } else {
        let pw = rpassword::prompt_password("管理者パスワード: ").unwrap_or_default();
        verify_or_setup_admin(&pw)
    }
}

// ---------- ban / タイムアウト ----------

pub(crate) fn bans_file_path() -> PathBuf {
    std::env::var("ANONCHAT_BANS_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("anonchat-bans.txt"))
}

/// banリストをファイルから読む（1行に「匿名名」または「匿名名 IP」）
pub(crate) fn load_bans(path: &PathBuf) -> HashMap<String, Option<IpAddr>> {
    let mut bans = HashMap::new();
    if let Ok(content) = std::fs::read_to_string(path) {
        for line in content.lines() {
            let mut it = line.split_whitespace();
            if let Some(name) = it.next() {
                let ip = it.next().and_then(|s| s.parse::<IpAddr>().ok());
                bans.insert(name.to_string(), ip);
            }
        }
    }
    bans
}

fn save_bans(path: &PathBuf, bans: &HashMap<String, Option<IpAddr>>) {
    let mut lines: Vec<String> = bans
        .iter()
        .map(|(name, ip)| match ip {
            Some(ip) => format!("{} {}", name, ip),
            None => name.clone(),
        })
        .collect();
    lines.sort();
    let content = if lines.is_empty() {
        String::new()
    } else {
        lines.join("\n") + "\n"
    };
    if let Err(e) = std::fs::write(path, content) {
        println!("[admin] banリストを保存できませんでした: {}", e);
    }
}

fn is_banned_name(state: &Arc<State>, name: &str) -> bool {
    state.bans.lock().unwrap().contains_key(name)
}

fn is_banned_ip(state: &Arc<State>, ip: Option<IpAddr>) -> bool {
    match ip {
        Some(ip) => state
            .bans
            .lock()
            .unwrap()
            .values()
            .any(|banned| *banned == Some(ip)),
        None => false,
    }
}

/// タイムアウト中かどうか（期限切れは掃除する）
fn is_timed_out(state: &Arc<State>, name: &str) -> bool {
    let mut timeouts = state.timeouts.lock().unwrap();
    match timeouts.get(name) {
        Some(until) if *until > Instant::now() => true,
        Some(_) => {
            timeouts.remove(name);
            false
        }
        None => false,
    }
}

fn peer_info(state: &Arc<State>, peer_id: usize) -> (Option<String>, Option<IpAddr>) {
    let peers = state.peers.lock().unwrap();
    match peers.get(&peer_id) {
        Some(peer) => (peer.name.clone(), peer.addr),
        None => (None, None),
    }
}

fn peer_addr_by_name(state: &Arc<State>, name: &str) -> Option<IpAddr> {
    let peers = state.peers.lock().unwrap();
    peers
        .values()
        .find(|peer| peer.name.as_deref() == Some(name))
        .and_then(|peer| peer.addr)
}

/// 指定した匿名名のピアを切断する
fn disconnect_by_name(state: &Arc<State>, name: &str) {
    let writers: Vec<TcpStream> = {
        let mut peers = state.peers.lock().unwrap();
        let ids: Vec<usize> = peers
            .iter()
            .filter(|(_, peer)| peer.name.as_deref() == Some(name))
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .filter_map(|id| peers.remove(&id))
            .filter_map(|peer| peer.writer.try_clone().ok())
            .collect()
    };
    if !writers.is_empty() {
        // ban通知などが相手に届くよう少し待ってから切る
        thread::sleep(Duration::from_millis(200));
        for w in &writers {
            let _ = w.shutdown(Shutdown::Both);
        }
    }
}

/// banを適用する: リストに追加・保存し、接続中なら切断する
pub(crate) fn apply_ban(state: &Arc<State>, target: &str, ip: Option<IpAddr>) {
    let ip = ip.or_else(|| peer_addr_by_name(state, target));
    {
        let mut bans = state.bans.lock().unwrap();
        let entry = bans.entry(target.to_string()).or_insert(None);
        if ip.is_some() {
            *entry = ip;
        }
        save_bans(&state.bans_path, &bans);
    }
    disconnect_by_name(state, target);
}

/// unbanを適用する。リストにあったら true
pub(crate) fn apply_unban(state: &Arc<State>, target: &str) -> bool {
    let mut bans = state.bans.lock().unwrap();
    let removed = bans.remove(target).is_some();
    if removed {
        save_bans(&state.bans_path, &bans);
    }
    removed
}

/// タイムアウトを適用する（minutes が 0 以下なら解除）
pub(crate) fn apply_timeout(state: &Arc<State>, target: &str, minutes: f64) {
    if minutes <= 0.0 {
        state.timeouts.lock().unwrap().remove(target);
        if target == state.my_name {
            *state.self_timeout.lock().unwrap() = None;
        }
        return;
    }
    let until = Instant::now() + Duration::from_secs_f64(minutes * 60.0);
    state
        .timeouts
        .lock()
        .unwrap()
        .insert(target.to_string(), until);
    if target == state.my_name {
        *state.self_timeout.lock().unwrap() = Some(until);
    }
}

fn send_to_peer(state: &Arc<State>, peer_id: usize, plaintext: &str) {
    let wire = encrypt_line(&state.cipher, plaintext);
    let peers = state.peers.lock().unwrap();
    if let Some(peer) = peers.get(&peer_id) {
        let mut w = &peer.writer;
        let _ = w.write_all(wire.as_bytes());
        let _ = w.write_all(b"\n");
        let _ = w.flush();
    }
}

// ---------- ピア通信 ----------

pub(crate) fn broadcast(state: &Arc<State>, plaintext: &str, exclude: Option<usize>) {
let wire = encrypt_line(&state.cipher, plaintext);
let (banned_names, banned_ips): (HashSet<String>, HashSet<IpAddr>) = {
let bans = state.bans.lock().unwrap();
(
bans.keys().cloned().collect(),
bans.values().filter_map(|ip| *ip).collect(),
)
};
let peers = state.peers.lock().unwrap();
for (id, peer) in peers.iter() {
if Some(*id) == exclude {
continue;
}
if peer.name.as_ref().map(|n| banned_names.contains(n)).unwrap_or(false) {
continue;
}
if peer.addr.map(|ip| banned_ips.contains(&ip)).unwrap_or(false) {
continue;
}
let mut w = &peer.writer;
let _ = w.write_all(wire.as_bytes());
let _ = w.write_all(b"\n");
let _ = w.flush();
}
}

pub(crate) fn seen_before(state: &Arc<State>, id: &str) -> bool {
let mut seen = state.seen.lock().unwrap();
if seen.len() > 10_000 {
seen.clear();
}
!seen.insert(id.to_string())
}

pub(crate) fn display_name(name: &str, admin: bool) -> String {
if admin {
format!("[管理者] {}", name)
} else {
name.to_string()
}
}

/// 1ピアとの接続を読み続けるスレッド
fn peer_reader(state: Arc<State>, peer_id: usize, stream: TcpStream) {
// 自分を名乗る（暗号化して送る）
{
let hello = format!(
"HELLO {} {}",
state.my_name,
if state.is_admin { 1} else { 0}
);
let wire = encrypt_line(&state.cipher, &hello);
let peers = state.peers.lock().unwrap();
if let Some(peer) = peers.get(&peer_id) {
let mut w = &peer.writer;
let _ = w.write_all(wire.as_bytes());
let _ = w.write_all(b"\n");
let _ = w.flush();
}
}

let reader = BufReader::new(stream);
let mut decrypt_failures = 0;
for line in reader.lines() {
let line = match line {
Ok(l) => l,
Err(_) => break,
};
let plain = match decrypt_line(&state.cipher, &line) {
Some(p) => p,
None => {
// パスワードが違う相手はここで弾かれる
decrypt_failures += 1;
if decrypt_failures >= 3 {
break;
}
continue;
}
};
let mut parts = plain.splitn(2, ' ');
let cmd = parts.next().unwrap_or("");
let rest = parts.next().unwrap_or("");
match cmd {
"HELLO" => {
let mut it = rest.split_whitespace();
if let Some(name) = it.next() {
let admin = it.next() == Some("1");
{
let mut peers = state.peers.lock().unwrap();
if let Some(peer) = peers.get_mut(&peer_id) {
peer.name = Some(name.to_string());
peer.admin = admin;
}
}
let (_, peer_addr) = peer_info(&state, peer_id);
if is_banned_name(&state, name) || is_banned_ip(&state, peer_addr) {
sys(&state, format!("[admin] ban中の {} の接続を拒否しました", name));
let nonce = SystemTime::now()
.duration_since(UNIX_EPOCH)
.map(|d| d.as_nanos())
.unwrap_or(0);
send_to_peer(
&state,
peer_id,
&format!("BAN {}-ban-{} {} 1 {}", state.my_name, nonce, state.my_name, name),
);
thread::sleep(Duration::from_millis(300));
disconnect_by_name(&state, name);
break;
}
if name == state.my_name {
sys(&state, format!("[peer] 警告: 同じID「{}」の人が接続しました。IDが重複しています。", name));
}
sys(&state, format!("[peer] {} が接続しました", display_name(name, admin)));
}
}
"MSG" => {
// MSG <id> <送信者> <管理者フラグ> <本文>
let mut it = rest.splitn(4, ' ');
if let (Some(id), Some(origin), Some(flag), Some(text)) =
(it.next(), it.next(), it.next(), it.next())
{
if!seen_before(&state, id) {
if is_banned_name(&state, origin) || is_timed_out(&state, origin) {
// ban中・タイムアウト中の相手のメッセージは無視（転送もしない）
} else {
println!("<{}> {}", display_name(origin, flag == "1"), text);
let _ = std::io::stdout().flush();
chat_event(&state, origin, flag == "1", text, false);
broadcast(&state, &plain, Some(peer_id));
}
}
}
}
"ANNOUNCE" => {
// ANNOUNCE <id> <送信者> <本文>
let mut it = rest.splitn(3, ' ');
if let (Some(id), Some(origin), Some(text)) = (it.next(), it.next(), it.next()) {
if!seen_before(&state, id) && !is_banned_name(&state, origin) {
println!("[管理者] {}: {}", origin, text);
let _ = std::io::stdout().flush();
chat_event(&state, origin, true, text, true);
broadcast(&state, &plain, Some(peer_id));
}
}
}
"KICK" => {
// KICK <id> <送信者> <対象の匿名名>
let mut it = rest.splitn(3, ' ');
if let (Some(id), Some(origin), Some(target)) = (it.next(), it.next(), it.next()) {
if!seen_before(&state, id) {
if target == state.my_name {
sys(&state, format!("[admin] {} にキックされました。退出します。", origin));
thread::sleep(Duration::from_millis(200));
std::process::exit(0);
} else {
sys(&state, format!("[admin] {} が {} をキックしました", origin, target));
broadcast(&state, &plain, Some(peer_id));
}
}
}
}
"BAN" => {
// BAN <id> <送信者> <管理者フラグ> <対象の匿名名>
let mut it = rest.splitn(4, ' ');
if let (Some(id), Some(origin), Some(flag), Some(target)) =
(it.next(), it.next(), it.next(), it.next())
{
if flag == "1" && !seen_before(&state, id) {
if target == state.my_name {
broadcast(&state, &plain, Some(peer_id));
sys(&state, format!("[admin] {} にbanされました。退出します。", origin));
thread::sleep(Duration::from_millis(300));
std::process::exit(0);
} else {
let (sender_name, sender_addr) = peer_info(&state, peer_id);
let ip = if sender_name.as_deref() == Some(target) {
sender_addr
} else {
None
};
sys(&state, format!("[admin] {} が {} をbanしました", origin, target));
broadcast(&state, &plain, Some(peer_id));
apply_ban(&state, target, ip);
}
}
}
}
"UNBAN" => {
// UNBAN <id> <送信者> <管理者フラグ> <対象の匿名名>
let mut it = rest.splitn(4, ' ');
if let (Some(id), Some(origin), Some(flag), Some(target)) =
(it.next(), it.next(), it.next(), it.next())
{
if flag == "1" && !seen_before(&state, id) {
if target == state.my_name {
sys(&state, format!("[admin] {} にunbanされました", origin));
} else {
sys(&state, format!("[admin] {} が {} をunbanしました", origin, target));
}
apply_unban(&state, target);
broadcast(&state, &plain, Some(peer_id));
}
}
}
"TIMEOUT" => {
// TIMEOUT <id> <送信者> <管理者フラグ> <対象の匿名名> <分数>
let mut it = rest.splitn(5, ' ');
if let (Some(id), Some(origin), Some(flag), Some(target), Some(minutes_str)) =
(it.next(), it.next(), it.next(), it.next(), it.next())
{
if flag == "1" && !seen_before(&state, id) {
if let Ok(minutes) = minutes_str.parse::<f64>() {
apply_timeout(&state, target, minutes);
if target == state.my_name {
if minutes > 0.0 {
sys(&state, format!("[admin] {} に {} 分間タイムアウトされました。その間メッセージは送れません。", origin, minutes));
} else {
sys(&state, format!("[admin] {} にタイムアウトを解除されました", origin));
}
} else if minutes > 0.0 {
sys(&state, format!("[admin] {} が {} を {} 分間タイムアウトしました", origin, target, minutes));
} else {
sys(&state, format!("[admin] {} が {} のタイムアウトを解除しました", origin, target));
}
broadcast(&state, &plain, Some(peer_id));
}
}
}
}
_ => {}
}
}

let name = {
let mut peers = state.peers.lock().unwrap();
peers
.remove(&peer_id)
.and_then(|p| p.name)
.unwrap_or_else(|| "(不明)".to_string())
};
sys(&state, format!("[peer] {} との接続が切れました", name));
}

pub(crate) fn add_peer(state: &Arc<State>, stream: TcpStream) {
let peer_id = state.next_id.fetch_add(1, Ordering::SeqCst);
let addr = stream.peer_addr().ok().map(|a| a.ip());
let writer = match stream.try_clone() {
Ok(w) => w,
Err(_) => return,
};
{
let mut peers = state.peers.lock().unwrap();
peers.insert(
peer_id,
Peer {
writer,
name: None,
admin: false,
addr,
},
);
}
let st = Arc::clone(state);
thread::spawn(move || peer_reader(st, peer_id, stream));
}

pub(crate) fn connect_to(state: &Arc<State>, hostport: &str) {
match TcpStream::connect(hostport) {
Ok(stream) => {
sys(state, format!("[peer] {} に接続しました", hostport));
add_peer(state, stream);
}
Err(e) => sys(state, format!("[peer] {} に接続できません: {}", hostport, e)),
}
}

/// ノードを起動する（待受開始＋接続先へ接続）。CLI / GUI 共通。
pub(crate) fn start_node(
    my_name: String,
    is_admin: bool,
    port: u16,
    connect_targets: &[String],
    room_password: &str,
    events: Option<mpsc::Sender<UiEvent>>,
) -> Result<Arc<State>, String> {
    let key_bytes = pbkdf2(room_password.as_bytes(), ROOM_SALT, PBKDF2_ITERATIONS, 32);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let listener = TcpListener::bind(("0.0.0.0", port))
        .map_err(|e| format!("ポート {} で待受できません: {}", port, e))?;
    let listen_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
    let bans_path = bans_file_path();
    let bans = load_bans(&bans_path);
    let state = Arc::new(State {
        peers: Mutex::new(HashMap::new()),
        seen: Mutex::new(HashSet::new()),
        next_id: AtomicUsize::new(1),
        my_name,
        is_admin,
        cipher,
        events: Mutex::new(events),
        listen_port,
        bans: Mutex::new(bans),
        bans_path,
        timeouts: Mutex::new(HashMap::new()),
        self_timeout: Mutex::new(None),
    });
    {
        let st = Arc::clone(&state);
        thread::spawn(move || {
            for stream in listener.incoming() {
                if let Ok(stream) = stream {
                    add_peer(&st, stream);
                }
            }
        });
    }
    let _ = connect_targets; // 接続は呼び出し側が表示後に行う
    Ok(state)
}

/// 1行の入力（メッセージ or コマンド）を処理する。/quit なら false。
pub(crate) fn handle_input(state: &Arc<State>, line: &str, counter: &mut u64) -> bool {
    let line = line.trim().to_string();
    if line.is_empty() {
        return true;
    }
    if line == "/quit" {
        return false;
    } else if let Some(target) = line.strip_prefix("/connect ") {
        connect_to(state, target.trim());
    } else if line == "/who" {
        let peers = state.peers.lock().unwrap();
        let names: Vec<String> = peers
            .values()
            .filter_map(|p| p.name.as_ref().map(|n| display_name(n, p.admin)))
            .collect();
        if names.is_empty() {
            sys(state, "[peer] 接続中のピア: (なし)".to_string());
        } else {
            sys(state, format!("[peer] 接続中のピア: {}", names.join(" ")));
        }
    } else if let Some(text) = line.strip_prefix("/announce ") {
        if !state.is_admin {
            sys(state, "[admin] /announce は管理者だけ使えます（--admin で起動）".to_string());
            return true;
        }
        *counter += 1;
        let id = format!("{}-{}", state.my_name, counter);
        seen_before(state, &id);
        broadcast(state, &format!("ANNOUNCE {} {} {}", id, state.my_name, text), None);
        println!("[管理者] {}: {}", state.my_name, text);
        let _ = std::io::stdout().flush();
        chat_event(state, &state.my_name.clone(), true, text, true);
    } else if let Some(target) = line.strip_prefix("/kick ") {
        if !state.is_admin {
            sys(state, "[admin] /kick は管理者だけ使えます（--admin で起動）".to_string());
            return true;
        }
        *counter += 1;
        let id = format!("{}-{}", state.my_name, counter);
        seen_before(state, &id);
        broadcast(state, &format!("KICK {} {} {}", id, state.my_name, target.trim()), None);
        sys(state, format!("[admin] {} をキックしました", target.trim()));
    } else if line == "/ban" || line.starts_with("/ban ") {
        if !state.is_admin {
            sys(state, "[admin] /ban は管理者だけ使えます（--admin で起動）".to_string());
            return true;
        }
        let target = line.strip_prefix("/ban").unwrap_or("").trim();
        if target.is_empty() {
            sys(state, "[admin] 使い方: /ban 匿名名".to_string());
            return true;
        }
        if target == state.my_name {
            sys(state, "[admin] 自分はbanできません".to_string());
            return true;
        }
        *counter += 1;
        let id = format!("{}-{}", state.my_name, counter);
        seen_before(state, &id);
        broadcast(state, &format!("BAN {} {} 1 {}", id, state.my_name, target), None);
        apply_ban(state, target, None);
        sys(state, format!("[admin] {} をbanしました（再接続も拒否します）", target));
    } else if line == "/unban" || line.starts_with("/unban ") {
        if !state.is_admin {
            sys(state, "[admin] /unban は管理者だけ使えます（--admin で起動）".to_string());
            return true;
        }
        let target = line.strip_prefix("/unban").unwrap_or("").trim();
        if target.is_empty() {
            sys(state, "[admin] 使い方: /unban 匿名名".to_string());
            return true;
        }
        *counter += 1;
        let id = format!("{}-{}", state.my_name, counter);
        seen_before(state, &id);
        let removed = apply_unban(state, target);
        broadcast(state, &format!("UNBAN {} {} 1 {}", id, state.my_name, target), None);
        if removed {
            sys(state, format!("[admin] {} をunbanしました", target));
        } else {
            sys(state, format!("[admin] {} はbanリストにいませんでした（他のピアへは通知しました）", target));
        }
    } else if line == "/timeout" || line.starts_with("/timeout ") {
        if !state.is_admin {
            sys(state, "[admin] /timeout は管理者だけ使えます（--admin で起動）".to_string());
            return true;
        }
        let mut it = line.strip_prefix("/timeout").unwrap_or("").split_whitespace();
        let target = it.next().unwrap_or("");
        let minutes: Option<f64> = it.next().and_then(|s| s.parse().ok());
        let minutes = match minutes {
            Some(m) if !target.is_empty() && m >= 0.0 => m,
            _ => {
                sys(state, "[admin] 使い方: /timeout 匿名名 分数（0で解除、小数も可）".to_string());
                return true;
            }
        };
        if target == state.my_name {
            sys(state, "[admin] 自分はタイムアウトできません".to_string());
            return true;
        }
        *counter += 1;
        let id = format!("{}-{}", state.my_name, counter);
        seen_before(state, &id);
        apply_timeout(state, target, minutes);
        broadcast(
            state,
            &format!("TIMEOUT {} {} 1 {} {}", id, state.my_name, target, minutes),
            None,
        );
        if minutes > 0.0 {
            sys(state, format!("[admin] {} を {} 分間タイムアウトしました", target, minutes));
        } else {
            sys(state, format!("[admin] {} のタイムアウトを解除しました", target));
        }
    } else if line == "/banlist" {
        if !state.is_admin {
            sys(state, "[admin] /banlist は管理者だけ使えます（--admin で起動）".to_string());
            return true;
        }
        let bans = state.bans.lock().unwrap();
        if bans.is_empty() {
            sys(state, "[admin] banリスト: (なし)".to_string());
        } else {
            let mut names: Vec<&String> = bans.keys().collect();
            names.sort();
            sys(state, format!(
                "[admin] banリスト: {}",
                names.iter().map(|n| n.as_str()).collect::<Vec<_>>().join(" ")
            ));
        }
    } else {
        let self_until = *state.self_timeout.lock().unwrap();
        if let Some(until) = self_until {
            if until > Instant::now() {
                let secs = until.duration_since(Instant::now()).as_secs() + 1;
                sys(state, format!("[admin] タイムアウト中です。あと約{}秒は送れません。", secs));
                return true;
            } else {
                *state.self_timeout.lock().unwrap() = None;
            }
        }
        *counter += 1;
        let id = format!("{}-{}", state.my_name, counter);
        seen_before(state, &id);
        broadcast(
            state,
            &format!(
                "MSG {} {} {} {}",
                id,
                state.my_name,
                if state.is_admin { 1 } else { 0 },
                line
            ),
            None,
        );
        println!("<{}> {}", display_name(&state.my_name, state.is_admin), line);
        let _ = std::io::stdout().flush();
        chat_event(state, &state.my_name.clone(), state.is_admin, &line, false);
    }
    true
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("使い方: anonchat [--gui] [--admin] [待受ポート] [接続先IP:ポート...]");
        println!("例: anonchat 5555 / anonchat 5556 127.0.0.1:5555 / anonchat --admin 5555");
        println!("GUI: anonchat --gui（Discord風の画面。アカウント作成でIDと言語を選ぶ）");
        println!("Web: anonchat --web [ポート]（iPhoneなどのブラウザ用、既定8080）");
        return;
    }
    if args.iter().any(|a| a == "--gui") {
        gui::run(&args);
        return;
    }
    if args.iter().any(|a| a == "--web") {
        let port: u16 = args
            .iter()
            .filter(|a| !a.starts_with("--"))
            .next()
            .and_then(|s| s.parse().ok())
            .unwrap_or(8080);
        web::run(port);
        return;
    }
    let want_admin = args.iter().any(|a| a == "--admin");
    let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
    let port: u16 = positional.first().and_then(|s| s.parse().ok()).unwrap_or(5555);
    let connect_targets: Vec<String> = positional.iter().skip(1).map(|s| s.to_string()).collect();

    let room_password = match std::env::var("ANONCHAT_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => {
            let p = rpassword::prompt_password("部屋のパスワード（全員同じ）: ").unwrap_or_default();
            if p.is_empty() {
                println!("パスワードが必要です。");
                return;
            }
            p
        }
    };
    let is_admin = if want_admin { authenticate_admin() } else { false };
    let state = match start_node(anon_name(), is_admin, port, &connect_targets, &room_password, None) {
        Ok(s) => s,
        Err(e) => {
            println!("{}", e);
            return;
        }
    };
    if !state.bans.lock().unwrap().is_empty() {
        println!("[admin] banリストを読み込みました（{}件）", state.bans.lock().unwrap().len());
    }
    println!(
        "[peer] あなたの匿名名は {} です。待受ポート {}（AES-256暗号化ON）",
        display_name(&state.my_name, state.is_admin),
        port
    );
    println!("[peer] つなぐ相手には IP:{} を教えてください。", port);
    println!(
        "[peer] コマンド: /connect IP:ポート /who /quit{}",
        if state.is_admin {
            " /announce 文 /kick 名前 /ban 名前 /unban 名前 /timeout 名前 分数 /banlist"
        } else {
            ""
        }
    );
    let _ = std::io::stdout().flush();
    for target in &connect_targets {
        connect_to(&state, target);
    }

    let stdin = std::io::stdin();
    let mut counter: u64 = 0;
    for line in stdin.lock().lines() {
        let line = match line {
            Ok(l) => l,
            Err(_) => break,
        };
        if !handle_input(&state, &line, &mut counter) {
            break;
        }
    }
    thread::sleep(Duration::from_millis(300));
}

// Read トレイト未使用警告よけ（BufReader::lines は BufRead 経由）
#[allow(dead_code)]
fn _unused(_: &dyn Read) {}

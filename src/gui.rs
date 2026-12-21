//! Discord風GUI（egui/eframe）
//!
//! - アカウント作成画面: 言語（日本語 / English / 简体中文）とIDを選ぶ。
//!   メールアドレス・電話番号は不要。IDは2〜32文字の半角英数字のみ。
//! - アカウント（IDと言語）は anonchat-account.txt に保存される。
//! - チャット画面: 左にメンバー一覧、中央にメッセージ、下に入力欄。
//!   管理者はメンバーごとに ban / timeout / kick ボタンが出る。

use crate::*;
use eframe::egui;
use std::sync::mpsc;

// ---------- 言語 ----------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lang {
    Ja,
    En,
    Zh,
}

impl Lang {
    fn code(self) -> &'static str {
        match self {
            Lang::Ja => "ja",
            Lang::En => "en",
            Lang::Zh => "zh",
        }
    }
    fn from_code(s: &str) -> Lang {
        match s {
            "en" => Lang::En,
            "zh" => Lang::Zh,
            _ => Lang::Ja,
        }
    }
    fn label(self) -> &'static str {
        match self {
            Lang::Ja => "日本語",
            Lang::En => "English",
            Lang::Zh => "简体中文",
        }
    }
}

struct Strings {
    create_account: &'static str,
    account_note: &'static str,
    language: &'static str,
    id_label: &'static str,
    id_hint: &'static str,
    id_rule: &'static str,
    id_error: &'static str,
    random_id: &'static str,
    create: &'static str,
    change_account: &'static str,
    your_id: &'static str,
    room_password: &'static str,
    room_password_note: &'static str,
    port: &'static str,
    connect_target: &'static str,
    connect_target_hint: &'static str,
    admin: &'static str,
    admin_password: &'static str,
    admin_password_confirm: &'static str,
    admin_setup_note: &'static str,
    start: &'static str,
    members: &'static str,
    you: &'static str,
    message_hint: &'static str,
    send: &'static str,
    connect: &'static str,
    announce: &'static str,
    ban: &'static str,
    timeout: &'static str,
    kick: &'static str,
    unban: &'static str,
    banned_list: &'static str,
    minutes: &'static str,
    err_room_password: &'static str,
    err_port: &'static str,
    err_admin_mismatch: &'static str,
    admin_failed_note: &'static str,
    welcome: &'static str,
}

fn strings(lang: Lang) -> Strings {
    match lang {
        Lang::Ja => Strings {
            create_account: "アカウント作成",
            account_note: "メールアドレスも電話番号もいりません。IDを決めるだけです。",
            language: "言語",
            id_label: "ID",
            id_hint: "例: rei2026",
            id_rule: "IDは2〜32文字、半角英数字（a-z A-Z 0-9）のみ使えます。記号や日本語は使えません。",
            id_error: "IDは2〜32文字の半角英数字のみです",
            random_id: "ランダム生成",
            create: "アカウントを作成",
            change_account: "アカウントを変更",
            your_id: "あなたのID",
            room_password: "部屋のパスワード",
            room_password_note: "全員で同じパスワードを使います（暗号化の鍵になります）",
            port: "待受ポート",
            connect_target: "接続先（任意）",
            connect_target_hint: "例: 192.168.1.10:5555",
            admin: "管理者として入る",
            admin_password: "管理者パスワード",
            admin_password_confirm: "管理者パスワード（もう一度）",
            admin_setup_note: "初回は管理者パスワードの設定になります",
            start: "チャットを始める",
            members: "メンバー",
            you: "あなた",
            message_hint: "メッセージを入力…",
            send: "送信",
            connect: "接続",
            announce: "お知らせ",
            ban: "BAN",
            timeout: "タイムアウト",
            kick: "キック",
            unban: "解除",
            banned_list: "BAN中",
            minutes: "分",
            err_room_password: "部屋のパスワードを入れてください",
            err_port: "ポートは数字で入れてください",
            err_admin_mismatch: "管理者パスワードが一致しません",
            admin_failed_note: "管理者パスワードが違うため、一般参加者として入りました",
            welcome: "接続しました。相手には自分のIPとポートを教えてください。",
        },
        Lang::En => Strings {
            create_account: "Create account",
            account_note: "No email address or phone number needed. Just pick an ID.",
            language: "Language",
            id_label: "ID",
            id_hint: "e.g. rei2026",
            id_rule: "ID must be 2-32 characters, letters and digits only (a-z A-Z 0-9). No symbols.",
            id_error: "ID must be 2-32 characters, letters and digits only",
            random_id: "Random",
            create: "Create account",
            change_account: "Change account",
            your_id: "Your ID",
            room_password: "Room password",
            room_password_note: "Everyone uses the same password (it becomes the encryption key)",
            port: "Listen port",
            connect_target: "Connect to (optional)",
            connect_target_hint: "e.g. 192.168.1.10:5555",
            admin: "Join as admin",
            admin_password: "Admin password",
            admin_password_confirm: "Admin password (again)",
            admin_setup_note: "First time: this sets the admin password",
            start: "Start chatting",
            members: "Members",
            you: "you",
            message_hint: "Type a message…",
            send: "Send",
            connect: "Connect",
            announce: "Announce",
            ban: "BAN",
            timeout: "Timeout",
            kick: "Kick",
            unban: "Unban",
            banned_list: "Banned",
            minutes: "min",
            err_room_password: "Please enter the room password",
            err_port: "Port must be a number",
            err_admin_mismatch: "Admin passwords do not match",
            admin_failed_note: "Admin password was wrong; joined as a regular member",
            welcome: "Connected. Tell peers your IP address and port.",
        },
        Lang::Zh => Strings {
            create_account: "创建账号",
            account_note: "不需要邮箱和电话号码，只需选一个ID。",
            language: "语言",
            id_label: "ID",
            id_hint: "例如: rei2026",
            id_rule: "ID为2到32个字符，只能使用半角英文字母和数字（a-z A-Z 0-9），不能使用符号。",
            id_error: "ID必须是2到32个字符的半角英文字母和数字",
            random_id: "随机生成",
            create: "创建账号",
            change_account: "更改账号",
            your_id: "你的ID",
            room_password: "房间密码",
            room_password_note: "所有人使用同一个密码（它会成为加密密钥）",
            port: "监听端口",
            connect_target: "连接对象（可选）",
            connect_target_hint: "例如: 192.168.1.10:5555",
            admin: "以管理员身份加入",
            admin_password: "管理员密码",
            admin_password_confirm: "管理员密码（再次输入）",
            admin_setup_note: "首次使用时将设置管理员密码",
            start: "开始聊天",
            members: "成员",
            you: "你",
            message_hint: "输入消息…",
            send: "发送",
            connect: "连接",
            announce: "公告",
            ban: "封禁",
            timeout: "禁言",
            kick: "踢出",
            unban: "解封",
            banned_list: "已封禁",
            minutes: "分钟",
            err_room_password: "请输入房间密码",
            err_port: "端口必须是数字",
            err_admin_mismatch: "两次输入的管理员密码不一致",
            admin_failed_note: "管理员密码错误，已作为普通成员加入",
            welcome: "已连接。请把你的IP和端口告诉对方。",
        },
    }
}

/// IDの条件: 2〜32文字、半角英数字のみ
fn valid_id(id: &str) -> bool {
    (2..=32).contains(&id.chars().count()) && id.chars().all(|c| c.is_ascii_alphanumeric())
}

fn random_id() -> String {
    let chars: Vec<char> = "abcdefghijklmnopqrstuvwxyz0123456789".chars().collect();
    let mut rng = rand::thread_rng();
    use rand::Rng;
    (0..8).map(|_| chars[rng.gen_range(0..chars.len())]).collect()
}

// ---------- アカウント保存 ----------

fn account_file_path() -> PathBuf {
    std::env::var("ANONCHAT_ACCOUNT_FILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("anonchat-account.txt"))
}

fn load_account() -> Option<(String, Lang)> {
    let content = std::fs::read_to_string(account_file_path()).ok()?;
    let mut id = None;
    let mut lang = Lang::Ja;
    for line in content.lines() {
        if let Some(v) = line.strip_prefix("id=") {
            id = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("lang=") {
            lang = Lang::from_code(v.trim());
        }
    }
    id.filter(|i| valid_id(i)).map(|i| (i, lang))
}

fn save_account(id: &str, lang: Lang) {
    let _ = std::fs::write(
        account_file_path(),
        format!("id={}\nlang={}\n", id, lang.code()),
    );
}

// ---------- アプリ ----------

#[derive(PartialEq)]
enum Screen {
    Account,
    Login,
    Chat,
}

enum Msg {
    Chat { author: String, admin: bool, text: String, announce: bool },
    System(String),
}

struct App {
    screen: Screen,
    lang: Lang,
    id_input: String,
    port_input: String,
    target_input: String,
    room_pw: String,
    want_admin: bool,
    admin_pw: String,
    admin_pw2: String,
    error: String,
    state: Option<Arc<State>>,
    rx: Option<mpsc::Receiver<UiEvent>>,
    messages: Vec<Msg>,
    input: String,
    announce_mode: bool,
    connect_input: String,
    timeout_minutes: String,
    counter: u64,
}

impl App {
    fn new(args: &[String]) -> App {
        let positional: Vec<&String> = args.iter().filter(|a| !a.starts_with("--")).collect();
        let port = positional.first().map(|s| s.to_string()).unwrap_or_else(|| "5555".to_string());
        let target = positional.get(1).map(|s| s.to_string()).unwrap_or_default();
        let (screen, id_input, lang) = match load_account() {
            Some((id, lang)) => (Screen::Login, id, lang),
            None => (Screen::Account, String::new(), Lang::Ja),
        };
        let mut app = App {
            screen,
            lang,
            id_input,
            port_input: std::env::var("ANONCHAT_GUI_PORT").unwrap_or(port),
            target_input: std::env::var("ANONCHAT_GUI_TARGET").unwrap_or(target),
            room_pw: std::env::var("ANONCHAT_PASSWORD").unwrap_or_default(),
            want_admin: args.iter().any(|a| a == "--admin"),
            admin_pw: std::env::var("ANONCHAT_ADMIN_PASSWORD").unwrap_or_default(),
            admin_pw2: String::new(),
            error: String::new(),
            state: None,
            rx: None,
            messages: Vec::new(),
            input: String::new(),
            announce_mode: false,
            connect_input: String::new(),
            timeout_minutes: "5".to_string(),
            counter: 0,
        };
        // テスト用: 環境変数で自動開始（スクリーンショット確認など）
        if std::env::var("ANONCHAT_GUI_AUTOSTART").is_ok() {
            if !valid_id(&app.id_input) {
                app.id_input = std::env::var("ANONCHAT_GUI_ID").unwrap_or_else(|_| "testuser1".to_string());
            }
            if let Ok(l) = std::env::var("ANONCHAT_GUI_LANG") {
                app.lang = Lang::from_code(&l);
            }
            app.admin_pw2 = app.admin_pw.clone();
            app.start_chat();
        }
        app
    }

    fn start_chat(&mut self) {
        let t = strings(self.lang);
        self.error.clear();
        if !valid_id(&self.id_input) {
            self.error = t.id_error.to_string();
            self.screen = Screen::Account;
            return;
        }
        if self.room_pw.is_empty() {
            self.error = t.err_room_password.to_string();
            return;
        }
        let port: u16 = match self.port_input.trim().parse() {
            Ok(p) => p,
            Err(_) => {
                self.error = t.err_port.to_string();
                return;
            }
        };
        let mut admin_note = false;
        let is_admin = if self.want_admin {
            if !admin_file_exists() && self.admin_pw != self.admin_pw2 {
                self.error = t.err_admin_mismatch.to_string();
                return;
            }
            let ok = verify_or_setup_admin(&self.admin_pw);
            admin_note = !ok;
            ok
        } else {
            false
        };
        save_account(&self.id_input, self.lang);
        let (tx, rx) = mpsc::channel();
        match start_node(self.id_input.clone(), is_admin, port, &[], &self.room_pw, Some(tx)) {
            Ok(state) => {
                self.messages.push(Msg::System(t.welcome.to_string()));
                if admin_note {
                    self.messages.push(Msg::System(t.admin_failed_note.to_string()));
                }
                let target = self.target_input.trim().to_string();
                if !target.is_empty() {
                    connect_to(&state, &target);
                }
                self.state = Some(state);
                self.rx = Some(rx);
                self.screen = Screen::Chat;
            }
            Err(e) => self.error = e,
        }
    }

    fn drain_events(&mut self) {
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    UiEvent::Chat { author, admin, text, announce } => {
                        self.messages.push(Msg::Chat { author, admin, text, announce })
                    }
                    UiEvent::System(s) => self.messages.push(Msg::System(s)),
                }
            }
        }
    }

    fn send_line(&mut self, line: &str) {
        if let Some(state) = self.state.clone() {
            handle_input(&state, line, &mut self.counter);
            self.drain_events();
        }
    }
}

// Discord風カラー
const BG_SIDEBAR: egui::Color32 = egui::Color32::from_rgb(0x1e, 0x1f, 0x22);
const BG_MAIN: egui::Color32 = egui::Color32::from_rgb(0x31, 0x33, 0x38);
const BG_INPUT: egui::Color32 = egui::Color32::from_rgb(0x38, 0x3a, 0x40);
const ACCENT: egui::Color32 = egui::Color32::from_rgb(0x58, 0x65, 0xf2);
const TEXT: egui::Color32 = egui::Color32::from_rgb(0xdb, 0xde, 0xe1);
const MUTED: egui::Color32 = egui::Color32::from_rgb(0x94, 0x9b, 0xa4);
const GREEN: egui::Color32 = egui::Color32::from_rgb(0x23, 0xa5, 0x5a);
const GOLD: egui::Color32 = egui::Color32::from_rgb(0xf0, 0xb2, 0x32);
const RED: egui::Color32 = egui::Color32::from_rgb(0xf2, 0x3f, 0x42);

fn lang_selector(ui: &mut egui::Ui, lang: &mut Lang) {
    egui::ComboBox::from_id_salt("lang")
        .selected_text(lang.label())
        .show_ui(ui, |ui| {
            for l in [Lang::Ja, Lang::En, Lang::Zh] {
                ui.selectable_value(lang, l, l.label());
            }
        });
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events();
        let t = strings(self.lang);
        match self.screen {
            Screen::Account => {
                egui::CentralPanel::default()
                    .frame(egui::Frame::none().fill(BG_MAIN))
                    .show(ctx, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(60.0);
                            ui.label(egui::RichText::new("anonchat").size(34.0).strong().color(TEXT));
                            ui.label(egui::RichText::new(t.create_account).size(20.0).color(TEXT));
                            ui.add_space(8.0);
                            ui.label(egui::RichText::new(t.account_note).color(MUTED));
                            ui.add_space(20.0);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(t.language).color(TEXT));
                                lang_selector(ui, &mut self.lang);
                            });
                            ui.add_space(12.0);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(t.id_label).color(TEXT));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.id_input)
                                        .hint_text(t.id_hint)
                                        .desired_width(220.0),
                                );
                                if ui.button(t.random_id).clicked() {
                                    self.id_input = random_id();
                                }
                            });
                            ui.label(egui::RichText::new(t.id_rule).small().color(MUTED));
                            if !self.id_input.is_empty() && !valid_id(&self.id_input) {
                                ui.label(egui::RichText::new(t.id_error).color(RED));
                            }
                            if !self.error.is_empty() {
                                ui.label(egui::RichText::new(&self.error).color(RED));
                            }
                            ui.add_space(16.0);
                            let btn = egui::Button::new(
                                egui::RichText::new(t.create).color(egui::Color32::WHITE),
                            )
                            .fill(ACCENT)
                            .min_size(egui::vec2(240.0, 36.0));
                            if ui.add(btn).clicked() {
                                if valid_id(&self.id_input) {
                                    save_account(&self.id_input, self.lang);
                                    self.error.clear();
                                    self.screen = Screen::Login;
                                } else {
                                    self.error = t.id_error.to_string();
                                }
                            }
                        });
                    });
            }
            Screen::Login => {
                egui::CentralPanel::default()
                    .frame(egui::Frame::none().fill(BG_MAIN))
                    .show(ctx, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(40.0);
                            ui.label(egui::RichText::new("anonchat").size(34.0).strong().color(TEXT));
                            ui.add_space(10.0);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(t.language).color(TEXT));
                                lang_selector(ui, &mut self.lang);
                            });
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new(format!("{}: {}", t.your_id, self.id_input))
                                    .size(18.0)
                                    .color(TEXT),
                            );
                            if ui.button(t.change_account).clicked() {
                                self.screen = Screen::Account;
                            }
                            ui.add_space(16.0);
                            egui::Grid::new("login").num_columns(2).spacing([12.0, 10.0]).show(ui, |ui| {
                                ui.label(egui::RichText::new(t.room_password).color(TEXT));
                                ui.add(egui::TextEdit::singleline(&mut self.room_pw).password(true).desired_width(240.0));
                                ui.end_row();
                                ui.label(egui::RichText::new(t.port).color(TEXT));
                                ui.add(egui::TextEdit::singleline(&mut self.port_input).desired_width(240.0));
                                ui.end_row();
                                ui.label(egui::RichText::new(t.connect_target).color(TEXT));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.target_input)
                                        .hint_text(t.connect_target_hint)
                                        .desired_width(240.0),
                                );
                                ui.end_row();
                            });
                            ui.label(egui::RichText::new(t.room_password_note).small().color(MUTED));
                            ui.add_space(10.0);
                            ui.checkbox(&mut self.want_admin, egui::RichText::new(t.admin).color(TEXT));
                            if self.want_admin {
                                egui::Grid::new("admin").num_columns(2).spacing([12.0, 10.0]).show(ui, |ui| {
                                    ui.label(egui::RichText::new(t.admin_password).color(TEXT));
                                    ui.add(egui::TextEdit::singleline(&mut self.admin_pw).password(true).desired_width(240.0));
                                    ui.end_row();
                                    if !admin_file_exists() {
                                        ui.label(egui::RichText::new(t.admin_password_confirm).color(TEXT));
                                        ui.add(egui::TextEdit::singleline(&mut self.admin_pw2).password(true).desired_width(240.0));
                                        ui.end_row();
                                    }
                                });
                                if !admin_file_exists() {
                                    ui.label(egui::RichText::new(t.admin_setup_note).small().color(MUTED));
                                }
                            }
                            if !self.error.is_empty() {
                                ui.add_space(8.0);
                                ui.label(egui::RichText::new(&self.error).color(RED));
                            }
                            ui.add_space(16.0);
                            let btn = egui::Button::new(
                                egui::RichText::new(t.start).color(egui::Color32::WHITE),
                            )
                            .fill(ACCENT)
                            .min_size(egui::vec2(260.0, 38.0));
                            if ui.add(btn).clicked() {
                                self.start_chat();
                            }
                        });
                    });
            }
            Screen::Chat => {
                ctx.request_repaint_after(std::time::Duration::from_millis(150));
                let (my_name, is_admin, members, banned) = match &self.state {
                    Some(state) => {
                        let mut members: Vec<(String, bool)> = state
                            .peers
                            .lock()
                            .unwrap()
                            .values()
                            .filter_map(|p| p.name.clone().map(|n| (n, p.admin)))
                            .collect();
                        members.sort();
                        members.dedup();
                        let mut banned: Vec<String> =
                            state.bans.lock().unwrap().keys().cloned().collect();
                        banned.sort();
                        (state.my_name.clone(), state.is_admin, members, banned)
                    }
                    None => (String::new(), false, Vec::new(), Vec::new()),
                };
                let mut action: Option<String> = None;

                egui::TopBottomPanel::top("top")
                    .frame(egui::Frame::none().fill(BG_SIDEBAR).inner_margin(8.0))
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("# anonchat").size(18.0).strong().color(TEXT));
                            ui.separator();
                            ui.label(egui::RichText::new(format!(
                                "{} ({}) :{}",
                                display_name(&my_name, is_admin),
                                t.you,
                                self.port_input
                            )).color(MUTED));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                lang_selector(ui, &mut self.lang);
                                if ui.button(t.connect).clicked() && !self.connect_input.trim().is_empty() {
                                    action = Some(format!("/connect {}", self.connect_input.trim()));
                                    self.connect_input.clear();
                                }
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.connect_input)
                                        .hint_text(t.connect_target_hint)
                                        .desired_width(170.0),
                                );
                            });
                        });
                    });

                egui::SidePanel::left("members")
                    .exact_width(215.0)
                    .frame(egui::Frame::none().fill(BG_SIDEBAR).inner_margin(12.0))
                    .show(ctx, |ui| {
                        ui.label(egui::RichText::new(t.members).strong().color(MUTED));
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("●").color(GREEN));
                            ui.label(egui::RichText::new(format!(
                                "{} ({})",
                                display_name(&my_name, is_admin),
                                t.you
                            )).color(TEXT));
                        });
                        for (name, admin) in &members {
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new("●").color(GREEN));
                                ui.label(egui::RichText::new(display_name(name, *admin)).color(TEXT));
                            });
                            if is_admin && name != &my_name {
                                ui.horizontal(|ui| {
                                    ui.add_space(18.0);
                                    if ui.small_button(t.ban).clicked() {
                                        action = Some(format!("/ban {}", name));
                                    }
                                    if ui.small_button(t.timeout).clicked() {
                                        action = Some(format!(
                                            "/timeout {} {}",
                                            name,
                                            self.timeout_minutes.trim()
                                        ));
                                    }
                                    if ui.small_button(t.kick).clicked() {
                                        action = Some(format!("/kick {}", name));
                                    }
                                });
                            }
                        }
                        if is_admin {
                            ui.add_space(14.0);
                            ui.horizontal(|ui| {
                                ui.label(egui::RichText::new(t.timeout).color(MUTED));
                                ui.add(
                                    egui::TextEdit::singleline(&mut self.timeout_minutes)
                                        .desired_width(42.0),
                                );
                                ui.label(egui::RichText::new(t.minutes).color(MUTED));
                            });
                            if !banned.is_empty() {
                                ui.add_space(10.0);
                                ui.label(egui::RichText::new(t.banned_list).strong().color(MUTED));
                                for name in &banned {
                                    ui.horizontal(|ui| {
                                        ui.label(egui::RichText::new(name).color(RED));
                                        if ui.small_button(t.unban).clicked() {
                                            action = Some(format!("/unban {}", name));
                                        }
                                    });
                                }
                            }
                        }
                    });

                egui::TopBottomPanel::bottom("input")
                    .frame(egui::Frame::none().fill(BG_MAIN).inner_margin(10.0))
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            if is_admin {
                                ui.checkbox(&mut self.announce_mode, egui::RichText::new(t.announce).color(TEXT));
                            }
                            let edit = egui::TextEdit::singleline(&mut self.input)
                                .hint_text(t.message_hint)
                                .desired_width(ui.available_width() - 90.0);
                            let resp = ui.add(edit);
                            let enter = resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            let send_clicked = ui
                                .add(
                                    egui::Button::new(
                                        egui::RichText::new(t.send).color(egui::Color32::WHITE),
                                    )
                                    .fill(ACCENT),
                                )
                                .clicked();
                            if (enter || send_clicked) && !self.input.trim().is_empty() {
                                let line = if self.announce_mode && !self.input.starts_with('/') {
                                    format!("/announce {}", self.input.trim())
                                } else {
                                    self.input.trim().to_string()
                                };
                                action = Some(line);
                                self.input.clear();
                                resp.request_focus();
                            }
                        });
                    });

                egui::CentralPanel::default()
                    .frame(egui::Frame::none().fill(BG_MAIN).inner_margin(12.0))
                    .show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .stick_to_bottom(true)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                for msg in &self.messages {
                                    match msg {
                                        Msg::System(s) => {
                                            ui.label(egui::RichText::new(s).small().italics().color(MUTED));
                                        }
                                        Msg::Chat { author, admin, text, announce } => {
                                            ui.horizontal_wrapped(|ui| {
                                                let color = if *admin { GOLD } else { ACCENT };
                                                let name = if *announce {
                                                    format!("[{}] {}", t.announce, author)
                                                } else {
                                                    display_name(author, *admin)
                                                };
                                                ui.label(egui::RichText::new(name).strong().color(color));
                                                ui.label(egui::RichText::new(text).color(TEXT));
                                            });
                                        }
                                    }
                                    ui.add_space(3.0);
                                }
                            });
                    });

                if let Some(line) = action {
                    self.send_line(&line);
                }
            }
        }
    }
}

/// 日本語・中国語が表示できるよう、OSのフォントを探して読み込む
fn setup_fonts(ctx: &egui::Context) {
    let candidates = [
        // Linux
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSerifCJK-Regular.ttc",
        // Mac
        "/System/Library/Fonts/PingFang.ttc",
        "/System/Library/Fonts/Hiragino Sans GB.ttc",
        "/Library/Fonts/Arial Unicode.ttf",
        // Windows
        "C:\\Windows\\Fonts\\YuGothM.ttc",
        "C:\\Windows\\Fonts\\msgothic.ttc",
        "C:\\Windows\\Fonts\\msyh.ttc",
        "C:\\Windows\\Fonts\\simsun.ttc",
    ];
    for path in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            let mut fonts = egui::FontDefinitions::default();
            fonts.font_data.insert(
                "cjk".to_string(),
                egui::FontData::from_owned(bytes),
            );
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
                family.insert(0, "cjk".to_string());
            }
            if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
                family.push("cjk".to_string());
            }
            ctx.set_fonts(fonts);
            return;
        }
    }
}

fn setup_visuals(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_MAIN;
    visuals.window_fill = BG_MAIN;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.override_text_color = Some(TEXT);
    visuals.selection.bg_fill = ACCENT;
    ctx.set_visuals(visuals);
}

pub(crate) fn run(args: &[String]) {
    let args = args.to_vec();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1020.0, 660.0])
            .with_min_inner_size([720.0, 480.0])
            .with_title("anonchat"),
        ..Default::default()
    };
    let result = eframe::run_native(
        "anonchat",
        options,
        Box::new(move |cc| {
            setup_fonts(&cc.egui_ctx);
            setup_visuals(&cc.egui_ctx);
            Ok(Box::new(App::new(&args)))
        }),
    );
    if let Err(e) = result {
        eprintln!("GUIを起動できませんでした: {}", e);
    }
}

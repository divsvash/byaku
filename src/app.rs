use std::time::{Duration, Instant};

use eframe::egui;
use zeroize::Zeroize;

use crate::crypto;
use crate::model::Entry;
use crate::vault::{Vault, VaultError};

const AUTO_LOCK_MINUTES: u64 = 5;
const CLIPBOARD_CLEAR_SECS: u64 = 30;

#[derive(PartialEq)]
enum Screen {
    Lock,
    Wizard,
    Main,
}

pub struct ByakuApp {
    screen: Screen,
    vault: Option<Vault>,

    // Lock screen
    question_display: String,
    passcode: String,
    use_answer: bool,
    answer: String,
    lock_error: String,
    retry_after: u64,

    // First-run wizard
    w_passcode: String,
    w_passcode2: String,
    w_question: String,
    w_answer: String,
    w_answer2: String,
    w_error: String,

    // Main screen
    search: String,
    selected_id: Option<String>,
    editing: Option<Entry>,
    confirm_delete: Option<String>,
    settings_open: bool,
    s_passcode: String,
    s_passcode2: String,
    s_question: String,
    s_answer: String,
    s_answer2: String,
    settings_error: String,
    gen_len: usize,
    reveal_password: bool,

    last_activity: Instant,
}

impl ByakuApp {
    pub fn new() -> Self {
        let screen = if crate::vault::vault_exists() {
            Screen::Lock
        } else {
            Screen::Wizard
        };
        let question = if screen == Screen::Lock {
            Vault::stored_question().unwrap_or_default()
        } else {
            String::new()
        };
        let mut app = Self {
            screen,
            vault: None,
            question_display: question.clone(),
            passcode: String::new(),
            use_answer: false,
            answer: String::new(),
            lock_error: String::new(),
            retry_after: Vault::pending_retry_after_secs(),
            w_passcode: String::new(),
            w_passcode2: String::new(),
            w_question: question,
            w_answer: String::new(),
            w_answer2: String::new(),
            w_error: String::new(),
            search: String::new(),
            selected_id: None,
            editing: None,
            confirm_delete: None,
            settings_open: false,
            s_passcode: String::new(),
            s_passcode2: String::new(),
            s_question: String::new(),
            s_answer: String::new(),
            s_answer2: String::new(),
            settings_error: String::new(),
            gen_len: 20,
            reveal_password: false,
            last_activity: Instant::now(),
        };
        app.s_question = app.question_display.clone();
        app
    }

    fn touch(&mut self) {
        self.last_activity = Instant::now();
    }

    fn lock(&mut self) {
        self.vault = None;
        self.passcode.zeroize();
        self.answer.zeroize();
        self.selected_id = None;
        self.editing = None;
        self.search.clear();
        self.screen = Screen::Lock;
        self.lock_error.clear();
        self.use_answer = false;
        self.question_display = Vault::stored_question().unwrap_or_default();
        self.retry_after = Vault::pending_retry_after_secs();
    }

    fn filtered_entries(&self) -> Vec<Entry> {
        let Some(v) = &self.vault else {
            return Vec::new();
        };
        let q = self.search.trim().to_lowercase();
        let mut entries = v.entries();
        entries.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.username.to_lowercase().cmp(&b.username.to_lowercase()))
        });
        if q.is_empty() {
            return entries;
        }
        entries
            .into_iter()
            .filter(|e| {
                e.name.to_lowercase().contains(&q)
                    || e.username.to_lowercase().contains(&q)
                    || e.url.to_lowercase().contains(&q)
                    || e.category.to_lowercase().contains(&q)
            })
            .collect()
    }

    fn try_unlock(&mut self) {
        self.lock_error.clear();
        let result = if self.use_answer {
            Vault::open_with_answer(&self.answer)
        } else {
            Vault::open(&self.passcode)
        };
        match result {
            Ok(v) => {
                self.vault = Some(v);
                self.screen = Screen::Main;
                self.selected_id = self
                    .vault
                    .as_ref()
                    .and_then(|v| v.entries().first().map(|e| e.id.clone()));
                self.passcode.zeroize();
                self.answer.zeroize();
            }
            Err(VaultError::RateLimited(secs)) => {
                self.retry_after = secs;
                self.lock_error = format!("Too many attempts. Try again in {}s.", secs);
            }
            Err(e) => {
                self.retry_after = Vault::pending_retry_after_secs();
                self.lock_error = e.to_string();
            }
        }
    }

    fn finish_wizard(&mut self) {
        self.w_error.clear();
        if self.w_passcode.len() < 10 {
            self.w_error = "Passcode must be at least 10 characters.".into();
            return;
        }
        if self.w_passcode != self.w_passcode2 {
            self.w_error = "Passcodes do not match.".into();
            return;
        }
        if self.w_question.trim().is_empty() {
            self.w_error = "Please set a security question.".into();
            return;
        }
        if self.w_answer.trim().is_empty() {
            self.w_error = "Please set the answer to your security question.".into();
            return;
        }
        if self.w_answer != self.w_answer2 {
            self.w_error = "Answers do not match.".into();
            return;
        }
        match Vault::create(&self.w_passcode, &self.w_question, &self.w_answer) {
            Ok(v) => {
                self.vault = Some(v);
                self.screen = Screen::Main;
                self.w_passcode.zeroize();
                self.w_passcode2.zeroize();
                self.w_answer.zeroize();
                self.w_answer2.zeroize();
            }
            Err(e) => self.w_error = e.to_string(),
        }
    }

    fn save_editing(&mut self) {
        let Some(mut entry) = self.editing.take() else {
            return;
        };
        let Some(v) = &mut self.vault else { return };
        let is_new = entry.created_at == 0 || !v.entries().iter().any(|e| e.id == entry.id);
        if is_new {
            entry.created_at = time::OffsetDateTime::now_utc().unix_timestamp();
            let _ = v.add_entry(entry);
        } else {
            let _ = v.update_entry(entry);
        }
    }

    fn copy_to_clipboard(&self, text: &str) {
        if let Ok(mut cb) = arboard::Clipboard::new() {
            let _ = cb.set_text(text.to_string());
        }
        // Clear the clipboard after a delay so the secret doesn't linger.
        let text_owned = text.to_string();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(CLIPBOARD_CLEAR_SECS));
            if let Ok(mut cb) = arboard::Clipboard::new() {
                if cb.get_text().map(|t| t == text_owned).unwrap_or(false) {
                    let _ = cb.set_text("");
                }
            }
        });
    }
}

impl eframe::App for ByakuApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Auto-lock after inactivity.
        if self.screen == Screen::Main
            && self.last_activity.elapsed() > Duration::from_secs(AUTO_LOCK_MINUTES * 60)
        {
            self.lock();
        }
        // Countdown for rate-limited unlock attempts.
        if self.screen == Screen::Lock && self.retry_after > 0 {
            self.retry_after = self.retry_after.saturating_sub(1);
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        match self.screen {
            Screen::Lock => self.ui_lock(ui, &ctx),
            Screen::Wizard => self.ui_wizard(ui),
            Screen::Main => self.ui_main(ui, &ctx),
        }
    }
}

impl ByakuApp {
    fn ui_lock(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(60.0);
                ui.heading(
                    egui::RichText::new("byaku")
                        .size(42.0)
                        .font(egui::FontId::new(
                            42.0,
                            egui::FontFamily::Name("newsreader-bold".into()),
                        )),
                );
                ui.label("Your local password vault");
                ui.add_space(30.0);

                let width = 320.0;
                let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
                if self.use_answer {
                    if !self.question_display.is_empty() {
                        ui.label(egui::RichText::new(&self.question_display).italics());
                    }
                    ui.add_space(8.0);
                    ui.add(
                        egui::TextEdit::singleline(&mut self.answer)
                            .password(true)
                            .desired_width(width)
                            .hint_text("Answer"),
                    );
                    if (ui.button("Unlock").clicked() || enter) && self.retry_after == 0 {
                        self.try_unlock();
                    }
                } else {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.passcode)
                            .password(true)
                            .desired_width(width)
                            .hint_text("Passcode"),
                    );
                    if (ui.button("Unlock").clicked() || enter) && self.retry_after == 0 {
                        self.try_unlock();
                    }
                }

                if !self.lock_error.is_empty() {
                    ui.add_space(8.0);
                    ui.colored_label(egui::Color32::LIGHT_RED, &self.lock_error);
                }
                if self.retry_after > 0 {
                    ui.colored_label(
                        egui::Color32::YELLOW,
                        format!("Retry in {}s", self.retry_after),
                    );
                }

                ui.add_space(12.0);
                if ui
                    .button(if self.use_answer {
                        "Use passcode instead"
                    } else {
                        "Forgot passcode? Use security question"
                    })
                    .clicked()
                {
                    self.use_answer = !self.use_answer;
                    self.lock_error.clear();
                    self.answer.clear();
                    self.passcode.clear();
                }
            });
        });
    }

    fn ui_wizard(&mut self, ui: &mut egui::Ui) {
        egui::CentralPanel::default().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.add_space(40.0);
                ui.heading("Set up your vault");
                ui.label(
                    "Choose a long, memorable passcode — it is the only thing protecting your passwords.",
                );
                ui.add_space(20.0);

                let width = 340.0;
                egui::Grid::new("wizard").num_columns(2).show(ui, |ui| {
                    ui.label("Passcode");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.w_passcode)
                            .password(true)
                            .desired_width(width),
                    );
                    ui.end_row();
                    ui.label("Confirm passcode");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.w_passcode2)
                            .password(true)
                            .desired_width(width),
                    );
                    ui.end_row();
                    ui.label("Security question");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.w_question)
                            .desired_width(width)
                            .hint_text("e.g. What was your first pet's name?"),
                    );
                    ui.end_row();
                    ui.label("Answer");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.w_answer)
                            .password(true)
                            .desired_width(width),
                    );
                    ui.end_row();
                    ui.label("Confirm answer");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.w_answer2)
                            .password(true)
                            .desired_width(width),
                    );
                    ui.end_row();
                });

                ui.add_space(16.0);
                if ui.button("Create vault").clicked() {
                    self.finish_wizard();
                }
                if !self.w_error.is_empty() {
                    ui.add_space(8.0);
                    ui.colored_label(egui::Color32::LIGHT_RED, &self.w_error);
                }
            });
        });
    }

    fn ui_main(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.touch();

        let entries_count = self.filtered_entries().len();
        let block_count = self.vault.as_ref().map(|v| v.block_count()).unwrap_or(0);

        let panel_frame = egui::Frame::new()
            .inner_margin(egui::Margin::symmetric(10, 8))
            .fill(ui.style().visuals.panel_fill)
            .corner_radius(egui::CornerRadius::same(12));

        egui::Panel::top("topbar")
            .frame(panel_frame.clone())
            .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("byaku");
                ui.separator();
                ui.label(format!("{} entries · {} blocks", entries_count, block_count));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Lock").clicked() {
                        self.lock();
                    }
                    if ui.button("Settings").clicked() {
                        if let Some(v) = &self.vault {
                            self.s_question = v.security_question().to_string();
                        }
                        self.settings_open = true;
                    }
                    if ui.button("Add entry").clicked() {
                        let mut e = Entry::new(String::new());
                        e.created_at = 0;
                        self.editing = Some(e);
                    }
                });
            });
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search name, username, URL, category…")
                    .desired_width(f32::INFINITY),
            );
        });

        let entries = self.filtered_entries();
        let selected = self.selected_id.clone();

        egui::Panel::left("entrylist")
            .default_size(280.0)
            .frame(panel_frame)
            .show(ui, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| {
                    for e in &entries {
                        let is_sel = selected.as_deref() == Some(e.id.as_str());
                        let label = if e.name.is_empty() {
                            e.username.clone()
                        } else {
                            e.name.clone()
                        };
                        if ui
                            .selectable_label(is_sel, format!("{}\n{}", label, e.username))
                            .clicked()
                        {
                            self.selected_id = Some(e.id.clone());
                            self.touch();
                        }
                    }
                    if entries.is_empty() {
                        ui.label("No entries yet.");
                    }
                });
            });

        egui::CentralPanel::default().show(ui, |ui| {
            let sel = self
                .selected_id
                .clone()
                .and_then(|id| self.vault.as_ref().and_then(|v| v.find(&id).cloned()));
            match sel {
                Some(e) => self.ui_entry_detail(ui, &e),
                None => {
                    ui.vertical_centered(|ui| {
                        ui.add_space(80.0);
                        ui.label("Select an entry, or add a new one.");
                    });
                }
            }
        });

        // Edit / new-entry dialog
        if self.editing.is_some() {
            let mut open = true;
            let mut save = false;
            let mut cancel = false;
            let mut gen_clicked = false;
            let title = if self.editing.as_ref().map(|e| e.created_at) == Some(0) {
                "New entry"
            } else {
                "Edit entry"
            };
            egui::Window::new(title)
                .open(&mut open)
                .default_width(420.0)
                .show(ctx, |ui| {
                    egui::Grid::new("edit").num_columns(2).show(ui, |ui| {
                        ui.label("Name");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.editing.as_mut().unwrap().name)
                                .desired_width(300.0),
                        );
                        ui.end_row();
                        ui.label("Username / email");
                        ui.add(
                            egui::TextEdit::singleline(
                                &mut self.editing.as_mut().unwrap().username,
                            )
                            .desired_width(300.0),
                        );
                        ui.end_row();
                        ui.label("Password");
                        ui.horizontal(|ui| {
                            let e = self.editing.as_mut().unwrap();
                            ui.add(
                                egui::TextEdit::singleline(&mut e.password)
                                    .password(!self.reveal_password)
                                    .desired_width(220.0),
                            );
                            if ui
                                .small_button(if self.reveal_password { "hide" } else { "show" })
                                .clicked()
                            {
                                self.reveal_password = !self.reveal_password;
                            }
                            if ui.small_button("gen").clicked() {
                                gen_clicked = true;
                            }
                        });
                        ui.end_row();
                        ui.label("URL");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.editing.as_mut().unwrap().url)
                                .desired_width(300.0),
                        );
                        ui.end_row();
                        ui.label("Category");
                        ui.add(
                            egui::TextEdit::singleline(
                                &mut self.editing.as_mut().unwrap().category,
                            )
                            .desired_width(300.0)
                            .hint_text("e.g. email, bank, work"),
                        );
                        ui.end_row();
                        ui.label("Notes");
                        ui.add(
                            egui::TextEdit::multiline(&mut self.editing.as_mut().unwrap().notes)
                                .desired_width(300.0)
                                .desired_rows(3),
                        );
                        ui.end_row();
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Save").clicked() {
                            save = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                        ui.label(format!("password length: {}", self.gen_len));
                        ui.add(egui::Slider::new(&mut self.gen_len, 8..=64));
                    });
                });
            if gen_clicked {
                if let Some(e) = self.editing.as_mut() {
                    e.password = crypto::generate_password(self.gen_len);
                }
            }
            if save {
                self.save_editing();
            } else if cancel || !open {
                self.editing = None;
            }
        }

        // Delete confirmation
        if let Some(id) = self.confirm_delete.clone() {
            let mut open = true;
            let mut do_delete = false;
            let mut cancel = false;
            egui::Window::new("Delete entry")
                .open(&mut open)
                .show(ctx, |ui| {
                    ui.label(
                        "Delete this entry? This appends a delete block to the chain — history is preserved.",
                    );
                    ui.horizontal(|ui| {
                        if ui.button("Delete").clicked() {
                            do_delete = true;
                        }
                        if ui.button("Cancel").clicked() {
                            cancel = true;
                        }
                    });
                });
            if do_delete {
                if let Some(v) = &mut self.vault {
                    let _ = v.delete_entry(&id);
                }
                if self.selected_id.as_deref() == Some(id.as_str()) {
                    self.selected_id = None;
                }
                self.confirm_delete = None;
            } else if cancel || !open {
                self.confirm_delete = None;
            }
        }

        // Settings dialog
        if self.settings_open {
            let mut open = true;
            egui::Window::new("Settings")
                .open(&mut open)
                .default_width(400.0)
                .show(ctx, |ui| {
                    ui.heading("Change passcode");
                    egui::Grid::new("settings").num_columns(2).show(ui, |ui| {
                        ui.label("New passcode");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.s_passcode)
                                .password(true)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                        ui.label("Confirm");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.s_passcode2)
                                .password(true)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                    });
                    if ui.button("Update passcode").clicked() {
                        self.settings_error.clear();
                        if self.s_passcode.len() < 10 {
                            self.settings_error =
                                "Passcode must be at least 10 characters.".into();
                        } else if self.s_passcode != self.s_passcode2 {
                            self.settings_error = "Passcodes do not match.".into();
                        } else if let Some(v) = &mut self.vault {
                            match v.set_passcode(&self.s_passcode) {
                                Ok(_) => {
                                    self.s_passcode.zeroize();
                                    self.s_passcode2.zeroize();
                                }
                                Err(e) => self.settings_error = e.to_string(),
                            }
                        }
                    }
                    ui.separator();
                    ui.heading("Security question");
                    ui.label("Used only if you forget your passcode.");
                    egui::Grid::new("settings_q").num_columns(2).show(ui, |ui| {
                        ui.label("Question");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.s_question)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                        ui.label("New answer");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.s_answer)
                                .password(true)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                        ui.label("Confirm answer");
                        ui.add(
                            egui::TextEdit::singleline(&mut self.s_answer2)
                                .password(true)
                                .desired_width(260.0),
                        );
                        ui.end_row();
                    });
                    if ui.button("Update question & answer").clicked() {
                        self.settings_error.clear();
                        if self.s_question.trim().is_empty() {
                            self.settings_error = "Question cannot be empty.".into();
                        } else if self.s_answer.trim().is_empty() {
                            self.settings_error = "Answer cannot be empty.".into();
                        } else if self.s_answer != self.s_answer2 {
                            self.settings_error = "Answers do not match.".into();
                        } else if let Some(v) = &mut self.vault {
                            match v.set_answer(&self.s_question, &self.s_answer) {
                                Ok(_) => {
                                    self.s_answer.zeroize();
                                    self.s_answer2.zeroize();
                                    self.question_display = self.s_question.clone();
                                }
                                Err(e) => self.settings_error = e.to_string(),
                            }
                        }
                    }
                    if !self.settings_error.is_empty() {
                        ui.colored_label(egui::Color32::LIGHT_RED, &self.settings_error);
                    }
                });
            if !open {
                self.settings_open = false;
            }
        }
    }

    fn ui_entry_detail(&mut self, ui: &mut egui::Ui, e: &Entry) {
        ui.add_space(16.0);
        ui.horizontal(|ui| {
            ui.heading(if e.name.is_empty() { "(unnamed)" } else { &e.name });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Edit").clicked() {
                    self.editing = Some(e.clone());
                    self.touch();
                }
                if ui.button("Delete").clicked() {
                    self.confirm_delete = Some(e.id.clone());
                    self.touch();
                }
            });
        });
        if !e.category.is_empty() {
            ui.label(egui::RichText::new(&e.category).weak());
        }
        ui.separator();

        egui::Grid::new("detail").num_columns(2).show(ui, |ui| {
            ui.label("Username");
            ui.horizontal(|ui| {
                ui.label(&e.username);
                if !e.username.is_empty() && ui.small_button("copy").clicked() {
                    self.copy_to_clipboard(&e.username);
                }
            });
            ui.end_row();
            ui.label("Password");
            ui.horizontal(|ui| {
                ui.label(if self.reveal_password {
                    e.password.clone()
                } else {
                    "••••••••••••".to_string()
                });
                if !e.password.is_empty() {
                    if ui
                        .small_button(if self.reveal_password { "hide" } else { "show" })
                        .clicked()
                    {
                        self.reveal_password = !self.reveal_password;
                    }
                    if ui.small_button("copy").clicked() {
                        self.copy_to_clipboard(&e.password);
                    }
                }
            });
            ui.end_row();
            ui.label("URL");
            ui.horizontal(|ui| {
                ui.label(&e.url);
                if !e.url.is_empty() && ui.small_button("copy").clicked() {
                    self.copy_to_clipboard(&e.url);
                }
            });
            ui.end_row();
            ui.label("Category");
            ui.label(&e.category);
            ui.end_row();
            if !e.notes.is_empty() {
                ui.label("Notes");
                ui.label(&e.notes);
                ui.end_row();
            }
        });
        ui.add_space(8.0);
        ui.weak(format!(
            "created {} · updated {}",
            e.created_at, e.updated_at
        ));
    }
}

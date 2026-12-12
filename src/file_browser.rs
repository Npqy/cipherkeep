// SPDX-License-Identifier: MIT

use crate::vault;
use eframe::egui::{self, Align, Color32, RichText, ScrollArea, TextEdit};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BrowserKind {
    Open,
    Save,
}

pub enum BrowserAction {
    Chosen(PathBuf),
    Cancelled,
}

#[derive(Clone)]
struct BrowserEntry {
    name: String,
    path: PathBuf,
    is_dir: bool,
}

pub struct FileBrowser {
    kind: BrowserKind,
    directory: PathBuf,
    file_name: String,
    show_hidden: bool,
    error: Option<String>,
    entries: Vec<BrowserEntry>,
    loaded_directory: Option<PathBuf>,
    loaded_hidden: bool,
}

const MAX_BROWSER_ENTRIES: usize = 1000;

impl FileBrowser {
    pub fn new(kind: BrowserKind, initial: Option<&Path>) -> Self {
        let fallback = vault::default_book_path()
            .ok()
            .and_then(|path| path.parent().map(Path::to_path_buf))
            .or_else(dirs::home_dir)
            .or_else(|| std::env::current_dir().ok());
        let initial_path = initial.map(Path::to_path_buf);
        let directory = initial_path
            .as_deref()
            .and_then(Path::parent)
            .filter(|path| path.is_dir())
            .map(Path::to_path_buf)
            .or_else(|| initial_path.clone().filter(|path| path.is_dir()))
            .or(fallback)
            .unwrap_or_else(|| PathBuf::from("."));
        let file_name = initial_path
            .as_deref()
            .and_then(Path::file_name)
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| vault::DEFAULT_BOOK_FILE_NAME.to_owned());

        let mut browser = Self {
            kind,
            directory,
            file_name,
            show_hidden: false,
            error: None,
            entries: Vec::new(),
            loaded_directory: None,
            loaded_hidden: false,
        };
        browser.reload();
        browser
    }

    pub fn show(&mut self, ctx: &egui::Context) -> Option<BrowserAction> {
        let title = match self.kind {
            BrowserKind::Open => "选择已有密码本",
            BrowserKind::Save => "创建密码本文件",
        };
        let mut action = None;

        egui::Window::new(title)
            .id(egui::Id::unique("cipherkeep_file_browser"))
            .collapsible(false)
            .resizable(true)
            .default_size([660.0, 500.0])
            .min_size([480.0, 340.0])
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                let mut navigate = None;
                let mut choose = None;

                ui.horizontal(|ui| {
                    if ui.button("← 上一级").clicked() {
                        self.directory.pop();
                    }
                    if ui.button("主目录").clicked() {
                        if let Some(home) = dirs::home_dir() {
                            self.directory = home;
                        }
                    }
                    ui.checkbox(&mut self.show_hidden, "显示隐藏文件");
                });

                self.reload_if_needed();

                ui.add_space(4.0);
                ui.label(
                    RichText::new(self.directory.display().to_string())
                        .monospace()
                        .color(Color32::from_rgb(168, 177, 192)),
                );
                ui.separator();

                let mut directories = self
                    .entries
                    .iter()
                    .filter(|entry| entry.is_dir)
                    .cloned()
                    .collect::<Vec<_>>();
                let mut files = self
                    .entries
                    .iter()
                    .filter(|entry| !entry.is_dir)
                    .cloned()
                    .collect::<Vec<_>>();
                directories.sort_by_key(|entry| entry.name.to_lowercase());
                files.sort_by_key(|entry| entry.name.to_lowercase());

                ScrollArea::vertical()
                    .max_height(300.0)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if directories.is_empty() && files.is_empty() {
                            ui.weak("此目录为空");
                        }
                        for BrowserEntry { name, path, .. } in directories {
                            if ui
                                .add_sized(
                                    [ui.available_width(), 28.0],
                                    egui::Button::new(format!("▸ {name}")),
                                )
                                .clicked()
                            {
                                navigate = Some(path);
                            }
                        }
                        for BrowserEntry { name, path, .. } in files {
                            if self.kind == BrowserKind::Open {
                                if ui
                                    .add_sized(
                                        [ui.available_width(), 26.0],
                                        egui::Button::new(format!("   {name}")),
                                    )
                                    .clicked()
                                {
                                    choose = Some(path);
                                }
                            } else if ui
                                .add_sized(
                                    [ui.available_width(), 26.0],
                                    egui::Button::new(format!("   {name}")),
                                )
                                .clicked()
                            {
                                self.file_name = name;
                            }
                        }
                    });

                if let Some(path) = navigate {
                    self.directory = path;
                    self.error = None;
                }

                if let Some(error) = &self.error {
                    ui.colored_label(Color32::from_rgb(255, 120, 120), error);
                }

                ui.separator();
                if self.kind == BrowserKind::Save {
                    ui.horizontal(|ui| {
                        ui.label("文件名");
                        let response = ui.add(
                            TextEdit::singleline(&mut self.file_name)
                                .desired_width(320.0)
                                .hint_text(vault::DEFAULT_BOOK_FILE_NAME),
                        );
                        if response.lost_focus()
                            && ui.input(|input| input.key_pressed(egui::Key::Enter))
                        {
                            choose = self.build_save_path();
                        }
                    });
                }

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    if self.kind == BrowserKind::Open {
                        ui.weak("单击上方文件即可选择");
                    } else if ui
                        .add(
                            egui::Button::new("使用此文件名创建")
                                .fill(Color32::from_rgb(34, 148, 130)),
                        )
                        .clicked()
                    {
                        choose = self.build_save_path();
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("取消").clicked() {
                            action = Some(BrowserAction::Cancelled);
                        }
                    });
                });

                if let Some(path) = choose {
                    action = Some(BrowserAction::Chosen(path));
                }
            });

        if action.is_some() {
            self.error = None;
        }
        action
    }

    fn reload_if_needed(&mut self) {
        if self.loaded_directory.as_ref() != Some(&self.directory)
            || self.loaded_hidden != self.show_hidden
        {
            self.reload();
        }
    }

    fn reload(&mut self) {
        self.loaded_directory = Some(self.directory.clone());
        self.loaded_hidden = self.show_hidden;
        self.entries.clear();
        let entries = match fs::read_dir(&self.directory) {
            Ok(entries) => entries,
            Err(error) => {
                self.error = Some(format!("无法读取目录: {error}"));
                return;
            }
        };

        let mut truncated = false;
        for entry in entries.filter_map(Result::ok) {
            if self.entries.len() >= MAX_BROWSER_ENTRIES {
                truncated = true;
                break;
            }
            if !self.show_hidden && entry.file_name().to_string_lossy().starts_with('.') {
                continue;
            }
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            self.entries.push(BrowserEntry {
                name: entry.file_name().to_string_lossy().into_owned(),
                path: entry.path(),
                is_dir: file_type.is_dir(),
            });
        }
        self.error = truncated.then(|| format!("目录项目过多，仅显示前 {MAX_BROWSER_ENTRIES} 项"));
    }

    fn build_save_path(&mut self) -> Option<PathBuf> {
        if self.file_name.is_empty() {
            self.error = Some("请输入文件名".to_owned());
            return None;
        }
        let name_path = Path::new(&self.file_name);
        if name_path.components().count() != 1 {
            self.error = Some("文件名不能包含目录分隔符".to_owned());
            return None;
        }
        let path = self.directory.join(&self.file_name);
        match vault::path_kind(&path) {
            Ok(vault::PathKind::Missing) => Some(path),
            Ok(_) => {
                self.error = Some("该文件已存在，请关闭此窗口后直接解锁".to_owned());
                None
            }
            Err(error) => {
                self.error = Some(error.to_string());
                None
            }
        }
    }
}

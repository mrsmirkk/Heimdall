//! «Настройки»: тема, уведомления, трей, ключи фидов и VirusTotal.
//!
//! Тема и уведомления — личные настройки UI (`%APPDATA%\Heimdall\ui.toml`).
//! Ключи уходят в службу и хранятся там под DPAPI; UI их не сохраняет и после
//! отправки стирает из поля ввода.

use gpui::{div, prelude::*, AnyElement, Context, Entity, SharedString};
use heimdall_core::alert::Severity;
use heimdall_core::theme::{ThemeFamily, ThemeMode};

use super::MainView;
use crate::app::AppState;
use crate::theme::{builtin_family, ThemeColors};
use crate::widgets::{self, TextField, Tone};

pub struct FeedKeyField {
    pub source_id: String,
    pub name: String,
    pub field: Entity<TextField>,
}

pub struct SettingsFields {
    pub vt_key: Entity<TextField>,
    pub feed_keys: Vec<FeedKeyField>,
}

impl SettingsFields {
    pub fn new(state: &Entity<AppState>, cx: &mut Context<MainView>) -> Self {
        let mut s = Self { vt_key: cx.new(|cx| TextField::new(cx, "Ключ API VirusTotal", true)), feed_keys: Vec::new() };
        s.sync(state, cx);
        s
    }

    /// Поля для ключей появляются, когда служба прислала конфиг с источниками.
    pub fn sync(&mut self, state: &Entity<AppState>, cx: &mut Context<MainView>) {
        let sources: Vec<(String, String)> = match &state.read(cx).daemon_config {
            Some(cfg) => cfg.feeds.sources.iter().filter(|s| s.auth.is_some()).map(|s| (s.id.clone(), s.name.clone())).collect(),
            None => return,
        };
        for (id, name) in sources {
            if !self.feed_keys.iter().any(|f| f.source_id == id) {
                let field = cx.new(|cx| TextField::new(cx, "Ключ доступа", true));
                self.feed_keys.push(FeedKeyField { source_id: id, name, field });
            }
        }
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    div()
        .id("settings")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(theme_card(c, state, cx))
        .child(behaviour_card(c, state, cx))
        .child(feeds_card(view, c, state, cx))
        .child(vt_card(view, c, state, cx))
        .into_any_element()
}

fn theme_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let sel = &state.ui_config.theme;
    let families = div().flex().flex_wrap().gap_2().children(ThemeFamily::ALL.into_iter().map(|family| {
        let selected = sel.custom.is_none() && sel.family == family;
        widgets::choice(c, SharedString::from(format!("family-{family:?}")), family.display_name(), selected).on_click(cx.listener(
            move |this, _, _, cx| {
                this.state.update(cx, |s, cx| {
                    s.update_ui_config(cx, |u| {
                        u.theme.family = family;
                        u.theme.custom = None;
                    })
                })
            },
        ))
    }));

    let modes = div().flex().gap_2().children(
        [(ThemeMode::System, "Как в системе"), (ThemeMode::Dark, "Тёмная"), (ThemeMode::Light, "Светлая")].into_iter().map(|(mode, label)| {
            widgets::choice(c, SharedString::from(format!("mode-{mode:?}")), label, sel.mode == mode).on_click(cx.listener(
                move |this, _, _, cx| this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.mode = mode)),
            ))
        }),
    );

    let alt = builtin_family(sel.family).dark_alt.filter(|_| sel.custom.is_none()).map(|alt| {
        let on = sel.dark_alternate;
        widgets::choice(c, "dark-alt", format!("Тёмный вариант: {}", alt.name), on).on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.dark_alternate = !on))
        }))
    });

    let customs = state.themes.custom_themes();
    let custom_row = (!customs.is_empty()).then(|| {
        div().flex().flex_wrap().gap_2().children(customs.iter().map(|t| {
            let id = t.id.clone();
            let selected = sel.custom.as_deref() == Some(t.id.as_str());
            widgets::choice(c, SharedString::from(format!("custom-{}", t.id)), t.name.clone(), selected).on_click(cx.listener(
                move |this, _, _, cx| {
                    let id = id.clone();
                    this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.custom = Some(id)))
                },
            ))
        }))
    });

    let dir = crate::config::themes_dir(&state.ui_config);
    widgets::card(c)
        .child(widgets::heading(c, "Тема"))
        .child(families)
        .child(div().flex().flex_wrap().gap_2().child(modes).children(alt))
        .children(custom_row.map(|r| div().flex().flex_col().gap_2().child(widgets::muted(c, "Свои темы")).child(r)))
        .child(widgets::muted(c, format!("Свои темы (TOML/JSON) читаются из {} при запуске.", dir.display())))
}

fn behaviour_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let cfg = &state.ui_config;
    let severities = div().flex().gap_2().children(
        [(Severity::Info, "Все"), (Severity::Warning, "Внимание и выше"), (Severity::Critical, "Только критичные")].into_iter().map(
            |(sev, label)| {
                widgets::choice(c, SharedString::from(format!("toast-{sev:?}")), label, cfg.toast_min_severity == sev).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.toast_min_severity = sev))
                    }),
                )
            },
        ),
    );
    let tray = cfg.minimize_to_tray;
    let tray_available = state.has_tray();
    widgets::card(c)
        .child(widgets::heading(c, "Уведомления и окно"))
        .child(widgets::muted(c, "Системные уведомления о тревогах:"))
        .child(severities)
        .child(
            div().flex().gap_2().child(
                widgets::choice(c, "tray", "Закрытие окна сворачивает в трей", tray && tray_available).on_click(cx.listener(
                    move |this, _, _, cx| this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.minimize_to_tray = !tray)),
                )),
            ),
        )
        .when(!tray_available, |d| d.child(widgets::muted(c, "Значок в трее недоступен: закрытие окна завершит программу.")))
}

fn feeds_card(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let mut card = widgets::card(c).child(widgets::heading(c, "Ключи доступа к фидам")).child(widgets::muted(
        c,
        "Некоторые источники (abuse.ch) требуют бесплатный ключ. Ключ хранится в службе в зашифрованном \
         виде (DPAPI) и не показывается после сохранения. Пустое значение удаляет ключ. Нужны права администратора.",
    ));
    if state.daemon_config.is_none() {
        return card.child(widgets::muted(c, "Список источников загружается…"));
    }
    if view.settings.feed_keys.is_empty() {
        return card.child(widgets::muted(c, "Источников с ключами нет."));
    }
    for (i, f) in view.settings.feed_keys.iter().enumerate() {
        let id = f.source_id.clone();
        let error = state
            .status
            .as_ref()
            .and_then(|s| s.feeds.iter().find(|fs| fs.source_id == f.source_id))
            .and_then(|fs| fs.last_error.clone());
        card = card.child(
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(div().w(gpui::px(220.)).flex_shrink_0().text_sm().child(f.name.clone()))
                        .child(div().flex_1().child(f.field.clone()))
                        .child(widgets::button(c, SharedString::from(format!("feed-key-{i}")), "Сохранить", Tone::Accent).on_click(
                            cx.listener(move |this, _, _, cx| {
                                let Some(field) = this.settings.feed_keys.iter().find(|f| f.source_id == id).map(|f| f.field.clone())
                                else {
                                    return;
                                };
                                let key = field.update(cx, |f, cx| f.take(cx));
                                let id = id.clone();
                                this.state.update(cx, |s, cx| s.set_feed_key(id, key.trim().to_owned(), cx));
                            }),
                        )),
                )
                .children(error.map(|e| div().text_xs().text_color(c.status_warn).child(e))),
        );
    }
    card
}

fn vt_card(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let vt = state.status.as_ref().map(|s| s.vt.clone());
    let enabled = vt.as_ref().map(|v| v.enabled);
    let status = match &vt {
        Some(v) if v.enabled && !v.key_set => "VirusTotal включён, но ключ API не задан.".to_owned(),
        Some(v) if v.enabled => format!(
            "VirusTotal включён. Запросов сегодня: {} из {}; в очереди: {}.",
            v.requests_today, v.daily_limit, v.queued
        ),
        Some(_) => "VirusTotal выключен (по умолчанию). Без вашего решения никакие данные туда не уходят.".to_owned(),
        None => "Состояние загружается…".to_owned(),
    };
    widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(div().flex_1().child(widgets::heading(c, "VirusTotal")))
                .children(enabled.filter(|_| state.daemon_config.is_some()).map(|on| {
                    let (label, tone) = if on { ("Выключить", Tone::Neutral) } else { ("Включить", Tone::Accent) };
                    widgets::button(c, "vt-toggle", label, tone)
                        .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.set_vt_enabled(!on, cx))))
                })),
        )
        .child(widgets::muted(c, status))
        .child(widgets::muted(
            c,
            "Используется только ваш собственный ключ API. Проверка запускается только вашей кнопкой и \
             отправляет лишь хеш; файл уходит на анализ только по команде «Отправить файл…» с подтверждением, \
             без пути и имени. Без сети хеш встаёт в очередь. Включение и ключ — с правами администратора.",
        ))
        .child(
            div()
                .flex()
                .gap_2()
                .child(div().flex_1().child(view.settings.vt_key.clone()))
                .child(widgets::button(c, "vt-save", "Сохранить ключ", Tone::Accent).on_click(cx.listener(|this, _, _, cx| {
                    let key = this.settings.vt_key.update(cx, |f, cx| f.take(cx));
                    this.state.update(cx, |s, cx| s.set_vt_key(key.trim().to_owned(), cx));
                }))),
        )
}

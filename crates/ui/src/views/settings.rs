//! «Настройки»: тема, уведомления, трей, ключи фидов и VirusTotal.
//!
//! Тема и уведомления — личные настройки UI (`%APPDATA%\Heimdall\ui.toml`).
//! Ключи уходят в службу и хранятся там под DPAPI; UI их не сохраняет и после
//! отправки стирает из поля ввода.

use gpui::{div, prelude::*, px, AnyElement, Context, Entity, SharedString};
use heimdall_core::alert::Severity;
use heimdall_core::config::RealtimeConfig;
use heimdall_core::ipc::{FilesIntegrity, ProcessEventSource};
use heimdall_core::theme::{ThemeFamily, ThemeMode};

use super::MainView;
use crate::app::AppState;
use crate::icons::{icon, Icon};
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
        .child(realtime_card(c, state, cx))
        .child(self_protection_card(c, state, cx))
        .child(theme_card(c, state, cx))
        .child(behaviour_card(c, state, cx))
        .child(feeds_card(view, c, state, cx))
        .child(vt_card(view, c, state, cx))
        .into_any_element()
}

fn realtime_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let st = state.status.as_ref().map(|s| &s.realtime);
    let mut card = widgets::card(c).child(widgets::card_header(
        c,
        Icon::ShieldCheck,
        "Защита на лету",
        Some("Проверка запускаемых программ и новых файлов".into()),
    ));
    if let Some(st) = st {
        let (tone, text) = if !st.enabled {
            (Tone::Danger, "Выключена: программы и новые файлы автоматически не проверяются".to_owned())
        } else if !st.active() {
            (Tone::Danger, "Включена, но не работает: источники событий не запустились".to_owned())
        } else {
            let source = match st.process_events {
                Some(ProcessEventSource::Etw) => "запуск программ — события ядра",
                Some(ProcessEventSource::Polling) => "запуск программ — опрос",
                None => "запуск программ не отслеживается",
            };
            (
                Tone::Safe,
                format!(
                    "Работает · {source} · папок под наблюдением: {} · проверено файлов: {} · угроз: {}",
                    st.watched_folders,
                    crate::format::count(st.files_scanned),
                    st.threats
                ),
            )
        };
        card = card.child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::dot(tone.color(c), 8.))
                .child(div().flex_1().min_w_0().text_sm().text_color(c.text_primary).child(text)),
        );
        for p in &st.problems {
            card = card.child(div().text_xs().text_color(c.status_warn).child(p.clone()));
        }
    }
    let Some(cfg) = state.daemon_config.as_ref().map(|d| d.realtime.clone()) else {
        return card.child(widgets::muted(c, "Настройки загружаются…"));
    };
    let toggle = |id: &'static str, title: &'static str, hint: &'static str, on: bool, set: fn(&mut RealtimeConfig, bool)| {
        widgets::switch_row(c, id, title, Some(hint.into()), on).on_click(cx.listener(move |this, _, _, cx| {
            let text = if on { format!("{title}: выключено") } else { format!("{title}: включено") };
            this.state.update(cx, |s, cx| s.update_daemon_config(text, cx, |d| set(&mut d.realtime, !on)))
        }))
    };
    card = card.child(widgets::divider(c)).child(toggle(
        "rt-enabled",
        "Защита на лету",
        "Главный выключатель",
        cfg.enabled,
        |r, v| r.enabled = v,
    ));
    if cfg.enabled {
        card = card
            .child(toggle(
                "rt-processes",
                "Проверять запускаемые программы",
                "Каждая программа проверяется при запуске; повторный запуск берётся из кеша, пока не обновятся базы",
                cfg.scan_process_starts,
                |r, v| r.scan_process_starts = v,
            ))
            .child(toggle(
                "rt-folders",
                "Следить за папками пользователей",
                "«Загрузки», «Рабочий стол», временные файлы и автозапуск: новый файл проверяется сразу после записи",
                cfg.watch_user_folders,
                |r, v| r.watch_user_folders = v,
            ))
            .child(toggle(
                "rt-freeze",
                "Замораживать процесс при уверенном обнаружении",
                "Хеш-база, ClamAV или два модуля сразу. Заморозка обратима: завершить, убрать в карантин или возобновить решаете вы",
                cfg.freeze_on_detection,
                |r, v| r.freeze_on_detection = v,
            ));
    }
    card.child(widgets::muted(c, "Изменение настроек — с правами администратора."))
}

fn self_protection_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let mut card = widgets::card(c).child(widgets::card_header(
        c,
        Icon::Lock,
        "Самозащита",
        Some("Защита службы Heimdall от остановки и подмены".into()),
    ));
    let line = |tone: Tone, text: String| {
        div()
            .flex()
            .items_center()
            .gap_2()
            .child(widgets::dot(tone.color(c), 8.))
            .child(div().flex_1().min_w_0().text_sm().text_color(c.text_primary).child(text))
    };
    if let Some(sp) = state.status.as_ref().map(|s| &s.self_protection) {
        if !sp.supported {
            card = card.child(line(Tone::Neutral, "Работает, только когда службу запускает Windows (не в консольном режиме разработки)".into()));
        } else if !sp.enabled {
            card = card.child(line(Tone::Danger, "Выключена: службу можно остановить, изменить и удалить".into()));
        } else {
            if let Some(until) = sp.maintenance_until {
                card = card.child(line(
                    Tone::Warn,
                    format!("Приостановлена для обновления или удаления до {}", crate::format::when(until, heimdall_core::Timestamp::now())),
                ));
            } else {
                card = card.child(line(
                    if sp.service_locked { Tone::Safe } else { Tone::Danger },
                    if sp.service_locked {
                        "Служба: остановить, изменить или удалить её нельзя".into()
                    } else {
                        "Служба: защита не установлена".into()
                    },
                ));
            }
            card = card.child(line(
                if sp.process_locked { Tone::Safe } else { Tone::Danger },
                if sp.process_locked {
                    "Процесс: без отладочных привилегий его нельзя завершить, приостановить или прочитать память".into()
                } else {
                    "Процесс: защита не установлена".into()
                },
            ));
            let (tone, text) = match &sp.files {
                FilesIntegrity::Ok => (Tone::Safe, "Файлы программы совпадают с установленными".to_owned()),
                FilesIntegrity::Unknown => (Tone::Neutral, "Файлы программы ещё не проверены".to_owned()),
                FilesIntegrity::NoManifest => {
                    (Tone::Warn, "Нет сведений от установщика о файлах программы — переустановите Heimdall".to_owned())
                }
                FilesIntegrity::Modified(list) => (Tone::Danger, format!("Файлы изменены: {} — переустановите Heimdall", list.join(", "))),
            };
            card = card.child(line(tone, text));
            if sp.tamper_events > 0 {
                card = card.child(line(Tone::Danger, format!("Попыток вмешательства с запуска службы: {}", sp.tamper_events)));
            }
        }
        for p in &sp.problems {
            card = card.child(div().text_xs().text_color(c.status_warn).child(p.clone()));
        }
    }
    let Some(on) = state.daemon_config.as_ref().map(|d| d.self_protection.enabled) else {
        return card.child(widgets::muted(c, "Настройки загружаются…"));
    };
    card.child(widgets::divider(c))
        .child(
            widgets::switch_row(
                c,
                "sp-enabled",
                "Самозащита",
                Some("Выключите, только если нужно остановить службу вручную: тогда её сможет остановить и вредоносная программа".into()),
                on,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                let text = if on { "Самозащита выключена" } else { "Самозащита включена" };
                this.state.update(cx, |s, cx| s.update_daemon_config(text, cx, |d| d.self_protection.enabled = !on))
            })),
        )
        .child(widgets::muted(
            c,
            "Закрывает приёмы обычных вредоносных скриптов: sc stop, net stop, sc config, правку службы в реестре и подмену файлов. \
             Программа с отладочными привилегиями (например, taskkill от администратора) процесс завершить может, но Windows \
             сразу перезапустит службу, а вы получите уведомление. Полную защиту процесса Windows даёт только антивирусам, \
             подписанным Microsoft. Изменение — с правами администратора.",
        ))
}

fn theme_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let sel = &state.ui_config.theme;
    let families = div().flex().flex_wrap().gap_3().children(ThemeFamily::ALL.into_iter().map(|family| {
        let selected = sel.custom.is_none() && sel.family == family;
        let f = builtin_family(family);
        theme_tile(c, SharedString::from(format!("family-{family:?}")), family.display_name(), &f.dark.colors, &f.light.colors, selected)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.update(cx, |s, cx| {
                    s.update_ui_config(cx, |u| {
                        u.theme.family = family;
                        u.theme.custom = None;
                    })
                })
            }))
    }));

    let modes = widgets::segmented(c).children(
        [(ThemeMode::System, "Как в системе"), (ThemeMode::Dark, "Тёмная"), (ThemeMode::Light, "Светлая")].into_iter().map(|(mode, label)| {
            widgets::segment(c, SharedString::from(format!("mode-{mode:?}")), label, sel.mode == mode).on_click(cx.listener(
                move |this, _, _, cx| this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.mode = mode)),
            ))
        }),
    );

    let alt = builtin_family(sel.family).dark_alt.filter(|_| sel.custom.is_none()).map(|alt| {
        let on = sel.dark_alternate;
        widgets::switch_row(
            c,
            "dark-alt",
            format!("Тёмный вариант: {}", alt.name),
            Some("Альтернативная тёмная палитра этого семейства".into()),
            on,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.dark_alternate = !on))
        }))
    });

    let customs = state.themes.custom_themes();
    let custom_row = (!customs.is_empty()).then(|| {
        div().flex().flex_wrap().gap_3().children(customs.iter().map(|t| {
            let id = t.id.clone();
            let selected = sel.custom.as_deref() == Some(t.id.as_str());
            let dark = t.dark.as_ref().or(t.light.as_ref()).map(|v| v.colors).unwrap_or(*c);
            let light = t.light.as_ref().or(t.dark.as_ref()).map(|v| v.colors).unwrap_or(*c);
            theme_tile(c, SharedString::from(format!("custom-{}", t.id)), t.name.clone(), &dark, &light, selected).on_click(
                cx.listener(move |this, _, _, cx| {
                    let id = id.clone();
                    this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.custom = Some(id)))
                }),
            )
        }))
    });

    let dir = crate::config::themes_dir(&state.ui_config);
    widgets::card(c)
        .child(widgets::card_header(c, Icon::Palette, "Оформление", Some("Цветовая схема и яркость интерфейса".into())))
        .child(
            div()
                .flex()
                .items_center()
                .gap_4()
                .child(div().text_sm().text_color(c.text_primary).child("Яркость"))
                .child(modes),
        )
        .children(alt)
        .child(widgets::section_label(c, "Цветовая схема"))
        .child(families)
        .children(custom_row.map(|r| div().flex().flex_col().gap_2().child(widgets::section_label(c, "Свои темы")).child(r)))
        .child(widgets::muted(c, format!("Свои темы (TOML/JSON) читаются из {} при запуске.", dir.display())))
}

/// Плитка темы: слева тёмный вариант, справа светлый.
fn theme_tile(
    c: &ThemeColors,
    id: SharedString,
    name: impl Into<SharedString>,
    dark: &ThemeColors,
    light: &ThemeColors,
    selected: bool,
) -> gpui::Stateful<gpui::Div> {
    let half = |v: &ThemeColors| {
        div()
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .gap(px(5.))
            .p(px(7.))
            .bg(v.bg_base)
            .child(div().h(px(9.)).w_full().rounded(px(3.)).bg(v.bg_surface).border_1().border_color(v.border_subtle))
            .child(
                div()
                    .flex()
                    .gap(px(3.))
                    .child(widgets::dot(v.accent, 7.))
                    .child(widgets::dot(v.status_safe, 7.))
                    .child(widgets::dot(v.status_warn, 7.))
                    .child(widgets::dot(v.status_danger, 7.)),
            )
            .child(div().h(px(4.)).w(px(36.)).rounded_full().bg(v.text_muted.with_alpha(0.7)))
    };
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    div()
        .id(id)
        .flex()
        .flex_col()
        .w(px(152.))
        .rounded(px(9.))
        .overflow_hidden()
        .bg(c.bg_surface)
        .border_2()
        .border_color(if selected { c.accent } else { c.border_subtle })
        .cursor_pointer()
        .when(!selected, |d| d.hover(move |s| s.border_color(hover)))
        .child(div().flex().h(px(52.)).child(half(dark)).child(half(light)))
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .px(px(10.))
                .py(px(7.))
                .border_t_1()
                .border_color(c.border_subtle)
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_sm()
                        .text_color(c.text_primary)
                        .when(selected, |d| d.font_weight(gpui::FontWeight::SEMIBOLD))
                        .child(name.into()),
                )
                .when(selected, |d| d.child(icon(Icon::CheckCircle, 15., c.accent))),
        )
}

fn behaviour_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let cfg = &state.ui_config;
    let severities = widgets::segmented(c).children(
        [(Severity::Info, "Все"), (Severity::Warning, "Внимание и выше"), (Severity::Critical, "Только критичные")].into_iter().map(
            |(sev, label)| {
                widgets::segment(c, SharedString::from(format!("toast-{sev:?}")), label, cfg.toast_min_severity == sev).on_click(
                    cx.listener(move |this, _, _, cx| {
                        this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.toast_min_severity = sev))
                    }),
                )
            },
        ),
    );
    let tray = cfg.minimize_to_tray;
    let confirm_clear = cfg.confirm_clear_history;
    let tray_available = state.has_tray();
    widgets::card(c)
        .child(widgets::card_header(c, Icon::Bell, "Уведомления и окно", None))
        .child(
            div()
                .flex()
                .items_center()
                .gap_4()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .child(div().text_sm().text_color(c.text_primary).child("Системные уведомления"))
                        .child(div().text_xs().text_color(c.text_muted).child("О каких тревогах сообщать всплывающим окном")),
                )
                .child(severities),
        )
        .child(widgets::divider(c))
        .child(
            widgets::switch_row(
                c,
                "tray",
                "Сворачивать в трей при закрытии",
                Some(if tray_available {
                    "Окно закрывается, защита и уведомления продолжают работать".into()
                } else {
                    "Значок в трее недоступен: закрытие окна завершит программу".into()
                }),
                tray && tray_available,
            )
            .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.minimize_to_tray = !tray)))),
        )
        .child(widgets::divider(c))
        .child(
            widgets::switch_row(
                c,
                "confirm-clear",
                "Спрашивать перед очисткой истории",
                Some(if confirm_clear {
                    "Перед очисткой событий или проверок появится окно подтверждения".into()
                } else {
                    "История событий и проверок очищается сразу по нажатию кнопки".into()
                }),
                confirm_clear,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.confirm_clear_history = !confirm_clear))
            })),
        )
}

fn feeds_card(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let mut card = widgets::card(c).child(widgets::card_header(c, Icon::Key, "Ключи доступа к источникам", None)).child(widgets::muted(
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
                        .child(div().w(gpui::px(280.)).flex_shrink_0().text_sm().text_color(c.text_primary).child(f.name.clone()))
                        .child(div().flex_1().child(f.field.clone()))
                        .child(widgets::button(c, SharedString::from(format!("feed-key-{i}")), "Сохранить", Tone::Neutral).on_click(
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
                .child(widgets::icon_tile(c, Icon::Cloud, Tone::Accent, 32.))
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
                .child(widgets::button(c, "vt-save", "Сохранить ключ", Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    let key = this.settings.vt_key.update(cx, |f, cx| f.take(cx));
                    this.state.update(cx, |s, cx| s.set_vt_key(key.trim().to_owned(), cx));
                }))),
        )
}

//! «Настройки»: тема, уведомления, трей, ключи фидов и VirusTotal.
//!
//! Тема и уведомления — личные настройки UI (`%APPDATA%\Heimdall\ui.toml`).
//! Ключи уходят в службу и хранятся там под DPAPI; UI их не сохраняет и после
//! отправки стирает из поля ввода.

use gpui::{div, prelude::*, px, AnyElement, Context, Entity, SharedString};
use heimdall_core::alert::Severity;
use heimdall_core::config::{GlassMode, RealtimeConfig};
use heimdall_core::ipc::{FilesIntegrity, ProcessEventSource};
use heimdall_core::i18n::{Lang, LanguagePref};
use heimdall_core::theme::{Appearance, ThemeFamily, ThemeMode};

use super::{card_columns, in_columns, MainView};
use crate::app::AppState;
use crate::glass;
use crate::icons::{icon, Icon};
use crate::theme::{builtin_family, Theme, ThemeColors};
use crate::widgets::{self, TextField, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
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
        let mut s = Self { vt_key: cx.new(|cx| TextField::new(cx, ("Ключ API VirusTotal", "VirusTotal API key"), true)), feed_keys: Vec::new() };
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
                let field = cx.new(|cx| TextField::new(cx, ("Ключ доступа", "Access key"), true));
                self.feed_keys.push(FeedKeyField { source_id: id, name, field });
            }
        }
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let realtime = realtime_card(c, state, cx).into_any_element();
    let own = self_protection_card(c, state, cx).into_any_element();
    let theme = theme_card(view, c, state, cx).into_any_element();
    let behaviour = behaviour_card(c, state, cx).into_any_element();
    let feeds = feeds_card(view, c, state, cx).into_any_element();
    let vt = vt_card(view, c, state, cx).into_any_element();
    in_columns(match card_columns(view.content_w) {
        1 => vec![vec![realtime, own, theme, behaviour, feeds, vt]],
        2 => vec![vec![realtime, behaviour, feeds], vec![own, theme, vt]],
        _ => vec![vec![realtime, behaviour], vec![own, theme], vec![feeds, vt]],
    })
    .into_any_element()
}

fn realtime_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let st = state.status.as_ref().map(|s| &s.realtime);
    let mut card = widgets::card(c).child(widgets::card_header(
        c,
        Icon::ShieldCheck,
        t("Защита на лету", "Real-time protection"),
        Some(t("Проверка запускаемых программ и новых файлов", "Scanning programs as they start and new files").into()),
    ));
    if let Some(st) = st {
        let (tone, text) = if !st.enabled {
            (Tone::Danger, t("Выключена: программы и новые файлы автоматически не проверяются", "Off: programs and new files are not scanned automatically").to_owned())
        } else if !st.active() {
            (Tone::Danger, t("Включена, но не работает: источники событий не запустились", "On but not working: event sources did not start").to_owned())
        } else {
            let source = match st.process_events {
                Some(ProcessEventSource::Etw) => t("запуск программ — события ядра", "program starts: kernel events"),
                Some(ProcessEventSource::Polling) => t("запуск программ — опрос", "program starts: polling"),
                None => t("запуск программ не отслеживается", "program starts are not tracked"),
            };
            (
                Tone::Safe,
                tr!(
                    "Работает · {source} · папок под наблюдением: {} · проверено файлов: {} · угроз: {}", "Running · {source} · folders watched: {} · files scanned: {} · threats: {}",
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
    let Some((cfg, archives)) = state.daemon_config.as_ref().map(|d| (d.realtime.clone(), d.scanner.scan_archives)) else {
        return card.child(widgets::muted(c, t("Настройки загружаются…", "Loading settings…")));
    };
    let toggle = |id: &'static str, title: &'static str, hint: &'static str, on: bool, set: fn(&mut RealtimeConfig, bool)| {
        widgets::switch_row(c, id, title, Some(hint.into()), on).on_click(cx.listener(move |this, _, _, cx| {
            let text = if on { tr!("{title}: выключено", "{title}: off") } else { tr!("{title}: включено", "{title}: on") };
            this.state.update(cx, |s, cx| s.update_daemon_config(text, cx, |d| set(&mut d.realtime, !on)))
        }))
    };
    card = card.child(widgets::divider(c)).child(toggle(
        "rt-enabled",
        t("Защита на лету", "Real-time protection"),
        t("Главный выключатель", "Main switch"),
        cfg.enabled,
        |r, v| r.enabled = v,
    ));
    if cfg.enabled {
        card = card
            .child(toggle(
                "rt-processes",
                t("Проверять запускаемые программы", "Scan programs as they start"),
                t("Каждая программа проверяется при запуске; повторный запуск берётся из кеша, пока не обновятся базы", "Each program is scanned when it starts; repeat starts use the cache until the databases update"),
                cfg.scan_process_starts,
                |r, v| r.scan_process_starts = v,
            ))
            .child(toggle(
                "rt-folders",
                t("Следить за папками пользователей", "Watch user folders"),
                t("«Загрузки», «Рабочий стол», временные файлы и автозапуск: новый файл проверяется сразу после записи", "Downloads, Desktop, temporary files and startup folders: a new file is scanned right after it is written"),
                cfg.watch_user_folders,
                |r, v| r.watch_user_folders = v,
            ))
            .child(toggle(
                "rt-freeze",
                t("Замораживать процесс при уверенном обнаружении", "Freeze the process on a confident detection"),
                t("Хеш-база, ClamAV или два модуля сразу. Заморозка обратима: завершить, убрать в карантин или возобновить решаете вы", "Hash database, ClamAV, or two modules at once. Freezing is reversible: you decide whether to end, quarantine or resume"),
                cfg.freeze_on_detection,
                |r, v| r.freeze_on_detection = v,
            ));
    }
    let title = t("Проверять файлы внутри архивов", "Scan files inside archives");
    card = card.child(
        widgets::switch_row(
            c,
            "scan-archives",
            title,
            Some(t("ZIP, 7z, RAR, CAB, образы ISO, установщики MSI и NSIS, самораспаковывающиеся программы — на лету и по запросу. Содержимое под паролем не читается", "ZIP, 7z, RAR, CAB, ISO images, MSI and NSIS installers and self-extracting programs, in real time and on demand. Password-protected contents cannot be read").into()),
            archives,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            let text = if archives { tr!("{title}: выключено", "{title}: off") } else { tr!("{title}: включено", "{title}: on") };
            this.state.update(cx, |s, cx| s.update_daemon_config(text, cx, |d| d.scanner.scan_archives = !archives))
        })),
    );
    let idle = state.daemon_config.as_ref().is_some_and(|d| d.scanner.idle_scan);
    let title = t("Проверять заранее, во время простоя", "Scan ahead while idle");
    card = card.child(
        widgets::switch_row(
            c,
            "scan-idle",
            title,
            Some(t("Когда компьютер свободен и работает от сети, служба тихо проверяет обновившееся. Тогда быстрая проверка занимает секунды", "When the computer is idle and plugged in, the service quietly checks what has changed. A quick scan then takes seconds").into()),
            idle,
        )
        .on_click(cx.listener(move |this, _, _, cx| {
            let text = if idle { tr!("{title}: выключено", "{title}: off") } else { tr!("{title}: включено", "{title}: on") };
            this.state.update(cx, |s, cx| s.update_daemon_config(text, cx, |d| d.scanner.idle_scan = !idle))
        })),
    );
    card.child(widgets::muted(c, t("Изменение настроек — с правами администратора.", "Changing settings requires administrator rights.")))
}

fn self_protection_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let mut card = widgets::card(c).child(widgets::card_header(
        c,
        Icon::Lock,
        t("Самозащита", "Self-protection"),
        Some(t("Защита службы Heimdall от остановки и подмены", "Protects the Heimdall service from being stopped or replaced").into()),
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
            card = card.child(line(Tone::Neutral, t("Работает, только когда службу запускает Windows (не в консольном режиме разработки)", "Works only when Windows starts the service (not in console development mode)").into()));
        } else if !sp.enabled {
            card = card.child(line(Tone::Danger, t("Выключена: службу можно остановить, изменить и удалить", "Off: the service can be stopped, changed and deleted").into()));
        } else {
            if let Some(until) = sp.maintenance_until {
                card = card.child(line(
                    Tone::Warn,
                    tr!("Приостановлена для обновления или удаления до {}", "Paused for an update or uninstall until {}", crate::format::when(until, heimdall_core::Timestamp::now())),
                ));
            } else {
                card = card.child(line(
                    if sp.service_locked { Tone::Safe } else { Tone::Danger },
                    if sp.service_locked {
                        t("Служба: остановить, изменить или удалить её нельзя", "Service: it cannot be stopped, changed or deleted").into()
                    } else {
                        t("Служба: защита не установлена", "Service: protection is not applied").into()
                    },
                ));
            }
            card = card.child(line(
                if sp.process_locked { Tone::Safe } else { Tone::Danger },
                if sp.process_locked {
                    t("Процесс: без отладочных привилегий его нельзя завершить, приостановить или прочитать память", "Process: without debug privileges it cannot be ended, suspended or have its memory read").into()
                } else {
                    t("Процесс: защита не установлена", "Process: protection is not applied").into()
                },
            ));
            let (tone, text) = match &sp.files {
                FilesIntegrity::Ok => (Tone::Safe, t("Файлы программы совпадают с установленными", "Program files match the installed ones").to_owned()),
                FilesIntegrity::Unknown => (Tone::Neutral, t("Файлы программы ещё не проверены", "Program files have not been checked yet").to_owned()),
                FilesIntegrity::NoManifest => {
                    (Tone::Warn, t("Нет сведений от установщика о файлах программы — переустановите Heimdall", "No file information from the installer: reinstall Heimdall").to_owned())
                }
                FilesIntegrity::Modified(list) => (Tone::Danger, tr!("Файлы изменены: {} — переустановите Heimdall", "Files changed: {}; reinstall Heimdall", list.join(", "))),
            };
            card = card.child(line(tone, text));
            if sp.tamper_events > 0 {
                card = card.child(line(Tone::Danger, tr!("Попыток вмешательства с запуска службы: {}", "Tampering attempts since the service started: {}", sp.tamper_events)));
            }
        }
        for p in &sp.problems {
            card = card.child(div().text_xs().text_color(c.status_warn).child(p.clone()));
        }
    }
    let Some(on) = state.daemon_config.as_ref().map(|d| d.self_protection.enabled) else {
        return card.child(widgets::muted(c, t("Настройки загружаются…", "Loading settings…")));
    };
    card.child(widgets::divider(c))
        .child(
            widgets::switch_row(
                c,
                "sp-enabled",
                t("Самозащита", "Self-protection"),
                Some(t("Выключите, только если нужно остановить службу вручную: тогда её сможет остановить и вредоносная программа", "Turn it off only if you need to stop the service by hand: malware could then stop it too").into()),
                on,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                let text = if on { t("Самозащита выключена", "Self-protection is off") } else { t("Самозащита включена", "Self-protection is on") };
                this.state.update(cx, |s, cx| s.update_daemon_config(text, cx, |d| d.self_protection.enabled = !on))
            })),
        )
        .child(widgets::muted(
            c,
            t("Закрывает приёмы обычных вредоносных скриптов: sc stop, net stop, sc config, правку службы в реестре и подмену файлов. \
             Программа с отладочными привилегиями (например, taskkill от администратора) процесс завершить может, но Windows \
             сразу перезапустит службу, а вы получите уведомление. Полную защиту процесса Windows даёт только антивирусам, \
             подписанным Microsoft. Изменение — с правами администратора.", "Blocks the tricks of ordinary malicious scripts: sc stop, net stop, sc config, editing the service in the registry and replacing files. A program with debug privileges (for example, taskkill run as administrator) can still end the process, but Windows restarts the service right away and you get a notification. Full process protection is given by Windows only to antivirus programs signed by Microsoft. Changing this requires administrator rights."),
        ))
}

fn theme_card(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let sel = &state.ui_config.theme;
    let families = div().flex().flex_wrap().gap_3().children(ThemeFamily::ALL.into_iter().map(|family| {
        let selected = sel.custom.is_none() && sel.family == family;
        let f = builtin_family(family);
        theme_tile(c, SharedString::from(format!("family-{family:?}")), family.display_name(), &f.dark.into(), &f.light.into(), selected)
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.update(cx, |s, cx| {
                    s.update_ui_config(cx, |u| {
                        u.theme.family = family;
                        u.theme.custom = None;
                    })
                })
            }))
    }));

    let modes = widgets::segmented(c, "theme-modes").children(
        [(ThemeMode::System, t("Как в системе", "Same as system")), (ThemeMode::Dark, t("Тёмная", "Dark")), (ThemeMode::Light, t("Светлая", "Light"))].into_iter().map(|(mode, label)| {
            widgets::segment(c, SharedString::from(format!("mode-{mode:?}")), label, sel.mode == mode).on_click(cx.listener(
                move |this, _, _, cx| this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.mode = mode)),
            ))
        }),
    );

    let mode = state.ui_config.glass;
    let looks = widgets::segmented(c, "glass-mode").children(
        [(GlassMode::Clear, t("Стекло", "Glass")), (GlassMode::Dense, t("Плотное стекло", "Dense glass")), (GlassMode::Off, t("Без прозрачности", "Opaque"))].into_iter().map(|(m, label)| {
            widgets::segment(c, SharedString::from(format!("glass-{m:?}")), label, mode == m).on_click(cx.listener(
                move |this, _, _, cx| this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.glass = m)),
            ))
        }),
    );
    let no_glass = !view.glass_available;

    let alt = builtin_family(sel.family).dark_alt.filter(|_| sel.custom.is_none()).map(|alt| {
        let on = sel.dark_alternate;
        widgets::switch_row(
            c,
            "dark-alt",
            tr!("Тёмный вариант: {}", "Dark variant: {}", alt.name),
            Some(t("Альтернативная тёмная палитра этого семейства", "An alternative dark palette of this family").into()),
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
            let (dark, light) = (t.variant(Appearance::Dark), t.variant(Appearance::Light));
            theme_tile(c, SharedString::from(format!("custom-{}", t.id)), t.name.clone(), dark, light, selected).on_click(
                cx.listener(move |this, _, _, cx| {
                    let id = id.clone();
                    this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.theme.custom = Some(id)))
                }),
            )
        }))
    });

    let lang_pref = state.ui_config.language;
    let system_lang = heimdall_core::i18n::detect_system(true);
    let languages = widgets::segmented(c, "languages").children(
        [
            (LanguagePref::System, tr!("Как в системе ({})", "Same as system ({})", system_lang.native_name())),
            (LanguagePref::Russian, Lang::Ru.native_name().to_string()),
            (LanguagePref::English, Lang::En.native_name().to_string()),
        ]
        .into_iter()
        .map(|(pref, label)| {
            widgets::segment(c, SharedString::from(format!("lang-{pref:?}")), label, lang_pref == pref)
                .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.set_language(pref, cx))))
        }),
    );

    let dir = crate::config::themes_dir(&state.ui_config);
    widgets::card(c)
        .child(widgets::card_header(c, Icon::Palette, t("Оформление", "Appearance"), Some(t("Язык, цветовая схема и яркость интерфейса", "Language, color scheme and interface brightness").into())))
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_4()
                .child(div().text_sm().text_color(c.text_primary).child(t("Язык", "Language")))
                .child(languages),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_4()
                .child(div().text_sm().text_color(c.text_primary).child(t("Яркость", "Brightness")))
                .child(modes),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_4()
                .child(div().text_sm().text_color(c.text_primary).child(t("Панели", "Panels")))
                .child(looks)
                .when(no_glass, |d| {
                    d.child(div().text_xs().text_color(c.text_muted).child(t(
                        "Видеокарта этого компьютера не показывает стекло — панели непрозрачные",
                        "This computer's graphics card cannot show glass, so panels are opaque",
                    )))
                }),
        )
        .children(alt)
        .child(widgets::section_label(c, t("Цветовая схема", "Color scheme")))
        .child(families)
        .children(custom_row.map(|r| div().flex().flex_col().gap_2().child(widgets::section_label(c, t("Свои темы", "Custom themes"))).child(r)))
        .child(widgets::muted(c, tr!("Свои темы (TOML/JSON) читаются из {} при запуске.", "Custom themes (TOML/JSON) are read from {} at startup.", dir.display())))
}

/// Плитка темы: слева тёмный вариант, справа светлый.
fn theme_tile(
    c: &ThemeColors,
    id: SharedString,
    name: impl Into<SharedString>,
    dark: &Theme,
    light: &Theme,
    selected: bool,
) -> gpui::Stateful<gpui::Div> {
    let half = |theme: &Theme| {
        let v = &theme.colors;
        // На стекле плитка показывает то, что будет в окне: складки фона и карточку над ними.
        let [low, high, card] = if c.glass { glass::swatch(theme) } else { [v.bg_base, v.bg_base, v.bg_surface] };
        let accent = if c.glass { glass::scheme(theme).on_card.accent } else { v.accent };
        div()
            .flex()
            .flex_col()
            .flex_1()
            .h_full()
            .gap(px(5.))
            .p(px(7.))
            .bg(gpui::linear_gradient(150., gpui::linear_color_stop(low, 0.), gpui::linear_color_stop(high, 1.)))
            .child(div().h(px(9.)).w_full().rounded(px(3.)).bg(card).border_1().border_color(v.border_subtle))
            .child(
                div()
                    .flex()
                    .gap(px(3.))
                    .child(widgets::dot(accent, 7.))
                    .child(widgets::dot(v.status_safe, 7.))
                    .child(widgets::dot(v.status_warn, 7.))
                    .child(widgets::dot(v.status_danger, 7.)),
            )
            .child(div().h(px(4.)).w(px(36.)).rounded_full().bg(v.text_muted.with_alpha(0.7)))
    };
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    let corner = if c.glass { 14. } else { 9. };
    div()
        .id(id)
        .flex()
        .flex_col()
        .w(px(152.))
        .rounded(px(corner))
        .overflow_hidden()
        .bg(if c.glass { c.bg_base } else { c.bg_surface })
        .border_2()
        .border_color(if selected { c.accent } else { c.border_subtle })
        .cursor_pointer()
        .when(!selected, |d| d.hover(move |s| s.border_color(hover)))
        .child(
            // Скругление рамки детей не обрезает: углы картинок скругляются сами.
            div().flex().h(px(52.)).child(half(dark).rounded_tl(px(corner - 2.))).child(half(light).rounded_tr(px(corner - 2.))),
        )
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
    let severities = widgets::segmented(c, "toast-levels").children(
        [(Severity::Info, t("Все", "All")), (Severity::Warning, t("Внимание и выше", "Warning and above")), (Severity::Critical, t("Только критичные", "Critical only"))].into_iter().map(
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
        .child(widgets::card_header(c, Icon::Bell, t("Уведомления и окно", "Notifications and window"), None))
        .child(
            // Не хватает места рядом — выбор целиком уходит на строку ниже.
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_x_4()
                .gap_y_2()
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .flex_1()
                        .min_w(px(260.))
                        .child(div().text_sm().text_color(c.text_primary).child(t("Системные уведомления", "System notifications")))
                        .child(div().text_xs().text_color(c.text_muted).child(t("О каких тревогах сообщать всплывающим окном", "Which alerts to show as pop-up notifications"))),
                )
                .child(severities),
        )
        .child(widgets::divider(c))
        .child(
            widgets::switch_row(
                c,
                "tray",
                t("Сворачивать в трей при закрытии", "Minimize to tray on close"),
                Some(if tray_available {
                    t("Окно закрывается, защита и уведомления продолжают работать", "The window closes; protection and notifications keep working").into()
                } else {
                    t("Значок в трее недоступен: закрытие окна завершит программу", "The tray icon is unavailable: closing the window exits the program").into()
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
                t("Спрашивать перед очисткой истории", "Ask before clearing history"),
                Some(if confirm_clear {
                    t("Перед очисткой событий или проверок появится окно подтверждения", "A confirmation window appears before events or scans are cleared").into()
                } else {
                    t("История событий и проверок очищается сразу по нажатию кнопки", "Event and scan history is cleared as soon as you press the button").into()
                }),
                confirm_clear,
            )
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.update(cx, |s, cx| s.update_ui_config(cx, |u| u.confirm_clear_history = !confirm_clear))
            })),
        )
}

fn feeds_card(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> impl IntoElement {
    let mut card = widgets::card(c).child(widgets::card_header(c, Icon::Key, t("Ключи доступа к источникам", "Source access keys"), None)).child(widgets::muted(
        c,
        t("Некоторые источники (abuse.ch) требуют бесплатный ключ. Ключ хранится в службе в зашифрованном \
         виде (DPAPI) и не показывается после сохранения. Пустое значение удаляет ключ. Нужны права администратора.", "Some sources (abuse.ch) require a free key. The key is stored encrypted in the service (DPAPI) and is not shown after saving. An empty value deletes the key. Administrator rights are required."),
    ));
    if state.daemon_config.is_none() {
        return card.child(widgets::muted(c, t("Список источников загружается…", "Loading sources…")));
    }
    if view.settings.feed_keys.is_empty() {
        return card.child(widgets::muted(c, t("Источников с ключами нет.", "No sources use keys.")));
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
                        .child(widgets::button(c, SharedString::from(format!("feed-key-{i}")), t("Сохранить", "Save"), Tone::Neutral).on_click(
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
        Some(v) if v.enabled && !v.key_set => t("VirusTotal включён, но ключ API не задан.", "VirusTotal is on, but no API key is set.").to_owned(),
        Some(v) if v.enabled => tr!(
            "VirusTotal включён. Запросов сегодня: {} из {}; в очереди: {}.", "VirusTotal is on. Requests today: {} of {}; queued: {}.",
            v.requests_today, v.daily_limit, v.queued
        ),
        Some(_) => t("VirusTotal выключен (по умолчанию). Без вашего решения никакие данные туда не уходят.", "VirusTotal is off (default). No data goes there without your decision.").to_owned(),
        None => t("Состояние загружается…", "Loading status…").to_owned(),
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
                    let (label, tone) = if on { (t("Выключить", "Turn off"), Tone::Neutral) } else { (t("Включить", "Turn on"), Tone::Accent) };
                    widgets::button(c, "vt-toggle", label, tone)
                        .on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.set_vt_enabled(!on, cx))))
                })),
        )
        .child(widgets::muted(c, status))
        .child(widgets::muted(
            c,
            t("Используется только ваш собственный ключ API. Проверка запускается только вашей кнопкой и \
             отправляет лишь хеш; файл уходит на анализ только по команде «Отправить файл…» с подтверждением, \
             без пути и имени. Без сети хеш встаёт в очередь. Включение и ключ — с правами администратора.", "Only your own API key is used. A check starts only when you press the button and sends just the hash; a file is uploaded for analysis only with the \"Upload file…\" command after confirmation, without its path or name. Without network the hash is queued. Turning it on and setting the key require administrator rights."),
        ))
        .child(
            div()
                .flex()
                .gap_2()
                .child(div().flex_1().child(view.settings.vt_key.clone()))
                .child(widgets::button(c, "vt-save", t("Сохранить ключ", "Save key"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    let key = this.settings.vt_key.update(cx, |f, cx| f.take(cx));
                    this.state.update(cx, |s, cx| s.set_vt_key(key.trim().to_owned(), cx));
                }))),
        )
}

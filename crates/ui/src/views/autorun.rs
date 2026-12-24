//! «Автозагрузка»: редактор записей и история изменений относительно эталона.

use std::collections::HashSet;
use std::rc::Rc;

use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString};
use heimdall_core::baseline::{AutorunAction, AutorunClass, AutorunEntry, AutorunItem, AutorunLocation, BaselineDiff};
use heimdall_core::process::SignatureStatus;

use super::{ClearTarget, Confirm, MainView};
use crate::app::{now, AppState};
use crate::format;
use crate::icons::{icon, Icon};
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone, SCROLLBAR_GUTTER};

use heimdall_core::i18n::t;
use heimdall_core::tr;
const ROW_H: f32 = 58.;
/// Сколько записей без файла перечислить в предупреждении.
const MISSING_SHOWN: usize = 3;

type Key = (AutorunLocation, String);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Entries,
    History,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    Programs,
    Tasks,
    Services,
    Missing,
}

impl Filter {
    const ALL: [Filter; 4] = [Filter::Programs, Filter::Tasks, Filter::Services, Filter::Missing];

    fn label(self) -> &'static str {
        match self {
            Filter::Programs => t("Программы", "Programs"),
            Filter::Tasks => t("Задания", "Tasks"),
            Filter::Services => t("Службы", "Services"),
            Filter::Missing => t("Нет файла", "Missing file"),
        }
    }

    fn accepts(self, i: &AutorunItem) -> bool {
        match self {
            Filter::Programs => matches!(i.entry.location.class(), AutorunClass::Registry | AutorunClass::StartupFolder),
            Filter::Tasks => i.entry.location == AutorunLocation::ScheduledTask,
            Filter::Services => i.entry.location == AutorunLocation::Service,
            Filter::Missing => i.missing,
        }
    }
}

/// Состояние вкладки, которое живёт вместе с окном.
pub struct AutorunUi {
    pub tab: Tab,
    pub filter: Filter,
    selected: Option<Key>,
    /// Предупреждение о записях без файла развёрнуто; `None` — по высоте окна.
    banner_open: Option<bool>,
    scroll: widgets::ListScroll,
    history_scroll: widgets::DivScroll,
    /// Интерфейс запущен от имени администратора: можно менять записи для всех.
    elevated: bool,
}

impl Default for AutorunUi {
    fn default() -> Self {
        #[cfg(windows)]
        let elevated = crate::setup::win::is_elevated();
        #[cfg(not(windows))]
        let elevated = false;
        Self {
            tab: Tab::default(),
            filter: Filter::default(),
            selected: None,
            banner_open: None,
            scroll: Default::default(),
            history_scroll: Default::default(),
            elevated,
        }
    }
}

impl AutorunUi {
    /// Можно ли менять запись из этого окна: свои записи — всегда, общие для
    /// системы — только из окна администратора (окончательно решает служба).
    fn can_edit(&self, i: &AutorunItem) -> bool {
        self.elevated || i.owner_sid.is_some()
    }
}

fn sorted(items: &[AutorunItem]) -> Vec<AutorunItem> {
    let mut v = items.to_vec();
    let rank = |c: AutorunClass| match c {
        AutorunClass::Registry | AutorunClass::StartupFolder => 0,
        AutorunClass::ScheduledTask => 1,
        AutorunClass::Service => 2,
    };
    v.sort_by_cached_key(|i| (rank(i.entry.location.class()), !i.missing, format::task_leaf(i.entry.display_name()).to_lowercase()));
    v
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let ui = &view.autorun;
    let items = state.autorun.as_deref().unwrap_or_default();
    let changes = state.baseline.len();

    let mut tabs = widgets::segmented(c, "autorun-tabs");
    for (tab, label) in [(Tab::Entries, tr!("Записи · {}", "Entries · {}", items.len())), (Tab::History, tr!("История изменений · {changes}", "Change history · {changes}"))] {
        tabs = tabs.child(widgets::segment(c, SharedString::from(format!("autorun-tab-{tab:?}")), label, ui.tab == tab).on_click(
            cx.listener(move |this, _, _, cx| {
                this.autorun.tab = tab;
                cx.notify();
            }),
        ));
    }
    let mut header = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_3()
        .px_4()
        .py_3()
        .border_b_1()
        .border_color(c.border_subtle)
        .child(tabs)
        .child(div().flex_1());

    let body: AnyElement = match ui.tab {
        Tab::Entries => {
            let disabled = items.iter().filter(|i| i.entry.disabled).count();
            header = header.when(disabled > 0, |d| d.child(widgets::badge(c, Tone::Neutral, tr!("выключено: {disabled}", "disabled: {disabled}"))));
            entries(ui, c, state, items, cx)
        }
        Tab::History => {
            header = header
                .when(changes > 0, |d| {
                    d.child(widgets::small_button_icon(c, "baseline-accept", Icon::CheckCircle, t("Принять как эталон…", "Accept as baseline…"), Tone::Neutral).on_click(
                        cx.listener(move |this, _, _, cx| {
                            this.confirm = Some(Confirm::AcceptBaseline { changes });
                            cx.notify();
                        }),
                    ))
                })
                .when(changes > 0, |d| {
                    d.child(widgets::small_button_icon(c, "autorun-clear", Icon::Trash, t("Очистить историю", "Clear history"), Tone::Neutral).on_click(
                        cx.listener(|this, _, _, cx| this.request_clear(ClearTarget::AutorunHistory, cx)),
                    ))
                });
            history(ui, c, state)
        }
    };

    let table = widgets::table_card(c).flex_1().min_w_0().min_h_0().child(header).child(body);
    let selected = (ui.tab == Tab::Entries)
        .then(|| ui.selected.as_ref().and_then(|k| items.iter().find(|i| &i.entry.key() == k)))
        .flatten();
    // Узкое окно: подробности вместо списка (закрываются крестиком).
    let stacked = view.stacked() && selected.is_some();
    let mut row = div().flex().gap_3().flex_1().min_h_0();
    if !stacked {
        row = row.child(table);
    }
    if let Some(item) = selected {
        row = row.child(details_panel(ui, c, state, item, stacked, cx));
    }

    div()
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .children(missing_banner(ui, c, state, items, view.viewport_h >= 760., cx))
        .child(row)
        .into_any_element()
}

// ───────────── Записи ─────────────

fn entries(ui: &AutorunUi, c: &ThemeColors, state: &AppState, items: &[AutorunItem], cx: &Context<MainView>) -> AnyElement {
    let filter = ui.filter;
    let mut filters = widgets::segmented(c, "autorun-filters");
    for f in Filter::ALL {
        let n = items.iter().filter(|i| f.accepts(i)).count();
        if f == Filter::Missing && n == 0 {
            continue;
        }
        filters = filters.child(
            widgets::segment(c, SharedString::from(format!("autorun-filter-{f:?}")), format!("{} · {n}", f.label()), f == filter).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.autorun.filter = f;
                    this.autorun.scroll.handle.scroll_to_item(0, gpui::ScrollStrategy::Top);
                    cx.notify();
                }),
            ),
        );
    }
    let hint = match filter {
        Filter::Services => t("Службы только показываются: их отключение может сломать Windows или драйверы.", "Services are shown only: disabling them can break Windows or drivers."),
        Filter::Tasks => t("Задания Microsoft можно выключить, но не удалить.", "Microsoft tasks can be disabled but not deleted."),
        _ if !ui.elevated => t("Записи для всех пользователей меняются только в окне, запущенном от имени администратора.", "Entries for all users can only be changed in a window run as administrator."),
        _ => t("Выключенная запись остаётся на месте — её можно включить обратно. Так же работает Диспетчер задач.", "A disabled entry stays in place and can be turned back on, the same way Task Manager does it."),
    };
    let toolbar = div()
        .flex()
        .flex_col()
        .gap_2()
        .px_4()
        .py_3()
        .border_b_1()
        .border_color(c.border_subtle)
        .child(div().flex().child(filters))
        .child(div().text_xs().text_color(c.text_muted).child(hint));

    if state.autorun.is_none() {
        return div().flex().flex_col().flex_1().min_h_0().child(toolbar).child(widgets::empty_state(c, t("Загрузка…", "Loading…"))).into_any_element();
    }
    let rows: Rc<Vec<AutorunItem>> = Rc::new(sorted(items).into_iter().filter(|i| filter.accepts(i)).collect());
    let body: AnyElement = if rows.is_empty() {
        widgets::empty_state(c, t("Здесь записей нет", "No entries here"))
    } else {
        let list_rows = Rc::clone(&rows);
        let colors = *c;
        let pending: Rc<HashSet<Key>> = Rc::new(state.autorun_pending.clone());
        let selected = ui.selected.clone();
        let list = uniform_list(
            "autorun-entries",
            rows.len(),
            cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                list_rows[range.clone()]
                    .iter()
                    .enumerate()
                    .map(|(n, i)| {
                        let key = i.entry.key();
                        let busy = pending.contains(&key);
                        let sel = selected.as_ref() == Some(&key);
                        entry_row(&this.autorun, &colors, i, range.start + n, sel, busy, cx)
                    })
                    .collect::<Vec<_>>()
            }),
        );
        widgets::with_scrollbar(c, list, &ui.scroll).into_any_element()
    };
    div().flex().flex_col().flex_1().min_h_0().child(toolbar).child(body).into_any_element()
}

fn class_icon(l: &AutorunLocation) -> Icon {
    match l {
        AutorunLocation::Registry { .. } => Icon::Key,
        AutorunLocation::StartupFolder { .. } => Icon::Folder,
        AutorunLocation::ScheduledTask => Icon::List,
        AutorunLocation::Service => Icon::Settings,
    }
}

/// Короткое «где» для строки списка.
fn short_location(i: &AutorunItem) -> String {
    let whose = if i.owner_sid.is_some() { t("пользователь", "user") } else { t("все пользователи", "all users") };
    match &i.entry.location {
        AutorunLocation::Registry { key } => {
            let lower = key.to_ascii_lowercase();
            let leaf = key.rsplit('\\').next().unwrap_or(key);
            let bits = if lower.contains(r"\wow6432node\") { t(" (32-бит)", " (32-bit)") } else { "" };
            tr!("Реестр · {leaf}{bits} · {whose}", "Registry · {leaf}{bits} · {whose}")
        }
        AutorunLocation::StartupFolder { .. } => tr!("Папка автозагрузки · {whose}", "Startup folder · {whose}"),
        AutorunLocation::ScheduledTask => match format::task_folder(&i.entry.name) {
            Some(f) => tr!("Планировщик · {}", "Scheduler · {}", f.trim_matches('\\')),
            None => t("Планировщик", "Scheduler").into(),
        },
        AutorunLocation::Service => t("Служба", "Service").into(),
    }
}

fn entry_row(ui: &AutorunUi, c: &ThemeColors, i: &AutorunItem, ix: usize, selected: bool, busy: bool, cx: &Context<MainView>) -> AnyElement {
    let e = &i.entry;
    let key = e.key();
    let caps = e.caps();
    let editable = ui.can_edit(i) && !busy;
    let hover = c.bg_hover();
    let tone = if i.missing { Tone::Warn } else if e.disabled { Tone::Neutral } else { Tone::Info };

    let mut controls = div().flex().flex_shrink_0().items_center().gap_2();
    if caps.toggle {
        let on = !e.disabled;
        let entry = e.clone();
        let mut sw = widgets::switch(c, ("autorun-toggle", ix), on, editable);
        if editable {
            sw = sw.on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                let action = if on { AutorunAction::Disable } else { AutorunAction::Enable };
                this.state.update(cx, |s, cx| s.edit_autorun(&entry, action, cx));
            }));
        }
        controls = controls.child(sw);
    }
    if caps.delete {
        let entry = e.clone();
        let mut del = widgets::ghost_icon_button(c, ("autorun-delete", ix), Icon::Trash, 28.);
        if editable {
            del = del.on_click(cx.listener(move |this, _, _, cx| {
                cx.stop_propagation();
                this.confirm = Some(Confirm::DeleteAutorun { entry: Box::new(entry.clone()) });
                cx.notify();
            }));
        } else {
            del = del.opacity(0.4);
        }
        controls = controls.child(del);
    }

    div()
        .id(("autorun-row", ix))
        .w_full()
        .h(px(ROW_H))
        .flex()
        .items_center()
        .gap_3()
        .pl_4()
        .pr(px(SCROLLBAR_GUTTER))
        .cursor_pointer()
        .border_b_1()
        .border_color(c.border_subtle.fade(0.5))
        .when(selected, |d| d.bg(c.bg_selected()))
        .when(!selected, |d| d.hover(move |s| s.bg(hover)))
        .on_click(cx.listener(move |this, _, _, cx| {
            this.autorun.selected = if this.autorun.selected.as_ref() == Some(&key) { None } else { Some(key.clone()) };
            cx.notify();
        }))
        .child(widgets::icon_tile(c, class_icon(&e.location), tone, 32.))
        .child(
            div()
                .flex()
                .flex_col()
                .flex_1()
                .min_w_0()
                .gap(px(2.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .min_w_0()
                        .child(
                            div()
                                .min_w_0()
                                .truncate()
                                .text_sm()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(if e.disabled { c.text_muted } else { c.text_primary })
                                .child(format::task_leaf(e.display_name()).to_owned()),
                        )
                        .when(i.missing, |d| d.child(widgets::badge(c, Tone::Warn, t("Файл не найден", "File not found"))))
                        .when(e.disabled, |d| d.child(widgets::badge(c, Tone::Neutral, t("Выключено", "Disabled")))),
                )
                .child(div().min_w_0().truncate().text_xs().text_color(c.text_muted).child(format!("{} · {}", short_location(i), e.command))),
        )
        .child(controls)
        .into_any_element()
}

fn details_panel(ui: &AutorunUi, c: &ThemeColors, state: &AppState, i: &AutorunItem, full: bool, cx: &Context<MainView>) -> AnyElement {
    let e = &i.entry;
    let caps = e.caps();
    let busy = state.autorun_pending.contains(&e.key());
    let close = widgets::ghost_icon_button(c, "autorun-close", Icon::X, 28.).on_click(cx.listener(|this, _, _, cx| {
        this.autorun.selected = None;
        cx.notify();
    }));

    let mut actions = div().flex().flex_wrap().gap_2();
    if ui.can_edit(i) && !busy {
        if caps.toggle {
            let (label, action, ic) =
                if e.disabled { (t("Включить", "Enable"), AutorunAction::Enable, Icon::Check) } else { (t("Выключить", "Disable"), AutorunAction::Disable, Icon::Stop) };
            let entry = e.clone();
            actions = actions.child(widgets::small_button_icon(c, "autorun-panel-toggle", ic, label, Tone::Neutral).on_click(cx.listener(
                move |this, _, _, cx| this.state.update(cx, |s, cx| s.edit_autorun(&entry, action, cx)),
            )));
        }
        if caps.delete {
            let entry = e.clone();
            actions = actions.child(widgets::small_button_solid(c, "autorun-panel-delete", Icon::Trash, t("Убрать из автозагрузки", "Remove from autorun"), Tone::Danger).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.confirm = Some(Confirm::DeleteAutorun { entry: Box::new(entry.clone()) });
                    cx.notify();
                }),
            ));
        }
    }
    let note: Option<&str> = if !caps.toggle && !caps.delete {
        Some(match e.location {
            AutorunLocation::Service => t("Службы только показываются: их отключение может сломать Windows или драйверы.", "Services are shown only: disabling them can break Windows or drivers."),
            _ => t("Системная точка автозапуска (вход в систему, отладчики, библиотеки) — менять её из Heimdall нельзя.", "A system autorun point (sign-in, debuggers, libraries): it cannot be changed from Heimdall."),
        })
    } else if busy {
        Some(t("Изменяется…", "Changing…"))
    } else if !ui.can_edit(i) {
        Some(t("Запись для всех пользователей: менять её можно, запустив Heimdall от имени администратора.", "An entry for all users: run Heimdall as administrator to change it."))
    } else {
        None
    };

    widgets::panel_width(widgets::card(c), full)
        .min_h_0()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::icon_tile(c, class_icon(&e.location), if i.missing { Tone::Warn } else { Tone::Info }, 32.))
                .child(div().flex_1().min_w_0().child(widgets::heading(c, format::task_leaf(e.display_name()).to_owned()).truncate()))
                .child(close),
        )
        .when(i.missing, |d| {
            d.child(
                div()
                    .flex()
                    .gap_2()
                    .p_3()
                    .rounded(widgets::inset_radius(c))
                    .bg(c.status_warn.with_alpha(0.1))
                    .child(icon(Icon::AlertTriangle, 16., c.status_warn))
                    .child(div().flex_1().min_w_0().text_xs().text_color(c.text_primary).child(
                        t("Файла программы больше нет: вероятно, её удалили, а запись осталась. Запись можно убрать.", "The program file is gone: it was probably removed while the entry stayed. You can remove the entry."),
                    )),
            )
        })
        .child(
            div()
                .id("autorun-details")
                .flex()
                .flex_col()
                .gap_1()
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .child(widgets::field(c, t("Состояние", "State"), if e.disabled { t("Выключено", "Disabled") } else { t("Включено", "Enabled") }))
                .child(entry_fields(c, e))
                .children(e.image_path.clone().map(|p| widgets::field(c, t("Файл", "File"), p))),
        )
        .children(note.map(|n| widgets::muted(c, n).text_xs()))
        .child(actions)
        .into_any_element()
}

/// Предупреждение о записях, чьих программ больше нет, с предложением убрать.
fn missing_banner(ui: &AutorunUi, c: &ThemeColors, state: &AppState, items: &[AutorunItem], tall: bool, cx: &Context<MainView>) -> Option<AnyElement> {
    let missing: Vec<&AutorunItem> = items.iter().filter(|i| i.missing && i.entry.caps().delete).collect();
    if missing.is_empty() {
        return None;
    }
    let mut rows = div().flex().flex_col().gap_1().pl(px(48.));
    for (n, i) in missing.iter().take(MISSING_SHOWN).enumerate() {
        let e = &i.entry;
        let busy = state.autorun_pending.contains(&e.key());
        let mut remove = widgets::small_button_icon(c, ("autorun-missing-remove", n), Icon::Trash, t("Убрать", "Remove"), Tone::Neutral);
        if ui.can_edit(i) && !busy {
            let entry = e.clone();
            // Файла нет — запускать нечего: убираем без лишнего вопроса.
            remove = remove.on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.edit_autorun(&entry, AutorunAction::Delete, cx))));
        } else {
            remove = remove.opacity(0.45);
        }
        // Одна строка: имя, путь (сокращается посередине) и кнопка.
        rows = rows.child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .flex_shrink_0()
                        .max_w(px(260.))
                        .truncate()
                        .text_sm()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(c.text_primary)
                        .child(format::task_leaf(e.display_name()).to_owned()),
                )
                .child(div().flex_1().min_w_0().child(widgets::path_line(c, e.image_path.clone().unwrap_or_default())))
                .child(remove),
        );
    }
    let rest = missing.len().saturating_sub(MISSING_SHOWN);
    let admin_only = missing.iter().any(|i| !ui.can_edit(i));
    // В низком окне предупреждение свёрнуто в одну строку: место нужно списку.
    let open = ui.banner_open.unwrap_or(tall);
    let fold = widgets::link(c, "autorun-missing-fold", if open { t("Свернуть", "Collapse") } else { t("Показать", "Show") }).on_click(cx.listener(move |this, _, _, cx| {
        this.autorun.banner_open = Some(!open);
        cx.notify();
    }));
    Some(
        widgets::card(c)
            .when(open, |d| d.p_4().gap_2())
            .when(!open, |d| d.px_4().py_2())
            .border_color(c.status_warn.with_alpha(0.5))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_3()
                    .child(widgets::icon_tile(c, Icon::AlertTriangle, Tone::Warn, if open { 36. } else { 28. }))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .child(widgets::heading(c, if missing.len() == 1 {
                                t("Программы из автозагрузки больше нет", "An autorun program no longer exists").to_owned()
                            } else {
                                tr!("Программ из автозагрузки больше нет: {}", "Autorun programs that no longer exist: {}", missing.len())
                            }))
                            .when(open, |d| {
                                d.child(div().text_xs().text_color(c.text_muted).child(
                                    t("Файлы удалены, а записи остались. Они ничего не запускают — их можно убрать.", "The files were removed but the entries remain. They run nothing and can be removed."),
                                ))
                            }),
                    )
                    .when(rest > 0 && open, |d| {
                        d.child(widgets::link(c, "autorun-missing-all", tr!("Все ({})", "All ({})", missing.len())).on_click(cx.listener(
                            |this, _, _, cx| {
                                this.autorun.tab = Tab::Entries;
                                this.autorun.filter = Filter::Missing;
                                cx.notify();
                            },
                        )))
                    })
                    .child(fold),
            )
            .when(open, |d| d.child(rows))
            .when(open && admin_only, |d| {
                d.child(widgets::muted(c, t("Записи для всех пользователей убираются из окна, запущенного от имени администратора.", "Entries for all users are removed from a window run as administrator.")).text_xs())
            })
            .into_any_element(),
    )
}

// ───────────── История ─────────────

fn history(ui: &AutorunUi, c: &ThemeColors, state: &AppState) -> AnyElement {
    let now = now();
    let note = div().px_4().pt_3().child(widgets::muted(
        c,
        t("Эталон — снимок автозагрузки. Новые, изменённые и пропавшие записи показываются здесь. «Очистить историю» \
         скрывает показанное, «Принять как эталон» (нужны права администратора) делает текущее состояние нормой.", "The baseline is a snapshot of autorun. New, changed and missing entries show up here. \"Clear history\" hides what is shown; \"Accept as baseline\" (administrator rights required) makes the current state the norm."),
    ).text_xs());
    if state.baseline.is_empty() {
        return div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .child(note)
            .child(widgets::empty_state(c, t("Новых изменений нет", "No new changes")))
            .into_any_element();
    }
    let mut list = div().flex().flex_col().gap_2().pl_4().py_3();
    for d in &state.baseline {
        list = list.child(diff_row(c, d, now));
    }
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_h_0()
        .child(note)
        .child(widgets::scroll_area(c, "autorun-history", list, &ui.history_scroll))
        .into_any_element()
}

fn diff_row(c: &ThemeColors, d: &BaselineDiff, now: heimdall_core::time::Timestamp) -> impl IntoElement {
    let (tone, label, entry, before, at) = match d {
        BaselineDiff::Added { entry, detected_at } => {
            let tone = if matches!(entry.signature, SignatureStatus::Valid { .. }) { Tone::Info } else { Tone::Warn };
            (tone, t("Добавлено", "Added"), entry, None, *detected_at)
        }
        BaselineDiff::Modified { before, after, detected_at } => (Tone::Warn, t("Изменено", "Changed"), after, Some(before), *detected_at),
        BaselineDiff::Removed { entry, detected_at } => (Tone::Neutral, t("Удалено", "Removed"), entry, None, *detected_at),
    };
    let mut col = div()
        .flex()
        .flex_col()
        .gap_1()
        .p_3()
        .rounded(widgets::inset_radius(c))
        .bg(if c.glass { c.bg_base } else { c.bg_surface })
        .border_1()
        .border_color(c.border_subtle)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(widgets::badge(c, tone, label))
                .child(div().flex_1().min_w_0().truncate().text_sm().font_weight(gpui::FontWeight::SEMIBOLD).child(format::task_leaf(entry.display_name()).to_owned()))
                .child(div().text_xs().text_color(c.text_muted).child(format::ago(at, now))),
        )
        .child(entry_fields(c, entry));
    if let Some(b) = before
        && b.command != entry.command
    {
        col = col.child(widgets::field(c, t("Было", "Was"), b.command.clone()).text_color(c.text_muted));
    }
    col
}

fn entry_fields(c: &ThemeColors, e: &AutorunEntry) -> impl IntoElement {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(widgets::field(c, t("Где", "Where"), format::autorun_location(&e.location)))
        .children(format::task_folder(&e.name).map(|f| widgets::field(c, t("Папка задания", "Task folder"), f.to_owned())))
        .child(widgets::field(c, t("Команда", "Command"), e.command.clone()))
        .child(widgets::field(c, t("Подпись", "Signature"), format::signature(&e.signature)))
        .children(e.sha256.map(|h| widgets::field(c, "SHA-256", h.to_string())))
}

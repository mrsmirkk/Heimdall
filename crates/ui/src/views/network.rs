//! «Сеть и фаервол»: активные соединения и правила блокировки WFP.

use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;

use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString};
use heimdall_core::ipc::FirewallRuleOrigin;
use heimdall_core::network::NetworkEvent;
use heimdall_core::process::SignatureStatus;

use super::MainView;
use crate::app::{now, AppState, Screen};
use crate::firewall::apps::{FirewallApp, Presence};
use crate::firewall::{Change, FirewallState, Profile, Request};
use crate::format;
use crate::glass::Pane;
use crate::icons::{icon, Icon};
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

use heimdall_core::i18n::t;
use heimdall_core::tr;
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Connections,
    Rules,
    /// Настройки брандмауэра Windows.
    Firewall,
}

/// Страница брандмауэра в «Безопасности Windows»: там приложения магазина и части самой Windows.
const FIREWALL_URI: &str = "windowsdefender://network/";

/// `203.0.113.7`, `198.51.100.0/24`, `2001:db8::/32`. Проверку допустимости
/// (не loopback, не слишком широкая подсеть) делает служба — здесь только синтаксис.
pub fn parse_target(s: &str) -> Result<(IpAddr, Option<u8>), String> {
    let s = s.trim();
    let (ip, prefix) = match s.split_once('/') {
        Some((ip, p)) => (ip, Some(p.parse::<u8>().map_err(|_| tr!("некорректная длина префикса: {p}", "invalid prefix length: {p}"))?)),
        None => (s, None),
    };
    let ip: IpAddr = ip.parse().map_err(|_| tr!("некорректный IP-адрес: {ip}", "invalid IP address: {ip}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix.is_some_and(|p| p > max) {
        return Err(tr!("префикс больше /{max}", "prefix larger than /{max}"));
    }
    Ok((ip, prefix))
}

/// Адрес, который имеет смысл предлагать к блокировке.
fn blockable(ip: IpAddr) -> bool {
    !(ip.is_loopback() || ip.is_unspecified() || ip.is_multicast())
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    // Переключатель лежит прямо на фоне, а не в карточке.
    let wall = &widgets::wall_colors(cx);
    let tabs = widgets::segmented(wall, "network-tabs")
        .child(
            widgets::segment(wall, "tab-conn", tr!("Соединения ({})", "Connections ({})", state.connections.len()), view.network_tab == Tab::Connections)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.network_tab = Tab::Connections;
                    cx.notify();
                })),
        )
        .child(
            widgets::segment(wall, "tab-rules", tr!("Правила фаервола ({})", "Firewall rules ({})", state.rules.len()), view.network_tab == Tab::Rules)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.network_tab = Tab::Rules;
                    cx.notify();
                })),
        )
        .child(
            widgets::segment(wall, "tab-firewall", t("Брандмауэр Windows", "Windows Firewall"), view.network_tab == Tab::Firewall)
                .on_click(cx.listener(|this, _, _, cx| {
                    this.network_tab = Tab::Firewall;
                    cx.notify();
                })),
        );
    let body = match view.network_tab {
        Tab::Connections => connections(view, c, state, cx),
        Tab::Rules => rules(view, c, state, cx),
        Tab::Firewall => firewall(view, c, state, cx),
    };
    div()
        .flex()
        .flex_col()
        .gap_4()
        .size_full()
        .child(firewall_card(c, state, view.network_tab == Tab::Firewall, cx))
        .child(div().flex().child(tabs))
        .child(body)
        .into_any_element()
}

/// Брандмауэр Windows коротко. Кнопка ведёт на его вкладку (`open` — мы уже на ней).
fn firewall_card(c: &ThemeColors, state: &AppState, open: bool, cx: &Context<MainView>) -> impl IntoElement {
    let (tone, summary) = match state.firewall {
        None => (Tone::Neutral, t("Проверяется…", "Checking…").to_string()),
        Some(None) => (Tone::Neutral, t("Состояние недоступно: служба брандмауэра остановлена или его заменяет другой сетевой экран", "Status unavailable: the firewall service is stopped or replaced by another firewall").to_string()),
        Some(Some(f)) if f.active_off() => (Tone::Warn, t("Выключен для части сетей: входящие подключения не фильтруются", "Off for some networks: incoming connections are not filtered").to_string()),
        Some(Some(_)) => (Tone::Safe, t("Включён для всех сетей", "On for all networks").to_string()),
    };
    let profiles = state.firewall.flatten().map(|f| {
        div().flex().flex_wrap().gap_x_6().gap_y_1().children(Profile::ALL.into_iter().map(move |p| {
            let on = f.enabled(p);
            div()
                .flex()
                .items_center()
                .gap_2()
                .text_sm()
                .child(widgets::dot(if on { c.status_safe } else { c.status_warn }, 7.))
                .child(div().text_color(c.text_primary).child(p.title()))
                .child(div().text_color(c.text_muted).child(match (on, f.is_active(p)) {
                    (true, true) => t("вкл · подключена", "on · connected"),
                    (true, false) => t("вкл", "on"),
                    (false, true) => t("выкл · подключена", "off · connected"),
                    (false, false) => t("выкл", "off"),
                }))
        }))
    });
    widgets::card(c).flex_shrink_0().child(
        div()
            .flex()
            .items_center()
            .gap_4()
            .child(widgets::status_icon(c, Icon::Globe, tone, 30.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .gap_1()
                    .child(widgets::heading(c, t("Брандмауэр Windows", "Windows Firewall")))
                    .child(div().text_sm().text_color(c.text_muted).child(summary))
                    .children(profiles.map(|p| p.pt_1())),
            )
            .when(!open, |d| {
                d.child(widgets::button_icon(c, "fw-settings", Icon::Settings, t("Настроить", "Manage"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.network_tab = Tab::Firewall;
                    cx.notify();
                })))
            }),
    )
}

/// Виды сетей: каждая плитка ведёт на страницу с настройками своей сети.
fn firewall(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let Some(f) = state.firewall.flatten() else {
        return unavailable(cx);
    };
    let rows = app_rows(state);
    let tiles = Profile::ALL.into_iter().map(|p| {
        let programs = rows.as_ref().map(|r| r.iter().filter(|(.., a)| a.accepts_in(p)).count());
        profile_tile(c, f, p, programs, cx)
    });
    // Три вида сетей рядом, пока подписи помещаются; иначе друг под другом.
    let tiles = if view.content_w >= 700. {
        div().flex().gap_4().children(tiles.map(|tile| tile.flex_1().min_w_0()))
    } else {
        div().flex().flex_col().gap_4().children(tiles)
    };
    // Ползунок стоит за краем страницы, место под него не нужно: плитки вровень с верхней карточкой.
    // Запас сверху — под их тень: иначе её срезала бы граница прокрутки.
    let page = div().pt(px(12.)).mr(px(-widgets::SCROLLBAR_GUTTER)).flex().flex_col().gap_4().child(tiles).children(leftovers_card(c, state, cx));
    match view.page_scroll.get(&Screen::Network) {
        Some(scroll) => widgets::scroll_page(c, "firewall-page", page, scroll).mt(px(-12.)).into_any_element(),
        None => page.into_any_element(),
    }
}

/// Настроек нет: почему, сказано на экране сети в карточке брандмауэра.
fn unavailable(cx: &Context<MainView>) -> AnyElement {
    widgets::muted(&widgets::wall_colors(cx), t("Настройки сетей появятся здесь, когда брандмауэр ответит.", "Network settings will appear here once the firewall responds.")).into_any_element()
}

pub fn profile_icon(p: Profile) -> Icon {
    match p {
        Profile::Domain => Icon::Lock,
        Profile::Private => Icon::Home,
        Profile::Public => Icon::Globe,
    }
}

pub fn profile_about(p: Profile) -> &'static str {
    match p {
        Profile::Domain => t("Сеть организации, к которой подключён компьютер", "The network of an organization this computer has joined"),
        Profile::Private => t("Дом или работа: устройствам вокруг вы доверяете", "Home or work: you trust the devices around you"),
        Profile::Public => t("Кафе, аэропорт, гостиница: вокруг чужие устройства", "Cafe, airport, hotel: you don't know the devices around"),
    }
}

/// Точка и подпись: подключена ли сеть сейчас.
fn connected(c: &ThemeColors, f: FirewallState, p: Profile) -> gpui::Div {
    let (dot, text) = match (f.is_active(p), f.enabled(p)) {
        (true, true) => (c.status_safe, t("Подключена сейчас", "Connected now")),
        (true, false) => (c.status_warn, t("Подключена сейчас", "Connected now")),
        (false, _) => (c.text_muted, t("Не подключена", "Not connected")),
    };
    div().flex().items_center().gap(px(6.)).text_xs().text_color(c.text_muted).child(widgets::dot(dot, 6.)).child(text)
}

fn profile_tile(c: &ThemeColors, f: FirewallState, p: Profile, programs: Option<usize>, cx: &Context<MainView>) -> gpui::Stateful<gpui::Div> {
    let hover = c.border_subtle.mix(c.text_primary, 0.3);
    let (hover_bg, glass) = (c.bg_hover(), c.glass);
    let on = f.enabled(p);
    let state = match (on, f.blocks_inbound(p), programs) {
        (false, ..) => t("Выключен: подключения не проверяются", "Off: connections are not filtered").to_owned(),
        (true, true, _) => t("Включён · все входящие заблокированы", "On · all incoming connections blocked").to_owned(),
        (true, false, Some(n)) => tr!("Включён · программ с доступом: {n}", "On · allowed programs: {n}"),
        (true, false, None) => t("Включён", "On").to_owned(),
    };
    let tile = div().id(SharedString::from(format!("fw-tile-{p:?}"))).flex().flex_col().gap_3().p_5();
    widgets::surface(tile, c, Pane::Link)
        .cursor_pointer()
        .hover(move |s| if glass { s } else { s.border_color(hover).bg(hover_bg) })
        .child(
            div()
                .flex()
                .items_start()
                .justify_between()
                .child(widgets::status_icon(c, profile_icon(p), if on { Tone::Safe } else { Tone::Warn }, 30.))
                .child(icon(Icon::ChevronRight, 16., c.text_muted)),
        )
        .child(div().flex().flex_col().gap(px(3.)).child(widgets::heading(c, p.title())).child(connected(c, f, p)))
        .child(widgets::muted(c, profile_about(p)))
        .child(div().flex_1())
        .child(div().text_sm().text_color(if on { c.text_primary } else { c.status_warn }).child(state))
        .on_click(cx.listener(move |this, _, _, cx| {
            this.firewall_closed_shown = false;
            this.state.update(cx, |s, cx| s.navigate(Screen::Firewall(p), cx));
        }))
}

/// Страница одной сети: переключатели и программы, которым в ней разрешены подключения.
pub fn render_profile(view: &MainView, c: &ThemeColors, state: &AppState, p: Profile, cx: &Context<MainView>) -> AnyElement {
    let Some(f) = state.firewall.flatten() else {
        return unavailable(cx);
    };
    let settings = profile_card(c, f, p, state.firewall_pending.as_ref(), cx);
    let apps = apps_card(view, c, state, f, p, cx);
    // Переключатели сбоку от списка, пока программам хватает места.
    if view.content_w >= 800. {
        div()
            .flex()
            .items_start()
            .gap_4()
            .child(div().w(px(320.)).flex_shrink_0().child(settings))
            .child(div().flex_1().min_w_0().child(apps))
            .into_any_element()
    } else {
        div().flex().flex_col().gap_4().child(settings).child(apps).into_any_element()
    }
}

/// Программа в списке: на неё стоит взглянуть, что о ней сказать, сама программа.
type AppRow<'a> = (bool, String, &'a FirewallApp);

/// Кто может принимать подключения в этой сети.
fn apps_card(view: &MainView, c: &ThemeColors, state: &AppState, f: FirewallState, network: Profile, cx: &Context<MainView>) -> AnyElement {
    let card = widgets::card(c);
    let header = |hint: String| widgets::card_header(c, Icon::List, t("Программы с доступом", "Allowed programs"), Some(hint.into()));
    let Some(rows) = app_rows(state) else {
        return card.child(header(t("Читаем правила и проверяем подписи…", "Reading the rules and checking signatures…").into())).into_any_element();
    };
    // Только что закрытая программа остаётся на месте, чтобы её можно было тут же вернуть.
    let (open, closed): (Vec<AppRow>, Vec<AppRow>) =
        rows.into_iter().partition(|(.., a)| a.accepts_in(network) || state.firewall_touched.iter().any(|(path, p)| *p == network && *path == a.path));
    let (hidden, show_closed) = (closed.len(), view.firewall_closed_shown);
    let note = match (f.enabled(network), f.blocks_inbound(network)) {
        (false, _) => Some(t("Брандмауэр для этой сети выключен: подключения принимает любая программа, список не действует.", "The firewall is off for this network: any program can accept connections and the list has no effect.")),
        (true, true) => Some(t("В этой сети заблокированы все входящие подключения: список подействует, когда блокировка будет снята.", "All incoming connections are blocked on this network: the list takes effect once the block is removed.")),
        _ => None,
    };
    let row = |row: AppRow| app_row(c, row, network, state.firewall_pending.as_ref(), cx);

    let count = open.iter().filter(|(.., a)| a.accepts_in(network)).count();
    card.child(header(tr!("Могут принимать входящие подключения в этой сети: {count}", "Can accept incoming connections on this network: {count}")))
        .child(widgets::divider(c))
        .children(note.map(|n| widgets::muted(c, n)))
        .when(open.is_empty(), |d| d.child(widgets::muted(c, t("В этой сети ни одна программа не может принимать подключения", "No program can accept connections on this network"))))
        .children(open.into_iter().map(row))
        .when(show_closed && hidden > 0, |d| d.child(widgets::divider(c)).child(widgets::section_label(c, t("Без доступа в этой сети", "Not allowed on this network"))).children(closed.into_iter().map(row)))
        .child(widgets::divider(c))
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_x_4()
                .gap_y_2()
                .when(hidden > 0, |d| {
                    let label = if show_closed { tr!("Скрыть программы без доступа ({hidden})", "Hide programs without access ({hidden})") } else { tr!("Показать программы без доступа ({hidden})", "Show programs without access ({hidden})") };
                    d.child(widgets::link(c, "fw-apps-closed", label).on_click(cx.listener(|this, _, _, cx| {
                        this.firewall_closed_shown = !this.firewall_closed_shown;
                        cx.notify();
                    })))
                })
                .child(div().flex_1())
                .child(widgets::link(c, "fw-windows", t("Приложения магазина и Windows", "Store apps and Windows")).on_click(cx.listener(|_, _, _, cx| cx.open_url(FIREWALL_URI)))),
        )
        .into_any_element()
}

/// Программы с разрешениями: сначала те, на которые стоит взглянуть. `None`, пока не известны
/// все подписи: иначе список перестраивался бы на глазах.
fn app_rows(state: &AppState) -> Option<Vec<AppRow<'_>>> {
    let mut rows = Vec::new();
    for app in state.firewall_apps.as_ref()?.apps.iter().filter(|a| a.presence != Presence::Missing) {
        let signature = match app.presence {
            Presence::Present => state.firewall_signatures.get(&(app.path.clone(), app.modified))?.clone(),
            _ => SignatureStatus::Unknown,
        };
        if !app.is_windows(&signature) {
            let (warn, about) = describe(app, &signature);
            rows.push((warn, about, app));
        }
    }
    rows.sort_by_key(|(warn, ..)| !warn);
    Some(rows)
}

fn app_row(c: &ThemeColors, (warn, about, app): AppRow, network: Profile, pending: Option<&Request>, cx: &Context<MainView>) -> gpui::Stateful<gpui::Div> {
    let on = app.accepts_in(network);
    let request = Request::App { path: app.path.clone(), network, allow: !on };
    let state = match (pending == Some(&request), app.denied_in(network)) {
        (true, _) => Some(t("Ждёт вашего разрешения", "Waiting for your approval")),
        // Запрет сильнее разрешения, а чужие запреты не снимаем: его кто-то поставил нарочно.
        (_, true) => Some(t("Закрыта другим правилом", "Blocked by another rule")),
        _ => None,
    };
    let free = pending.is_none() && !app.denied_in(network);
    two_lines(c, app.name(), about, warn)
        .id(SharedString::from(format!("fw-app-{}", app.path.display())))
        .tooltip(super::tip(c, app.path.display().to_string()))
        .gap_4()
        .children(state.map(|s| div().flex_shrink_0().text_xs().text_color(c.text_muted).child(s)))
        .child(widgets::switch(c, SharedString::from(format!("fw-app-on-{}", app.path.display())), on, free).when(free, |d| {
            d.on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.change_firewall(request.clone(), cx))))
        }))
}

/// Разрешения программ, которых больше нет на диске.
fn leftovers_card(c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> Option<gpui::Div> {
    let missing: Vec<String> = state.firewall_apps.as_ref()?.apps.iter().filter(|a| a.presence == Presence::Missing).map(FirewallApp::name).collect();
    if missing.is_empty() {
        return None;
    }
    let (programs, pending) = (missing.len(), state.firewall_pending.as_ref());
    let button = if pending == Some(&Request::RemoveMissing) {
        widgets::muted(c, t("Ждёт вашего разрешения", "Waiting for your approval")).into_any_element()
    } else {
        widgets::button_icon(c, "fw-leftovers", Icon::Trash, t("Убрать правила", "Remove rules"), Tone::Neutral)
            .when(pending.is_some(), |d| d.opacity(0.45))
            .when(pending.is_none(), |d| {
                d.on_click(cx.listener(move |this, _, _, cx| {
                    this.confirm = Some(super::Confirm::FirewallRemoveMissing { programs });
                    cx.notify();
                }))
            })
            .into_any_element()
    };
    let title = tr!("Правила удалённых программ: {programs}", "Rules of deleted programs: {programs}");
    Some(widgets::card(c).child(two_lines(c, title, names_summary(&missing), false).gap_4().child(button)))
}

/// Строка списка: название и пояснение под ним.
fn two_lines(c: &ThemeColors, title: String, about: String, warn: bool) -> gpui::Div {
    div().flex().items_center().child(
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .child(div().text_sm().truncate().text_color(c.text_primary).child(title))
            .child(div().text_xs().truncate().text_color(if warn { c.status_warn } else { c.text_muted }).child(about)),
    )
}

/// Что сказать о программе и стоит ли обратить на неё внимание. Сама по себе программа без
/// подписи не подозрительна: таких много среди игр и небольших утилит.
fn describe(app: &FirewallApp, signature: &SignatureStatus) -> (bool, String) {
    let folder = app.path.parent().map(|p| p.display().to_string()).unwrap_or_default();
    match signature {
        SignatureStatus::Valid { signer } => (false, format!("{signer} · {folder}")),
        SignatureStatus::Unsigned if app.in_temp() => (true, tr!("Без подписи, во временной папке · {folder}", "Unsigned, in a temporary folder · {folder}")),
        // Старая программа с истёкшим сертификатом — обычное дело, изменённый файл — нет.
        SignatureStatus::Invalid { reason } => (!reason.contains("0x800B0101"), format!("{} · {folder}", format::signature(&SignatureStatus::Invalid { reason: reason.clone() }))),
        SignatureStatus::Unsigned | SignatureStatus::Unknown => (false, format!("{} · {folder}", format::signature(signature))),
    }
}

/// «updater.exe (43), game.exe, chat.exe и другие»: частые вперёд.
fn names_summary(names: &[String]) -> String {
    const SHOWN: usize = 4;
    let mut counts: Vec<(&str, usize)> = Vec::new();
    for n in names {
        match counts.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case(n)) {
            Some((_, count)) => *count += 1,
            None => counts.push((n, 1)),
        }
    }
    counts.sort_by_key(|(_, count)| std::cmp::Reverse(*count));
    let list: Vec<String> = counts.iter().take(SHOWN).map(|(n, count)| if *count > 1 { format!("{n} ({count})") } else { (*n).to_owned() }).collect();
    let list = list.join(", ");
    if counts.len() > SHOWN { tr!("{list} и другие", "{list} and others") } else { list }
}

fn profile_card(c: &ThemeColors, f: FirewallState, p: Profile, pending: Option<&Request>, cx: &Context<MainView>) -> impl IntoElement {
    let (on, block) = (f.enabled(p), f.blocks_inbound(p));
    let waiting = matches!(pending, Some(Request::Profile(q, _)) if *q == p);
    let about = match (waiting, f.managed()) {
        (true, _) => t("Ждёт вашего разрешения", "Waiting for your approval"),
        (_, true) => t("Брандмауэром управляет политика организации: изменения здесь могут не подействовать.", "The firewall is managed by your organization's policy: changes here may have no effect."),
        _ => t("На каждое изменение Windows спрашивает права администратора.", "Windows asks for administrator rights for every change."),
    };
    let row = |title: &'static str, hint: &'static str, switch: gpui::Stateful<gpui::Div>| {
        div()
            .flex()
            .items_center()
            .gap_4()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_w_0()
                    .child(div().text_sm().text_color(c.text_primary).child(title))
                    .child(div().text_xs().text_color(c.text_muted).child(hint)),
            )
            .child(switch)
    };
    // Запрос прав может быть только один: до ответа на него переключатели не нажимаются.
    let free = pending.is_none();
    let main = widgets::switch(c, SharedString::from(format!("fw-on-{p:?}")), on, free).when(free, |d| {
        d.on_click(cx.listener(move |this, _, _, cx| {
            if on {
                this.confirm = Some(super::Confirm::FirewallOff { profile: p });
                cx.notify();
            } else {
                this.state.update(cx, |s, cx| s.change_firewall(Request::Profile(p, Change::Enabled(true)), cx));
            }
        }))
    });
    // У выключенного брандмауэра этот запрет не действует.
    let strict = widgets::switch(c, SharedString::from(format!("fw-block-{p:?}")), on && block, free && on)
        .when(free && on, |d| d.on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.change_firewall(Request::Profile(p, Change::BlockInbound(!block)), cx)))));
    let title = if on { t("Брандмауэр включён", "Firewall is on") } else { t("Брандмауэр выключен", "Firewall is off") };
    widgets::card(c)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::status_icon(c, profile_icon(p), if on { Tone::Safe } else { Tone::Warn }, 26.))
                .child(div().flex().flex_col().flex_1().min_w_0().child(widgets::heading(c, title)).child(connected(c, f, p))),
        )
        .child(widgets::divider(c))
        .child(row(t("Брандмауэр", "Firewall"), t("Проверяет входящие подключения", "Filters incoming connections"), main))
        .child(row(
            t("Блокировать все входящие", "Block all incoming"),
            t("Даже для разрешённых программ", "Even for allowed programs"),
            strict,
        ))
        .child(widgets::divider(c))
        .child(div().text_xs().text_color(c.text_muted).child(about))
}

fn connections(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let names: HashMap<u32, String> = state.processes.iter().map(|p| (p.info.pid, p.info.name.clone())).collect();
    let mut rows: Vec<NetworkEvent> = state.connections.clone();
    // Сначала исходящие с удалённым адресом, затем прослушиваемые порты.
    rows.sort_by_key(|n| (n.remote.is_none(), n.pid, n.local.port()));
    let rows = Rc::new(rows);
    if rows.is_empty() {
        return widgets::card(c).child(widgets::empty_state(c, t("Соединений нет или список ещё загружается", "No connections, or the list is still loading"))).into_any_element();
    }
    // Колонки по ширине страницы: в узком окне сначала прячется локальный
    // адрес, затем состояние, кнопка блокировки становится значком.
    let cw = view.content_w;
    let show_local = cw >= 860.;
    let show_state = cw >= 600.;
    let icon_block = cw < 760.;
    let name_w = if cw < 760. { 140. } else { 180. };
    let block_w = if icon_block { 36. } else { 110. };
    let header = |label: &'static str, w: Option<f32>| {
        let d = div().whitespace_nowrap().overflow_hidden().text_ellipsis().child(label);
        match w {
            Some(w) => d.w(px(w)).flex_shrink_0(),
            None => d.flex_1().min_w_0(),
        }
    };
    let list_rows = Rc::clone(&rows);
    let colors = *c;
    let list = uniform_list(
        "connections",
        rows.len(),
        cx.processor(move |_this, range: std::ops::Range<usize>, _window, cx| {
            let c = &colors;
            range
                .map(|ix| {
                    let n = &list_rows[ix];
                    let name = names.get(&n.pid).cloned().unwrap_or_else(|| format!("PID {}", n.pid));
                    let remote_ip = n.remote.map(|r| r.ip()).filter(|ip| blockable(*ip));
                    div()
                        .id(("conn", ix))
                        .w_full()
                        .flex()
                        .items_center()
                        .gap_2()
                        .h(px(36.))
                        .pl_4()
                        .pr(px(widgets::SCROLLBAR_GUTTER))
                        .text_sm()
                        .border_b_1()
                        .border_color(c.border_subtle.fade(0.5))
                        .hover(|s| s.bg(c.bg_hover()))
                        .child(div().w(px(name_w)).flex_shrink_0().truncate().font_weight(gpui::FontWeight::MEDIUM).child(name))
                        .child(div().w(px(44.)).flex_shrink_0().text_color(c.text_muted).child(format::protocol(n.protocol)))
                        .when(show_local, |d| {
                            d.child(div().w(px(190.)).flex_shrink_0().truncate().text_color(c.text_muted).child(n.local.to_string()))
                        })
                        .child(div().flex_1().min_w_0().truncate().child(match (&n.remote_host, n.remote) {
                            (Some(h), Some(r)) => format!("{h} ({r})"),
                            (None, Some(r)) => r.to_string(),
                            // Прослушиваемый порт: без удалённой стороны показываем свой адрес.
                            _ if !show_local => tr!("слушает {}", "listening on {}", n.local),
                            _ => "—".into(),
                        }))
                        .when(show_state, |d| {
                            d.child(div().w(px(96.)).flex_shrink_0().truncate().text_color(c.text_muted).child(format::conn_state(n.state)))
                        })
                        .child(div().w(px(block_w)).flex_shrink_0().flex().justify_end().children(remote_ip.map(|ip| {
                            let block = cx.listener(move |this: &mut MainView, _: &gpui::ClickEvent, _: &mut gpui::Window, cx: &mut Context<MainView>| {
                                this.state.update(cx, |s, cx| s.block_remote(ip, None, cx))
                            });
                            if icon_block {
                                widgets::ghost_icon_button(c, ("block", ix), Icon::Ban, 28.)
                                    .tooltip(super::tip(c, t("Блокировать адрес", "Block address")))
                                    .on_click(block)
                                    .into_any_element()
                            } else {
                                widgets::small_button_icon(c, ("block", ix), Icon::Ban, t("Блокировать", "Block"), Tone::Danger).on_click(block).into_any_element()
                            }
                        })))
                })
                .collect::<Vec<_>>()
        }),
    );

    widgets::table_card(c)
        .flex_1()
        .min_h_0()
        .child(
            widgets::table_header(c)
                .border_t_0()
                // Шапка — у самого верха карточки: на стекле полоса вылезла бы за скругление.
                .when(c.glass, |d| d.bg(gpui::transparent_black()).h(px(40.)))
                .child(header(t("Процесс", "Process"), Some(name_w)))
                .child(header(t("Прот.", "Proto"), Some(44.)))
                .when(show_local, |d| d.child(header(t("Локальный адрес", "Local address"), Some(190.))))
                .child(header(if show_local { t("Удалённый адрес", "Remote address") } else { t("Адрес", "Address") }, None))
                .when(show_state, |d| d.child(header(t("Состояние", "State"), Some(96.))))
                .child(header("", Some(block_w)))
                .pr(px(widgets::SCROLLBAR_GUTTER)),
        )
        .child(widgets::with_scrollbar(c, list, &view.connections_scroll))
        .into_any_element()
}

fn rules(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let now = now();
    let add = widgets::card(c)
        .child(widgets::card_header(c, Icon::Ban, t("Заблокировать адрес", "Block an address"), Some(t("IP или подсеть: правило WFP на вход и выход", "IP or subnet: inbound and outbound WFP rule").into())))
        .child(widgets::muted(
            c,
            t("Входящие и исходящие соединения с адресом будут запрещены на уровне WFP. Правила снимаются, \
             если служба остановлена (без «вечных» блокировок). Нужны права администратора.", "Incoming and outgoing connections with the address will be blocked at the WFP level. Rules are removed if the service stops (no permanent blocks). Administrator rights are required."),
        ))
        .child(
            div()
                .flex()
                .gap_2()
                .child(div().flex_1().child(view.block_input.clone()))
                .child(widgets::button_icon(c, "block-add", Icon::Ban, t("Заблокировать", "Block"), Tone::Accent).on_click(cx.listener(|this, _, _, cx| {
                    let text = this.block_input.read(cx).text().to_owned();
                    match parse_target(&text) {
                        Ok((ip, prefix)) => {
                            this.block_input.update(cx, |f, cx| f.clear(cx));
                            this.state.update(cx, |s, cx| s.block_remote(ip, prefix, cx));
                        }
                        Err(e) => this.state.update(cx, |s, cx| {
                            s.set_notice(e, true);
                            cx.notify();
                        }),
                    }
                }))),
        );

    let mut list = widgets::card(c).child(widgets::card_header(c, Icon::List, t("Действующие правила", "Active rules"), None));
    if state.rules.is_empty() {
        list = list.child(widgets::muted(c, t("Правил нет", "No rules")));
    }
    for (i, r) in state.rules.iter().enumerate() {
        let (ip, prefix) = (r.remote, r.prefix);
        let app = r.app.clone();
        let origin = match &r.origin {
            FirewallRuleOrigin::User => t("вручную", "manual").to_owned(),
            FirewallRuleOrigin::Feed { source_id } => tr!("фид {source_id}", "feed {source_id}"),
        };
        let row = div()
            .flex()
            .items_center()
            .gap_3()
            .text_sm()
            .child(
                div()
                    .id(SharedString::from(format!("rule-target-{i}")))
                    .w(px(260.))
                    .flex_shrink_0()
                    .min_w_0()
                    .truncate()
                    .child(match &app {
                        Some(p) => tr!(
                            "Программа: {}", "Program: {}",
                            p.file_name().map_or_else(|| p.display().to_string(), |n| n.to_string_lossy().into_owned())
                        ),
                        None => format!("{ip}/{prefix}"),
                    })
                    .when_some(app.clone(), |d, p| d.tooltip(super::tip(c, p.display().to_string()))),
            )
            .child(widgets::badge(c, if r.active { Tone::Safe } else { Tone::Warn }, if r.active { t("активно", "active") } else { t("не применено", "not applied") }))
            .child(div().flex_1().text_color(c.text_muted).child(format!("{origin} · {}", format::ago(r.created_at, now))));
        let row = if r.origin == FirewallRuleOrigin::User {
            row.child(
                widgets::button(c, SharedString::from(format!("unblock-{i}")), t("Снять", "Remove"), Tone::Neutral)
                    .on_click(cx.listener(move |this, _, _, cx| {
                        let app = app.clone();
                        this.state.update(cx, |s, cx| match app {
                            Some(p) => s.unblock_app(p, cx),
                            None => s.unblock_remote(ip, prefix, cx),
                        })
                    })),
            )
        } else {
            // Правила из фидов обновляются вместе с фидом; снять их можно, отключив автоблокировку категории.
            row
        };
        list = list.child(row);
    }

    div()
        .id("rules")
        .flex()
        .flex_col()
        .gap_3()
        .size_full()
        .overflow_y_scroll()
        .child(add)
        .child(list)
        .into_any_element()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn leftovers_are_summed_up() {
        let names = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(names_summary(&names("a.exe b.exe B.exe")), "b.exe (2), a.exe");
        assert!(names_summary(&names("a b c d e")).starts_with("a, b, c, d "));
    }

    #[test]
    fn unsigned_program_is_not_alarming_by_itself() {
        let app = |path: &str| crate::firewall::apps::FirewallApp::for_tests(path);
        assert!(!describe(&app(r"D:\Games\game.exe"), &SignatureStatus::Unsigned).0);
        assert!(describe(&app(r"C:\Users\u\AppData\Local\Temp\x.exe"), &SignatureStatus::Unsigned).0);
        let invalid = |code: &str| SignatureStatus::Invalid { reason: format!("x ({code})") };
        assert!(describe(&app(r"C:\a.exe"), &invalid("0x80096010")).0);
        assert!(!describe(&app(r"C:\a.exe"), &invalid("0x800B0101")).0);
    }

    #[test]
    fn parses_targets() {
        assert_eq!(parse_target(" 203.0.113.7 ").unwrap(), ("203.0.113.7".parse().unwrap(), None));
        assert_eq!(parse_target("198.51.100.0/24").unwrap().1, Some(24));
        assert_eq!(parse_target("2001:db8::/32").unwrap().1, Some(32));
        assert!(parse_target("10.0.0.1/33").is_err());
        assert!(parse_target("example.com").is_err());
        assert!(parse_target("1.2.3.4/x").is_err());
    }

    #[test]
    fn local_addresses_are_not_offered_for_blocking() {
        assert!(!blockable("127.0.0.1".parse().unwrap()));
        assert!(!blockable("0.0.0.0".parse().unwrap()));
        assert!(blockable("203.0.113.7".parse().unwrap()));
    }
}

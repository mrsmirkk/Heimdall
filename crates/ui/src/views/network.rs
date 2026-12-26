//! «Сеть и фаервол»: активные соединения и правила блокировки WFP.

use std::collections::HashMap;
use std::net::IpAddr;
use std::rc::Rc;

use gpui::{div, prelude::*, px, uniform_list, AnyElement, Context, SharedString};
use heimdall_core::ipc::FirewallRuleOrigin;
use heimdall_core::network::NetworkEvent;

use super::MainView;
use crate::app::{now, AppState};
use crate::firewall::{Change, FirewallState, Profile};
use crate::format;
use crate::icons::Icon;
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

/// Страница брандмауэра в «Безопасности Windows»: там правила для отдельных программ.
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

/// Брандмауэр Windows коротко. Кнопка ведёт на его вкладку, а с неё (`open`) — в
/// «Безопасность Windows», где настраиваются отдельные программы.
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
            .child(if open {
                widgets::button_icon(c, "fw-windows", Icon::Shield, t("Программы", "Allowed apps"), Tone::Neutral)
                    .tooltip(super::tip(c, t("Откроется «Безопасность Windows»", "Opens Windows Security")))
                    .on_click(cx.listener(|_, _, _, cx| cx.open_url(FIREWALL_URI)))
            } else {
                widgets::button_icon(c, "fw-settings", Icon::Settings, t("Настроить", "Manage"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                    this.network_tab = Tab::Firewall;
                    cx.notify();
                }))
            }),
    )
}

/// Настройки брандмауэра по видам сетей.
fn firewall(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let wall = &widgets::wall_colors(cx);
    let Some(f) = state.firewall.flatten() else {
        // Почему недоступно, сказано в карточке выше.
        return widgets::muted(wall, t("Настройки сетей появятся здесь, когда брандмауэр ответит.", "Network settings will appear here once the firewall responds.")).into_any_element();
    };
    let cards = Profile::ALL.into_iter().map(|p| profile_card(c, f, p, state.firewall_pending, cx).into_any_element());
    // Три вида сетей рядом, пока подписи помещаются; иначе друг под другом.
    let cards = if view.content_w >= 780. {
        div().flex().gap_4().children(cards.map(|card| div().flex().flex_col().flex_1().min_w_0().child(card)))
    } else {
        div().flex().flex_col().gap_4().children(cards)
    };
    let about = if f.managed() {
        t("Брандмауэром управляет политика организации: изменения здесь могут не подействовать.", "The firewall is managed by your organization's policy: changes here may have no effect.")
    } else {
        t("На каждое изменение Windows спрашивает права администратора. Какие программы пускать, настраивается в «Безопасности Windows».", "Windows asks for administrator rights for every change. Which programs are allowed through is set in Windows Security.")
    };
    // Ползунок стоит за краем страницы, место под него не нужно: карточки вровень с верхней.
    // Запас сверху — под тень карточек: иначе её срезала бы граница прокрутки.
    let page = div().pt(px(12.)).mr(px(-widgets::SCROLLBAR_GUTTER)).flex().flex_col().gap_4().child(cards).child(widgets::muted(wall, about));
    match view.page_scroll.get(&crate::app::Screen::Network) {
        Some(scroll) => widgets::scroll_page(c, "firewall-page", page, scroll).mt(px(-12.)).into_any_element(),
        None => page.into_any_element(),
    }
}

fn profile_card(c: &ThemeColors, f: FirewallState, p: Profile, pending: Option<Profile>, cx: &Context<MainView>) -> impl IntoElement {
    let (on, block) = (f.enabled(p), f.blocks_inbound(p));
    let about = match p {
        Profile::Domain => t("Сеть организации, к которой подключён компьютер", "The network of an organization this computer has joined"),
        Profile::Private => t("Дом или работа: устройствам вокруг вы доверяете", "Home or work: you trust the devices around you"),
        Profile::Public => t("Кафе, аэропорт, гостиница: вокруг чужие устройства", "Cafe, airport, hotel: you don't know the devices around"),
    };
    let waiting = pending == Some(p);
    let (dot, state) = match (waiting, f.is_active(p)) {
        (true, _) => (c.status_info, t("Ждёт вашего разрешения", "Waiting for your approval")),
        (_, true) => (if on { c.status_safe } else { c.status_warn }, t("Подключена сейчас", "Connected now")),
        (_, false) => (c.text_muted, t("Не подключена", "Not connected")),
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
                this.state.update(cx, |s, cx| s.change_firewall(p, Change::Enabled(true), cx));
            }
        }))
    });
    // У выключенного брандмауэра этот запрет не действует.
    let strict = widgets::switch(c, SharedString::from(format!("fw-block-{p:?}")), on && block, free && on)
        .when(free && on, |d| d.on_click(cx.listener(move |this, _, _, cx| this.state.update(cx, |s, cx| s.change_firewall(p, Change::BlockInbound(!block), cx)))));
    let mark = match p {
        Profile::Domain => Icon::Lock,
        Profile::Private => Icon::Home,
        Profile::Public => Icon::Globe,
    };
    widgets::card(c)
        .flex_1()
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(widgets::status_icon(c, mark, if on { Tone::Safe } else { Tone::Warn }, 26.))
                .child(
                    div().flex().flex_col().flex_1().min_w_0().child(widgets::heading(c, p.title())).child(
                        div().flex().items_center().gap(px(6.)).text_xs().text_color(c.text_muted).child(widgets::dot(dot, 6.)).child(state),
                    ),
                ),
        )
        .child(widgets::muted(c, about))
        .child(widgets::divider(c))
        .child(row(t("Брандмауэр", "Firewall"), t("Проверяет входящие", "Filters incoming connections"), main))
        .child(row(
            t("Блокировать все входящие", "Block all incoming"),
            t("Без исключений", "Even for allowed programs"),
            strict,
        ))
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

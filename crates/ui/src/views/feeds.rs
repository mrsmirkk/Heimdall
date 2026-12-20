//! «Источники баз»: подстраница «Защиты от угроз». Встроенные источники можно
//! выключить, свои — добавить и удалить. Любой источник можно заполнить из
//! файла без сети (офлайн-импорт): файл проходит ту же проверку, что и скачанный.

use gpui::{div, prelude::*, px, AnyElement, Context, Entity, SharedString};
use heimdall_core::config::{FeedFormat, FeedKind, FeedSource, HashAlgo, IndicatorCategory};
use heimdall_core::ipc::FeedStatus;
use heimdall_core::time::Timestamp;

use super::overview::plural;
use super::{Confirm, MainView};
use crate::app::{now, AppState, Screen};
use crate::format;
use crate::icons::Icon;
use crate::theme::ThemeColors;
use crate::widgets::{self, TextField, Tone};

/// Что можно добавить своим источником: тип данных и формат файла по ссылке.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustomKind {
    Hashes,
    Yara,
    Ips,
    Hosts,
    MiningPools,
}

impl CustomKind {
    pub const ALL: [CustomKind; 5] = [Self::Hashes, Self::Yara, Self::Ips, Self::Hosts, Self::MiningPools];

    fn label(self) -> &'static str {
        match self {
            Self::Hashes => "Хеши SHA-256",
            Self::Yara => "Правила YARA",
            Self::Ips => "IP и подсети",
            Self::Hosts => "Домены (hosts)",
            Self::MiningPools => "Майнинг-пулы",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Self::Hashes => "Текстовый файл: один SHA-256 в строке, строки с # — комментарии.",
            Self::Yara => "Файл .yar или zip-архив репозитория с правилами. Файлы с ошибками пропускаются.",
            Self::Ips => "Текстовый файл: один IP-адрес или подсеть (CIDR) в строке. Блокируются только если включено в настройках фаервола.",
            Self::Hosts => "Файл в формате hosts: «0.0.0.0 example.com» или просто домен в строке.",
            Self::MiningPools => "IP или домены майнинг-пулов, по одному в строке. Соединение с ними повышает баллы риска процесса.",
        }
    }

    fn source(self) -> (FeedKind, FeedFormat) {
        let net = |category| FeedKind::NetIndicators { category };
        match self {
            Self::Hashes => (FeedKind::Hashes { algo: HashAlgo::Sha256 }, FeedFormat::PlainLines),
            Self::Yara => (FeedKind::YaraRules, FeedFormat::YaraZip { subdir: None }),
            Self::Ips => (net(IndicatorCategory::Generic), FeedFormat::PlainLines),
            Self::Hosts => (net(IndicatorCategory::Generic), FeedFormat::HostsFile),
            Self::MiningPools => (net(IndicatorCategory::MiningPool), FeedFormat::PlainLines),
        }
    }
}

pub struct FeedsUi {
    pub name: Entity<TextField>,
    pub url: Entity<TextField>,
    pub kind: CustomKind,
    pub adding: bool,
}

impl FeedsUi {
    pub fn new(cx: &mut Context<MainView>) -> Self {
        Self {
            name: cx.new(|cx| TextField::new(cx, "Название, напр. «Блоклист компании»", false)),
            url: cx.new(|cx| TextField::new(cx, "https://example.org/list.txt", false)),
            kind: CustomKind::Ips,
            adding: false,
        }
    }
}

/// Группы списка — в порядке слоёв мульти-скана.
const GROUPS: [(&str, Icon); 3] =
    [("Хеши файлов", Icon::Database), ("Правила YARA", Icon::Scan), ("IP-адреса и домены", Icon::Globe)];

fn group_of(kind: &FeedKind) -> usize {
    match kind {
        FeedKind::Hashes { .. } => 0,
        FeedKind::YaraRules => 1,
        FeedKind::NetIndicators { .. } => 2,
    }
}

pub fn render(view: &MainView, c: &ThemeColors, state: &AppState, cx: &Context<MainView>) -> AnyElement {
    let mut page = div().id("feeds").flex().flex_col().gap_3().child(intro_card(view, c, cx));
    if view.feeds.adding {
        page = page.child(add_card(view, c, cx));
    }
    let Some(cfg) = state.daemon_config.as_ref() else {
        return page.child(widgets::card(c).child(widgets::muted(c, "Список источников загружается…"))).into_any_element();
    };
    let now = now();
    let feeds: &[FeedStatus] = state.status.as_ref().map(|s| s.feeds.as_slice()).unwrap_or(&[]);
    for (g, (title, icon)) in GROUPS.iter().enumerate() {
        let sources: Vec<&FeedSource> = cfg.feeds.sources.iter().filter(|s| group_of(&s.kind) == g).collect();
        if sources.is_empty() {
            continue;
        }
        let mut card = widgets::card(c).p_4().gap_2().child(widgets::card_header(c, *icon, *title, None));
        for (i, s) in sources.into_iter().enumerate() {
            if i > 0 {
                card = card.child(widgets::divider(c));
            }
            card = card.child(source_row(view, c, s, feeds.iter().find(|f| f.source_id == s.id), now, cx));
        }
        page = page.child(card);
    }
    page.into_any_element()
}

fn intro_card(view: &MainView, c: &ThemeColors, cx: &Context<MainView>) -> impl IntoElement {
    let narrow = view.content_w < 720.;
    let buttons = div()
        .flex()
        .flex_wrap()
        .gap_2()
        .child(
            widgets::small_button_icon(c, "feeds-update", Icon::Refresh, "Проверить обновления", Tone::Neutral)
                .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.update_feeds(cx)))),
        )
        .when(!view.feeds.adding, |d| {
            d.child(widgets::small_button_solid(c, "feeds-add", Icon::Download, "Добавить источник", Tone::Accent).on_click(
                cx.listener(|this, _, _, cx| {
                    this.feeds.adding = true;
                    cx.notify();
                }),
            ))
        });
    widgets::card(c)
        .p_4()
        .gap_3()
        .child(
            div()
                .flex()
                .when(narrow, |d| d.flex_col())
                .when(!narrow, |d| d.items_center())
                .gap_3()
                .child(div().flex_1().min_w_0().child(super::protection::facts(
                    c,
                    "Откуда Heimdall берёт базы угроз",
                    vec![
                        "Выключенный источник не обновляется, а его записи сразу удаляются из базы.".into(),
                        "Без интернета базу можно загрузить из файла: кнопка «Из файла» у источника. \
                         Файл проверяется так же, как скачанный."
                            .into(),
                    ],
                )))
                .child(buttons),
        )
        .child(
            div().flex().flex_wrap().items_center().gap_x_5().child(
                widgets::link(c, "feeds-keys", "Ключи доступа (abuse.ch)")
                    .on_click(cx.listener(|this, _, _, cx| this.state.update(cx, |s, cx| s.navigate(Screen::Settings, cx)))),
            ),
        )
        .child(widgets::muted(c, "Изменения источников требуют прав администратора."))
}

fn add_card(view: &MainView, c: &ThemeColors, cx: &Context<MainView>) -> impl IntoElement {
    let kind = view.feeds.kind;
    let mut kinds = widgets::segmented(c);
    for (i, k) in CustomKind::ALL.into_iter().enumerate() {
        kinds = kinds.child(widgets::segment(c, ("feed-kind", i), k.label(), k == kind).on_click(cx.listener(move |this, _, _, cx| {
            this.feeds.kind = k;
            cx.notify();
        })));
    }
    let row = |label: &'static str, field: AnyElement| {
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap_x_3()
            .gap_y_1()
            .child(div().w(px(110.)).flex_shrink_0().text_sm().text_color(c.text_muted).child(label))
            .child(div().flex_1().min_w(px(240.)).child(field))
    };
    widgets::card(c)
        .p_4()
        .gap_3()
        .child(widgets::card_header(c, Icon::Download, "Новый источник", None))
        .child(row("Название", view.feeds.name.clone().into_any_element()))
        .child(row("Адрес", view.feeds.url.clone().into_any_element()))
        .child(row("Что внутри", kinds.into_any_element()))
        .child(widgets::muted(c, kind.hint()))
        .child(widgets::muted(
            c,
            "Только https://. Файл скачивается по расписанию и проверяется перед применением: если записей \
             неверного формата слишком много, обновление отклоняется целиком.",
        ))
        .child(
            div()
                .flex()
                .gap_2()
                .child(widgets::small_button_solid(c, "feed-add-save", Icon::Check, "Добавить", Tone::Accent).on_click(
                    cx.listener(move |this, _, _, cx| {
                        let name = this.feeds.name.read(cx).text().trim().to_owned();
                        let url = this.feeds.url.read(cx).text().trim().to_owned();
                        if name.is_empty() || url.is_empty() {
                            this.state.update(cx, |s, cx| {
                                s.set_notice("Укажите название и адрес источника", true);
                                cx.notify();
                            });
                            return;
                        }
                        let (k, f) = kind.source();
                        let id = format!("custom-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
                        let source = FeedSource::custom(id, name, url, k, f);
                        this.feeds.name.update(cx, |f, cx| f.clear(cx));
                        this.feeds.url.update(cx, |f, cx| f.clear(cx));
                        this.feeds.adding = false;
                        this.state.update(cx, |s, cx| s.add_feed(source, cx));
                    }),
                ))
                .child(widgets::small_button_icon(c, "feed-add-cancel", Icon::X, "Отмена", Tone::Neutral).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.feeds.adding = false;
                        cx.notify();
                    },
                ))),
        )
}

fn source_row(
    view: &MainView,
    c: &ThemeColors,
    s: &FeedSource,
    st: Option<&FeedStatus>,
    now: Timestamp,
    cx: &Context<MainView>,
) -> impl IntoElement {
    let (tone, status) = match st {
        Some(f) if f.last_error.is_some() && s.enabled => (Tone::Danger, f.last_error.clone().unwrap_or_default()),
        Some(f) if f.item_count > 0 => {
            let n = f.item_count as usize;
            let what = if s.kind == FeedKind::YaraRules {
                plural(n, "правило", "правила", "правил")
            } else {
                plural(n, "запись", "записи", "записей")
            };
            let what = what.replacen(&n.to_string(), &format::count(f.item_count), 1);
            let when = f.last_success.map(|t| format!(", обновлён {}", format::ago(t, now))).unwrap_or_default();
            (Tone::Safe, format!("{what}{when}"))
        }
        _ if !s.enabled && s.auth.is_some() => (Tone::Neutral, "нужен бесплатный ключ доступа — задаётся в настройках".into()),
        _ if !s.enabled => (Tone::Neutral, "выключен".into()),
        _ => (Tone::Neutral, "ещё не загружался".into()),
    };
    let id = s.id.clone();
    let on = s.enabled;
    let narrow = view.content_w < 640.;

    let title = div()
        .flex()
        .items_center()
        .gap_2()
        .min_w_0()
        .child(div().min_w_0().truncate().text_sm().text_color(c.text_primary).child(s.name.clone()))
        .when(!s.builtin, |d| d.child(widgets::badge(c, Tone::Info, "свой")));
    let info = div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .child(title)
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .min_w_0()
                .child(widgets::dot(tone.color(c), 7.))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .text_xs()
                        .text_color(if tone == Tone::Danger { tone.color(c) } else { c.text_muted })
                        .child(status),
                ),
        )
        .when(!s.builtin, |d| d.child(div().min_w_0().truncate().text_xs().text_color(c.text_muted).child(s.url.clone())));

    let import_id = id.clone();
    let mut controls = div().flex().flex_shrink_0().items_center().gap_2().child(
        widgets::small_button_icon(c, SharedString::from(format!("feed-import-{id}")), Icon::File, "Из файла", Tone::Neutral)
            .on_click(cx.listener(move |this, _, _, cx| {
                let id = import_id.clone();
                this.state.update(cx, |s, cx| s.pick_and_import_feed(id, cx));
            })),
    );
    if !s.builtin {
        let (del_id, name) = (id.clone(), s.name.clone());
        controls = controls.child(
            widgets::ghost_icon_button(c, SharedString::from(format!("feed-del-{id}")), Icon::Trash, 28.).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.confirm = Some(Confirm::DeleteFeed { id: del_id.clone(), name: name.clone() });
                    cx.notify();
                },
            )),
        );
    }
    let toggle_id = id.clone();
    controls = controls.child(widgets::switch(c, SharedString::from(format!("feed-toggle-{id}")), on, true).on_click(cx.listener(
        move |this, _, _, cx| {
            let id = toggle_id.clone();
            this.state.update(cx, |s, cx| s.set_feed_enabled(id, !on, cx));
        },
    )));

    div()
        .flex()
        .when(narrow, |d| d.flex_col().items_start())
        .when(!narrow, |d| d.items_center())
        .gap_3()
        .py(px(6.))
        .child(info)
        .child(controls)
}

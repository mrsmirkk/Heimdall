//! Вопрос перед опасным действием: окно выезжает снизу поверх затемнённой страницы.
//! Закрывается кнопкой, щелчком мимо, клавишей Esc или если стянуть его вниз за ручку.

use std::cell::Cell;
use std::rc::Rc;
use std::time::Instant;

use gpui::{AnyElement, Context, DispatchPhase, MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, SharedString, Window, canvas, div, prelude::*, px};
use heimdall_core::i18n::t;
use heimdall_core::scoring::RiskLevel;
use heimdall_core::tr;

use super::{Confirm, MainView, processes};
use crate::firewall::{Change, Request};
use crate::app::AppState;
use crate::format;
use crate::glass::{self, Pane, Spring, Tuning, rubber_band};
use crate::icons::{Icon, icon};
use crate::theme::ThemeColors;
use crate::widgets::{self, Tone};

const WIDTH: f32 = 500.;
/// Отступ от нижнего края окна.
const GAP: f32 = 14.;
/// Стянули на такую долю высоты — окно закрывается.
const PULL_TO_CLOSE: f32 = 0.28;

/// Движение окна. `y`: 0 — на месте, 1 — за нижним краем.
#[derive(Default)]
pub struct Sheet {
    /// Вопрос остаётся на экране, пока окно уезжает.
    shown: Option<Confirm>,
    y: Spring,
    last: Option<Instant>,
    height: Rc<Cell<f32>>,
    pull: Rc<Pull>,
}

#[derive(Default)]
struct Pull {
    from: Cell<Option<f32>>,
    by: Cell<f32>,
}

impl Sheet {
    fn travel(&self) -> f32 {
        self.height.get().max(180.) + GAP + 30.
    }

    /// Шаг движения. Вызывается в каждом кадре до вёрстки.
    pub fn step(&mut self, question: Option<&Confirm>, window: &Window) {
        if let Some(q) = question
            && self.shown.as_ref() != Some(q)
        {
            if self.shown.is_none() {
                (self.y, self.last) = (Spring::new(1.0), None);
            }
            self.shown = Some(q.clone());
        }
        if self.shown.is_none() {
            return;
        }
        let now = Instant::now();
        let dt = self.last.map_or(0.0, |t| (now - t).as_secs_f32().min(1.0 / 24.0));
        self.last = Some(now);
        let held = self.pull.from.get().is_some();
        let target = if question.is_some() { self.pull.by.get() / self.travel() } else { 1.0 };
        let tuning = if held { Tuning::new(0.08, 1.0) } else { Tuning::new(0.42, 0.82) };
        if self.y.step(target, tuning, dt) {
            window.request_animation_frame();
        }
        if question.is_none() && self.y.value > 0.998 {
            self.shown = None;
        }
    }
}

/// Что написано в окне.
struct Text {
    icon: Icon,
    title: String,
    subject: Option<String>,
    detail: String,
    action: &'static str,
    tone: Tone,
}

fn text(q: &Confirm, state: &AppState) -> Text {
    let danger = |icon, title: &str, subject, detail: String, action| Text { icon, title: title.to_owned(), subject, detail, action, tone: Tone::Danger };
    match q {
        Confirm::Kill { pid, name, .. } => {
            let about = state.processes.iter().find(|r| r.info.pid == *pid).map_or_else(
                || format!("PID {pid}"),
                |r| {
                    let (publisher, memory) = (processes::publisher(&r.info.signature), format::bytes(r.info.memory_bytes));
                    tr!("{publisher} · PID {pid} · {memory} памяти", "{publisher} · PID {pid} · {memory} memory")
                },
            );
            danger(
                Icon::X,
                &tr!("Завершить {name}?", "End {name}?"),
                Some(about),
                t("Несохранённые данные процесса будут потеряны.", "Unsaved data of the process will be lost.").into(),
                t("Завершить", "End"),
            )
        }
        Confirm::AcceptBaseline { changes } => Text {
            icon: Icon::ShieldCheck,
            title: t("Принять текущую автозагрузку как эталон?", "Accept the current autorun as the baseline?").into(),
            subject: None,
            detail: tr!(
                "{changes} изменений перестанут считаться новыми. Делайте это, только если все изменения вам знакомы.",
                "{changes} changes will no longer count as new. Do this only if you recognize all of them."
            ),
            action: t("Принять", "Accept"),
            tone: Tone::Accent,
        },
        Confirm::DeleteAutorun { entry } => danger(
            Icon::Trash,
            t("Убрать из автозагрузки?", "Remove from autorun?"),
            Some(crate::format::task_leaf(entry.display_name()).to_owned()),
            tr!(
                "Команда: {}. Запись будет удалена, и программа перестанет запускаться сама. Программа при этом \
                 не удаляется. Чтобы только приостановить запуск, лучше выключите запись.", "Command: {}. The entry will be deleted and the program will stop starting by itself. The program itself is not removed. To only pause it, disable the entry instead.",
                entry.command
            ),
            t("Убрать", "Remove"),
        ),
        Confirm::BlockApp { path, name } => danger(
            Icon::Ban,
            t("Заблокировать сеть программы?", "Block network access for the program?"),
            Some(name.clone()),
            tr!(
                "{}: все входящие и исходящие соединения будут запрещены, в том числе после перезапуска. \
                 Снять блокировку можно здесь же или во вкладке «Сеть и фаервол» › «Правила».", "{}: all incoming and outgoing connections will be blocked, including after a restart. You can remove the block here or in Network and firewall › Rules.",
                path.display()
            ),
            t("Заблокировать", "Block"),
        ),
        Confirm::FirewallOff { profile } => danger(
            Icon::Globe,
            t("Выключить брандмауэр?", "Turn off the firewall?"),
            Some(profile.title().to_owned()),
            t("Windows перестанет проверять входящие подключения в таких сетях, и другие устройства смогут обращаться к программам на этом \
             компьютере. Блокировки самого Heimdall продолжат работать. Windows спросит права администратора.", "Windows will stop filtering incoming connections on these networks, and other devices will be able to reach programs on this computer. Heimdall's own blocks keep working. Windows will ask for administrator rights.")
                .into(),
            t("Выключить", "Turn off"),
        ),
        Confirm::FirewallRemoveMissing { programs } => danger(
            Icon::Trash,
            t("Убрать лишние правила?", "Remove leftover rules?"),
            Some(tr!("Удалённых программ: {programs}", "Deleted programs: {programs}")),
            t("Из брандмауэра Windows будут удалены разрешения программ, которых больше нет на диске. Вернуть их нельзя, но \
             если установить программу снова, она спросит разрешение заново. Windows спросит права администратора.", "Permissions of programs that are no longer on the disk will be deleted from Windows Firewall. They cannot be restored, but a program will ask again if you reinstall it. Windows will ask for administrator rights.")
                .into(),
            t("Убрать правила", "Remove rules"),
        ),
        Confirm::DeleteFeed { name, .. } => danger(
            Icon::Trash,
            t("Удалить источник?", "Delete the source?"),
            Some(name.clone()),
            t("Источник перестанет обновляться, а загруженные из него записи будут удалены из базы.", "The source will stop updating, and the records loaded from it will be removed from the database.").to_owned(),
            t("Удалить", "Delete"),
        ),
        Confirm::Quarantine { path, .. } => danger(
            Icon::Lock,
            t("Переместить в карантин?", "Move to quarantine?"),
            Some(path.display().to_string()),
            t("Файл будет удалён с этого места и сохранён в зашифрованном виде; его можно будет восстановить.", "The file will be removed from this place and stored encrypted; it can be restored.").into(),
            t("В карантин", "Quarantine"),
        ),
        Confirm::Restore { path, .. } => danger(
            Icon::Undo,
            t("Восстановить файл из карантина?", "Restore the file from quarantine?"),
            Some(path.display().to_string()),
            t("Если файл вредоносный, он снова сможет навредить. Восстанавливайте, только если уверены, что это ложная тревога.", "If the file is malicious, it can do harm again. Restore it only if you are sure this is a false alarm.")
                .into(),
            t("Восстановить", "Restore"),
        ),
        Confirm::DeleteQuarantine { name, .. } => danger(
            Icon::Trash,
            t("Удалить из карантина навсегда?", "Delete from quarantine permanently?"),
            Some(name.clone()),
            t("Восстановить файл будет нельзя.", "The file cannot be restored.").into(),
            t("Удалить навсегда", "Delete permanently"),
        ),
        Confirm::VtSubmit { path } => danger(
            Icon::Cloud,
            t("Отправить файл в VirusTotal?", "Upload the file to VirusTotal?"),
            Some(path.display().to_string()),
            t("Файл станет доступен исследователям VirusTotal и его клиентам. Не отправляйте документы с личными \
             или рабочими данными. Путь и имя файла не передаются.", "The file becomes available to VirusTotal researchers and customers. Do not upload documents with personal or work data. The file path and name are not sent.")
                .into(),
            t("Отправить", "Upload"),
        ),
        Confirm::Sandbox { path, .. } => danger(
            Icon::Flask,
            t("Запустить в Песочнице Windows?", "Run in Windows Sandbox?"),
            Some(path.display().to_string()),
            t("Сеть, буфер обмена и устройства отключены, файл смонтирован только для чтения; всё внутри исчезнет \
             после закрытия окна. Поведение не записывается автоматически — наблюдайте в окне песочницы.", "Network, clipboard and devices are disabled, and the file is mounted read-only; everything inside disappears when the window closes. Behavior is not recorded automatically: watch it in the sandbox window.")
                .into(),
            t("Запустить", "Run"),
        ),
    }
}

impl MainView {
    pub(super) fn question(&self, c: &ThemeColors, state: &AppState, cx: &Context<Self>) -> Option<AnyElement> {
        let q = self.sheet.shown.as_ref()?;
        let open = self.confirm.is_some();
        let y = self.sheet.y.value;
        let shown = (1.0 - y).clamp(0.0, 1.0);
        let Text { icon: glyph, title, subject, detail, action, tone } = text(q, state);

        let risk = match q {
            Confirm::Kill { pid, .. } => state.processes.iter().find(|r| r.info.pid == *pid).map(|r| r.risk_score),
            _ => None,
        };
        let mark = div().relative().size(px(76.)).flex_shrink_0().flex().items_center().justify_center();
        let mark = match risk {
            // Процесс из списка: кольцо с баллом риска.
            Some(score) => {
                let level = format::risk_level(score, &state.scoring());
                let color = if level == RiskLevel::Clean { c.text_muted } else { processes::risk_tone(level).color(c) };
                mark.child(glass::ring(score as f32 / 100.0, c.text_primary.with_alpha(0.12), color))
                    .child(div().text_size(px(19.)).font_weight(gpui::FontWeight::SEMIBOLD).text_color(c.text_primary).child(score.to_string()))
            }
            None => {
                let color = tone.color(c);
                mark.child(div().size(px(64.)).flex().items_center().justify_center().rounded_full().bg(color.with_alpha(0.14)).child(icon(glyph, 28., color)))
            }
        };
        let words = div()
            .id("question-text")
            .flex()
            .flex_col()
            .gap(px(8.))
            .flex_1()
            .min_w_0()
            // Длинная команда не должна вытолкнуть кнопки за край окна.
            .max_h(px((self.viewport_h - 190.).max(120.)))
            .overflow_y_scroll()
            .child(div().text_size(px(21.)).line_height(px(27.)).font_weight(gpui::FontWeight::BOLD).text_color(c.text_primary).child(title))
            .children(subject.map(|s| {
                if widgets::looks_like_path(&s) {
                    widgets::path_line(c, s).flex_shrink_0().font_family(widgets::MONO_FONT)
                } else {
                    div().text_sm().text_color(c.text_muted).child(SharedString::from(s))
                }
            }))
            .child(div().text_sm().text_color(c.text_primary).child(detail));

        let buttons = div()
            .flex()
            .flex_wrap()
            .gap(px(10.))
            .child(widgets::button_solid_icon(c, "confirm-yes", glyph, action, tone).on_click(cx.listener(|this, _, _, cx| {
                // Окно уезжает ещё мгновение: второй щелчок ничего не делает.
                if let Some(q) = this.confirm.take() {
                    this.confirmed(q, cx);
                }
                cx.notify();
            })))
            .child(widgets::button(c, "confirm-no", t("Отмена", "Cancel"), Tone::Neutral).on_click(cx.listener(|this, _, _, cx| {
                this.confirm = None;
                cx.notify();
            })));

        let height = self.sheet.height.clone();
        let sheet = div().id("question").relative().w_full().max_w(px(WIDTH)).occlude();
        let sheet = if c.glass {
            sheet.child(glass::pane(Pane::Question))
        } else {
            sheet.rounded(px(widgets::RADIUS_CARD + 4.)).bg(c.bg_surface).border_1().border_color(c.border_subtle).shadow_lg()
        };
        let sheet = sheet
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(canvas(move |b, _, _| height.set(b.size.height.into()), |_, _, _, _| ()).absolute().size_full())
            .child(self.grip(c, cx))
            .child(div().flex().flex_col().gap(px(20.)).px_6().pb_5().child(div().flex().items_center().gap(px(18.)).child(mark).child(words)).child(buttons));

        let dim = if c.glass { glass::DIM } else { 0.55 };
        Some(
            div()
                .id("question-backdrop")
                .absolute()
                .inset_0()
                .overflow_hidden()
                .bg(gpui::black().opacity(dim * shown))
                .when(open, |d| {
                    d.occlude().on_click(cx.listener(|this, _, _, cx| {
                        this.confirm = None;
                        cx.notify();
                    }))
                })
                .child(
                    div()
                        .absolute()
                        .left_0()
                        .right_0()
                        .bottom(px(GAP - y * self.sheet.travel()))
                        .px(px(GAP))
                        .flex()
                        .justify_center()
                        .child(sheet),
                )
                .into_any_element(),
        )
    }

    /// Ручка: окно тянется за ней, вверх — туго, вниз — закрывается.
    fn grip(&self, c: &ThemeColors, cx: &Context<Self>) -> impl IntoElement + use<> {
        let (pull, height, view) = (self.sheet.pull.clone(), self.sheet.height.clone(), cx.entity().downgrade());
        div()
            .id("question-grip")
            .relative()
            .h(px(34.))
            .flex()
            .justify_center()
            .cursor_grab()
            .child(div().mt(px(10.)).w(px(40.)).h(px(5.)).rounded_full().bg(c.text_primary.with_alpha(0.32)))
            .child(
                canvas(
                    |bounds, window, _| window.insert_hitbox(bounds, gpui::HitboxBehavior::Normal),
                    move |_, hitbox, window, _| {
                        let start = pull.clone();
                        window.on_mouse_event(move |e: &MouseDownEvent, phase, window, _| {
                            if phase == DispatchPhase::Bubble && e.button == MouseButton::Left && hitbox.is_hovered(window) {
                                start.from.set(Some(e.position.y.into()));
                            }
                        });
                        let drag = pull.clone();
                        window.on_mouse_event(move |e: &MouseMoveEvent, phase, window, _| {
                            if phase == DispatchPhase::Capture
                                && let Some(from) = drag.from.get()
                            {
                                let by = f32::from(e.position.y) - from;
                                drag.by.set(if by < 0.0 { rubber_band(by, 24.0) } else { by });
                                window.refresh();
                            }
                        });
                        window.on_mouse_event(move |e: &MouseUpEvent, phase, window, cx| {
                            if phase == DispatchPhase::Capture && e.button == MouseButton::Left && pull.from.take().is_some() {
                                if pull.by.take() > height.get() * PULL_TO_CLOSE {
                                    _ = view.update(cx, |v, _| v.confirm = None);
                                }
                                window.refresh();
                            }
                        });
                    },
                )
                .absolute()
                .size_full(),
            )
    }

    /// Пользователь согласился.
    fn confirmed(&mut self, q: Confirm, cx: &mut Context<Self>) {
        self.state.update(cx, |s, cx| match q {
            Confirm::Kill { pid, alert_id, .. } => {
                s.process_action(pid, heimdall_core::ipc::ProcessAction::Kill, cx);
                if let Some(id) = alert_id {
                    s.acknowledge(id, cx);
                }
            }
            Confirm::AcceptBaseline { .. } => s.accept_baseline(cx),
            Confirm::DeleteAutorun { entry } => s.edit_autorun(&entry, heimdall_core::AutorunAction::Delete, cx),
            Confirm::BlockApp { path, .. } => s.block_app(path, cx),
            Confirm::FirewallOff { profile } => s.change_firewall(Request::Profile(profile, Change::Enabled(false)), cx),
            Confirm::FirewallRemoveMissing { .. } => s.change_firewall(Request::RemoveMissing, cx),
            Confirm::DeleteFeed { id, .. } => s.remove_feed(id, cx),
            Confirm::Quarantine { path, alert_id } => s.quarantine_file(path, alert_id, cx),
            Confirm::Restore { id, .. } => s.restore_quarantine(id, cx),
            Confirm::DeleteQuarantine { id, .. } => s.delete_quarantine(id, cx),
            Confirm::Sandbox { path, sha256 } => s.run_in_sandbox(path, sha256, cx),
            Confirm::VtSubmit { path } => s.vt_submit(path, cx),
        });
    }
}

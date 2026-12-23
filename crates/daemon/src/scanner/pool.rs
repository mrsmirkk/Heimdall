//! Содержимое архивов проверяют все потоки задачи сразу: один распаковывает, остальные
//! берут готовые файлы. Без этого большой установщик занимал бы один поток на полминуты.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use heimdall_core::scan::{ArchiveHit, ModuleResult};

use super::lock;

/// Сколько распакованного ждёт своей очереди. Больше — распаковывающий поток проверяет
/// файл сам и тем временем не распаковывает дальше.
const MAX_WAITING: usize = 96 * 1024 * 1024;

/// Что нашлось в архиве; общий для всех, кто проверяет файлы из него.
#[derive(Default)]
pub struct Gathered {
    pub hits: Vec<ArchiveHit>,
    pub hits_total: u64,
    /// Имя и вердикты худшего файла.
    pub worst: Option<(String, Vec<ModuleResult>)>,
    /// Модуль не справился с файлом: такое содержимое чистым не запоминаем.
    pub failed: bool,
    /// Хеши всех файлов.
    pub hashes: Vec<u8>,
}

#[derive(Default)]
pub struct Archive {
    pub found: Mutex<Gathered>,
    /// Сколько файлов ещё проверяют другие потоки.
    waiting: AtomicUsize,
}

pub struct Member {
    pub name: String,
    pub data: Arc<Vec<u8>>,
    pub archive: Arc<Archive>,
}

#[derive(Default)]
pub struct Pool {
    queue: Mutex<(VecDeque<Member>, usize)>,
    changed: Condvar,
    /// Потоки, которые ещё могут положить сюда файлы.
    busy: AtomicUsize,
}

/// Пока жив, остальные потоки не расходятся.
pub struct Busy<'p>(&'p Pool);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.busy.fetch_sub(1, Ordering::SeqCst);
        self.0.changed.notify_all();
    }
}

impl Pool {
    pub fn enter(&self) -> Busy<'_> {
        self.busy.fetch_add(1, Ordering::SeqCst);
        Busy(self)
    }

    /// `false` — очередь полна, файл надо проверить самому.
    pub fn offer(&self, name: &str, len: usize, data: impl FnOnce() -> Arc<Vec<u8>>, archive: &Arc<Archive>) -> bool {
        let mut queue = lock(&self.queue);
        if queue.1 + len > MAX_WAITING {
            return false;
        }
        archive.waiting.fetch_add(1, Ordering::SeqCst);
        queue.1 += len;
        queue.0.push_back(Member { name: name.to_owned(), data: data(), archive: Arc::clone(archive) });
        drop(queue);
        self.changed.notify_one();
        true
    }

    pub fn take(&self) -> Option<Member> {
        let mut queue = lock(&self.queue);
        let member = queue.0.pop_front()?;
        queue.1 -= member.data.len();
        Some(member)
    }

    pub fn done(&self, archive: &Archive) {
        archive.waiting.fetch_sub(1, Ordering::SeqCst);
        self.changed.notify_all();
    }

    /// Ждёт новых файлов. `false` — их больше не будет.
    pub fn wait(&self) -> bool {
        let queue = lock(&self.queue);
        if !queue.0.is_empty() {
            return true;
        }
        if self.busy.load(Ordering::SeqCst) == 0 {
            return false;
        }
        // Предел ожидания — на случай, если сигнал пришёл между проверкой и сном.
        drop(self.changed.wait_timeout(queue, Duration::from_millis(20)));
        true
    }
}

impl Archive {
    pub fn finished(&self) -> bool {
        self.waiting.load(Ordering::SeqCst) == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_queue_refuses_and_threads_leave_when_nobody_is_busy() {
        let pool = Pool::default();
        let archive = Arc::new(Archive::default());
        let big = || Arc::new(vec![0u8; MAX_WAITING]);
        let busy = pool.enter();
        assert!(pool.offer("a", MAX_WAITING, big, &archive));
        assert!(!pool.offer("b", 1, || unreachable!(), &archive), "очередь полна");
        assert!(!archive.finished() && pool.wait());
        let member = pool.take().unwrap();
        assert!(pool.take().is_none() && !archive.finished(), "взят, но ещё не проверен");
        pool.done(&member.archive);
        assert!(archive.finished());
        assert!(pool.wait(), "кто-то ещё может добавить");
        drop(busy);
        assert!(!pool.wait());
    }
}

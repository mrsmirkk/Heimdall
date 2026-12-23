//! Поток данных между двумя потоками выполнения: распаковщик RAR только пишет, а сканеру
//! нужно читать.

use std::io::{Error, ErrorKind, Read, Result, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};

const CHUNK: usize = 1024 * 1024;

pub struct Writer {
    to: Option<SyncSender<Vec<u8>>>,
    part: Vec<u8>,
    /// Распаковка кончилась ошибкой: данные неполны.
    pub failed: Arc<AtomicBool>,
    /// Держит чтение открытым, пока ошибка не отмечена.
    _open: Option<SyncSender<Vec<u8>>>,
}

pub struct Reader {
    from: Receiver<Vec<u8>>,
    part: Vec<u8>,
    at: usize,
    failed: Arc<AtomicBool>,
}

pub fn pipe() -> (Writer, Reader) {
    let (to, from) = sync_channel(4);
    let failed = Arc::new(AtomicBool::new(false));
    let writer = Writer { to: Some(to.clone()), part: Vec::new(), failed: Arc::clone(&failed), _open: Some(to) };
    (writer, Reader { from, part: Vec::new(), at: 0, failed })
}

impl Writer {
    /// Часть, которую можно отдать распаковщику; конец данных наступит, когда не станет
    /// обеих.
    pub fn take(&mut self) -> Self {
        Self { to: self.to.take(), part: Vec::new(), failed: Arc::clone(&self.failed), _open: None }
    }

    fn send(&mut self) -> Result<()> {
        if self.part.is_empty() {
            return Ok(());
        }
        let part = std::mem::take(&mut self.part);
        let sent = self.to.as_ref().is_some_and(|to| to.send(part).is_ok());
        if sent { Ok(()) } else { Err(Error::from(ErrorKind::BrokenPipe)) }
    }
}

impl Write for Writer {
    fn write(&mut self, data: &[u8]) -> Result<usize> {
        self.part.extend_from_slice(data);
        if self.part.len() >= CHUNK {
            self.send()?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> Result<()> {
        self.send()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        _ = self.send();
    }
}

impl Read for Reader {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.at == self.part.len() {
            match self.from.recv() {
                Ok(part) => (self.part, self.at) = (part, 0),
                Err(_) if self.failed.load(Ordering::Acquire) => return Err(Error::from(ErrorKind::InvalidData)),
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.part.len() - self.at);
        buf[..n].copy_from_slice(&self.part[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

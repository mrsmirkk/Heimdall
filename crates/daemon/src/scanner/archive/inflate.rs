//! Deflate в варианте NSIS.
//!
//! От обычного отличается тем, что у несжатых блоков старых версий NSIS нет
//! проверочной копии длины, и готовые библиотеки на таком блоке останавливаются.
//! Новые версии (3.x) копию пишут, поэтому понимаются оба вида.

use std::io::{Error, ErrorKind, Read, Result};

const WINDOW: usize = 32 * 1024;
/// Сколько распаковать за один заход.
const PORTION: usize = 64 * 1024;
const FAST_BITS: usize = 10;

struct Bits<'d> {
    data: &'d [u8],
    at: usize,
    buffer: u64,
    count: u32,
}

impl Bits<'_> {
    fn refill(&mut self) {
        while self.count <= 56 {
            let Some(&b) = self.data.get(self.at) else { return };
            self.buffer |= u64::from(b) << self.count;
            self.count += 8;
            self.at += 1;
        }
    }

    fn take(&mut self, n: u32) -> Result<u32> {
        self.refill();
        if self.count < n {
            return Err(ErrorKind::UnexpectedEof.into());
        }
        let v = self.buffer & ((1 << n) - 1);
        self.buffer >>= n;
        self.count -= n;
        Ok(v as u32)
    }
}

/// Канонический код Хаффмана: короткие коды — по таблице, длинные — поразрядно.
struct Huffman {
    fast: Vec<(u16, u8)>,
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; 16];
        for &l in lengths {
            counts[usize::from(l)] += 1;
        }
        counts[0] = 0;
        let mut left = 1i32;
        for &c in &counts[1..] {
            left = left * 2 - i32::from(c);
            if left < 0 {
                return Err(ErrorKind::InvalidData.into());
            }
        }
        let mut offsets = [0u16; 16];
        for i in 1..16 {
            offsets[i] = offsets[i - 1] + counts[i - 1];
        }
        let mut symbols = vec![0u16; lengths.len()];
        for (s, &l) in lengths.iter().enumerate().filter(|(_, l)| **l != 0) {
            symbols[usize::from(offsets[usize::from(l)])] = s as u16;
            offsets[usize::from(l)] += 1;
        }
        let mut fast = vec![(0u16, 0u8); 1 << FAST_BITS];
        let (mut code, mut index) = (0usize, 0usize);
        for (len, &count) in counts.iter().enumerate().take(FAST_BITS + 1).skip(1) {
            for _ in 0..count {
                // Биты кода в потоке идут от старшего к младшему.
                let start = code.reverse_bits() >> (usize::BITS as usize - len);
                for slot in (start..1 << FAST_BITS).step_by(1 << len) {
                    fast[slot] = (symbols[index], len as u8);
                }
                code += 1;
                index += 1;
            }
            code <<= 1;
        }
        Ok(Self { fast, counts, symbols })
    }

    fn read(&self, bits: &mut Bits) -> Result<u16> {
        bits.refill();
        let (symbol, len) = self.fast[bits.buffer as usize & ((1 << FAST_BITS) - 1)];
        if len != 0 {
            bits.take(len.into())?;
            return Ok(symbol);
        }
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for &count in &self.counts[1..] {
            code |= bits.take(1)? as i32;
            let count = i32::from(count);
            if code - count < first {
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(ErrorKind::InvalidData.into())
    }
}

enum Block {
    /// Нужен заголовок следующего блока.
    None,
    Stored(usize),
    Codes(Box<(Huffman, Huffman)>),
}

pub struct Inflate<'d> {
    bits: Bits<'d>,
    block: Block,
    last: bool,
    /// Окно и ещё не отданные данные.
    out: Vec<u8>,
    given: usize,
}

const LENGTHS: [(u16, u8); 29] = [
    (3, 0), (4, 0), (5, 0), (6, 0), (7, 0), (8, 0), (9, 0), (10, 0), (11, 1), (13, 1), (15, 1), (17, 1), (19, 2), (23, 2),
    (27, 2), (31, 2), (35, 3), (43, 3), (51, 3), (59, 3), (67, 4), (83, 4), (99, 4), (115, 4), (131, 5), (163, 5), (195, 5),
    (227, 5), (258, 0),
];

impl<'d> Inflate<'d> {
    pub fn new(data: &'d [u8]) -> Self {
        Self { bits: Bits { data, at: 0, buffer: 0, count: 0 }, block: Block::None, last: false, out: Vec::new(), given: 0 }
    }

    fn header(&mut self) -> Result<()> {
        self.last = self.bits.take(1)? == 1;
        self.block = match self.bits.take(2)? {
            0 => {
                self.bits.take(self.bits.count % 8)?;
                let len = self.bits.take(16)?;
                self.bits.refill();
                if self.bits.count >= 16 && self.bits.buffer as u16 == !(len as u16) {
                    self.bits.take(16)?;
                }
                Block::Stored(len as usize)
            }
            1 => {
                let mut l = [8u8; 288];
                l[144..256].fill(9);
                l[256..280].fill(7);
                Block::Codes(Box::new((Huffman::new(&l)?, Huffman::new(&[5; 30])?)))
            }
            2 => {
                let (literals, distances) = (self.bits.take(5)? as usize + 257, self.bits.take(5)? as usize + 1);
                let count = self.bits.take(4)? as usize + 4;
                let mut order = [0u8; 19];
                for &i in &[16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15][..count] {
                    order[i] = self.bits.take(3)? as u8;
                }
                let codes = Huffman::new(&order)?;
                let mut lengths: Vec<u8> = Vec::with_capacity(320);
                while lengths.len() < literals + distances {
                    let (value, repeat) = match codes.read(&mut self.bits)? {
                        16 => (*lengths.last().ok_or(ErrorKind::InvalidData)?, 3 + self.bits.take(2)?),
                        17 => (0, 3 + self.bits.take(3)?),
                        18 => (0, 11 + self.bits.take(7)?),
                        v => (v as u8, 1),
                    };
                    lengths.extend(std::iter::repeat_n(value, repeat as usize));
                }
                if lengths.len() != literals + distances {
                    return Err(ErrorKind::InvalidData.into());
                }
                Block::Codes(Box::new((Huffman::new(&lengths[..literals])?, Huffman::new(&lengths[literals..])?)))
            }
            _ => return Err(ErrorKind::InvalidData.into()),
        };
        Ok(())
    }

    /// Распаковывает следующую порцию. Данные до ошибки остаются доступны.
    fn fill(&mut self) -> Result<()> {
        if self.given > WINDOW + PORTION {
            let drop = self.given - WINDOW;
            self.out.drain(..drop);
            self.given -= drop;
        }
        let goal = self.out.len() + PORTION;
        while self.out.len() < goal {
            match &mut self.block {
                Block::None if self.last => break,
                Block::None => self.header()?,
                Block::Stored(0) => self.block = Block::None,
                Block::Stored(left) => {
                    self.out.push(self.bits.take(8)? as u8);
                    *left -= 1;
                }
                Block::Codes(codes) => match codes.0.read(&mut self.bits)? {
                    v @ 0..=255 => self.out.push(v as u8),
                    256 => self.block = Block::None,
                    v => {
                        let &(base, extra) = LENGTHS.get(usize::from(v) - 257).ok_or(ErrorKind::InvalidData)?;
                        let len = usize::from(base) + self.bits.take(extra.into())? as usize;
                        let d = u32::from(codes.1.read(&mut self.bits)?);
                        let distance = match d {
                            0..4 => d + 1,
                            4..30 => {
                                let extra = d / 2 - 1;
                                ((2 + d % 2) << extra) + 1 + self.bits.take(extra)?
                            }
                            _ => return Err(ErrorKind::InvalidData.into()),
                        } as usize;
                        let from = self.out.len().checked_sub(distance).ok_or(Error::from(ErrorKind::InvalidData))?;
                        for i in from..from + len {
                            self.out.push(self.out[i]);
                        }
                    }
                },
            }
        }
        Ok(())
    }
}

impl Read for Inflate<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        if self.given == self.out.len()
            && let Err(e) = self.fill()
            && self.given == self.out.len()
        {
            return Err(e);
        }
        let n = buf.len().min(self.out.len() - self.given);
        buf[..n].copy_from_slice(&self.out[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn agrees_with_zlib() {
        let text: Vec<u8> = (0..300_000u64).map(|i| ((i / 7) ^ (i * i / 1000)) as u8).collect();
        for level in [1, 6, 9] {
            let mut e = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::new(level));
            e.write_all(&text).unwrap();
            let packed = e.finish().unwrap();
            let mut out = Vec::new();
            Inflate::new(&packed).read_to_end(&mut out).unwrap();
            assert!(out == text, "уровень {level}");
            // Обрезанный поток — ошибка, а не «всё прочитано».
            assert!(Inflate::new(&packed[..packed.len() / 2]).read_to_end(&mut Vec::new()).is_err());
        }
    }

    #[test]
    fn stored_block_has_no_complement() {
        let mut out = Vec::new();
        Inflate::new(&[1, 3, 0, b'a', b'b', b'c']).read_to_end(&mut out).unwrap();
        assert_eq!(out, b"abc");
    }
}

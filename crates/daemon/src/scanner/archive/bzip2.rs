//! BZip2 в варианте NSIS: без заголовка потока, контрольных сумм и «случайных» блоков.

use std::io::{ErrorKind, Read, Result};

const MAX_BLOCK: usize = 900_000;
const BLOCK: u32 = 0x31;
const END: u32 = 0x17;

struct Bits<'d> {
    data: &'d [u8],
    at: usize,
    buffer: u64,
    count: u32,
}

impl Bits<'_> {
    fn take(&mut self, n: u32) -> Result<u32> {
        while self.count < n {
            let b = *self.data.get(self.at).ok_or(ErrorKind::UnexpectedEof)?;
            self.buffer = self.buffer << 8 | u64::from(b);
            self.count += 8;
            self.at += 1;
        }
        self.count -= n;
        Ok((self.buffer >> self.count & ((1 << n) - 1)) as u32)
    }
}

/// Код Хаффмана: границы кодов каждой длины и символы по порядку.
struct Table {
    limit: [i32; 21],
    base: [i32; 21],
    symbols: Vec<u16>,
}

impl Table {
    fn new(lengths: &[u8]) -> Self {
        let mut symbols = Vec::with_capacity(lengths.len());
        let (mut limit, mut base) = ([-1i32; 21], [0i32; 21]);
        let mut code = 0i32;
        for len in 1..=20u8 {
            base[usize::from(len)] = symbols.len() as i32 - code;
            for (s, _) in lengths.iter().enumerate().filter(|(_, l)| **l == len) {
                symbols.push(s as u16);
                code += 1;
            }
            limit[usize::from(len)] = code - 1;
            code <<= 1;
        }
        Self { limit, base, symbols }
    }

    fn read(&self, bits: &mut Bits) -> Result<u16> {
        let mut code = 0i32;
        for len in 1..=20 {
            code = code << 1 | bits.take(1)? as i32;
            if code <= self.limit[len] {
                let symbol = usize::try_from(code + self.base[len]).ok().and_then(|i| self.symbols.get(i));
                return symbol.copied().ok_or(ErrorKind::InvalidData.into());
            }
        }
        Err(ErrorKind::InvalidData.into())
    }
}

pub struct Bunzip<'d> {
    bits: Bits<'d>,
    out: Vec<u8>,
    given: usize,
    done: bool,
}

impl<'d> Bunzip<'d> {
    pub fn new(data: &'d [u8]) -> Self {
        Self { bits: Bits { data, at: 0, buffer: 0, count: 0 }, out: Vec::new(), given: 0, done: false }
    }

    fn block(&mut self) -> Result<()> {
        let bits = &mut self.bits;
        match bits.take(8)? {
            BLOCK => {}
            END => {
                self.done = true;
                return Ok(());
            }
            _ => return Err(ErrorKind::InvalidData.into()),
        }
        let origin = bits.take(24)? as usize;
        // Какие байты встречаются в блоке.
        let groups = bits.take(16)?;
        let mut used = Vec::with_capacity(256);
        for g in (0..16).filter(|g| groups >> (15 - g) & 1 == 1) {
            let set = bits.take(16)?;
            used.extend((0..16).filter(|i| set >> (15 - i) & 1 == 1).map(|i| (g * 16 + i) as u8));
        }
        let alphabet = used.len() + 2;
        let (tables, selectors) = (bits.take(3)? as usize, bits.take(15)? as usize);
        if used.is_empty() || !(2..=6).contains(&tables) || selectors == 0 {
            return Err(ErrorKind::InvalidData.into());
        }
        let mut order: Vec<u8> = (0..tables as u8).collect();
        let mut chosen = Vec::with_capacity(selectors);
        for _ in 0..selectors {
            let mut i = 0;
            while bits.take(1)? == 1 {
                i += 1;
                if i >= tables {
                    return Err(ErrorKind::InvalidData.into());
                }
            }
            order[..=i].rotate_right(1);
            chosen.push(order[0]);
        }
        let mut codes = Vec::with_capacity(tables);
        for _ in 0..tables {
            let mut len = bits.take(5)?;
            let mut lengths = Vec::with_capacity(alphabet);
            for _ in 0..alphabet {
                loop {
                    if !(1..=20).contains(&len) {
                        return Err(ErrorKind::InvalidData.into());
                    }
                    if bits.take(1)? == 0 {
                        break;
                    }
                    len = if bits.take(1)? == 0 { len + 1 } else { len - 1 };
                }
                lengths.push(len as u8);
            }
            codes.push(Table::new(&lengths));
        }

        // Символы: серии нулей и позиции в списке недавних байтов.
        let mut last: Vec<u8> = Vec::new();
        let (mut run, mut weight) = (0usize, 1usize);
        let mut index = 0;
        loop {
            let table = &codes[usize::from(*chosen.get(index / 50).ok_or(ErrorKind::InvalidData)?)];
            index += 1;
            let symbol = usize::from(table.read(bits)?);
            if symbol < 2 {
                run += weight << symbol;
                weight <<= 1;
                if run > MAX_BLOCK {
                    return Err(ErrorKind::InvalidData.into());
                }
                continue;
            }
            if run + last.len() >= MAX_BLOCK + usize::from(symbol == alphabet - 1) {
                return Err(ErrorKind::InvalidData.into());
            }
            last.extend(std::iter::repeat_n(used[0], run));
            (run, weight) = (0, 1);
            if symbol == alphabet - 1 {
                break;
            }
            used[..symbol].rotate_right(1);
            last.push(used[0]);
        }
        if origin >= last.len() {
            return Err(ErrorKind::InvalidData.into());
        }

        // Обратное преобразование Барроуза — Уилера.
        let mut starts = [0u32; 256];
        for &b in &last {
            starts[usize::from(b)] += 1;
        }
        let mut sum = 0;
        for s in &mut starts {
            sum += std::mem::replace(s, sum);
        }
        let mut next = vec![0u32; last.len()];
        for (i, &b) in last.iter().enumerate() {
            let slot = &mut starts[usize::from(b)];
            next[*slot as usize] = i as u32;
            *slot += 1;
        }

        // После четырёх одинаковых байтов идёт число повторов.
        self.out.clear();
        self.given = 0;
        let mut at = next[origin] as usize;
        let (mut same, mut previous) = (0, None);
        for _ in 0..last.len() {
            let b = last[at];
            at = next[at] as usize;
            if same == 4 {
                self.out.extend(std::iter::repeat_n(previous.unwrap_or(0), usize::from(b)));
                (same, previous) = (0, None);
                continue;
            }
            same = if previous == Some(b) { same + 1 } else { 1 };
            previous = Some(b);
            self.out.push(b);
        }
        Ok(())
    }
}

impl Read for Bunzip<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize> {
        while self.given == self.out.len() && !self.done {
            self.block()?;
        }
        let n = buf.len().min(self.out.len() - self.given);
        buf[..n].copy_from_slice(&self.out[self.given..self.given + n]);
        self.given += n;
        Ok(n)
    }
}

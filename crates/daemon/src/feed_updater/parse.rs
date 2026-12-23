//! Разбор и валидация фидов. Всё здесь — чистые функции над `BufRead`,
//! поэтому одинаково работают для скачанного файла и для офлайн-импорта.
//!
//! Политика: фид отклоняется *целиком*, если в нём нет ни одной валидной строки
//! или слишком велика доля мусора — типичные признаки того, что вместо списка
//! пришла HTML-страница (captive portal, смена формата, ошибка CDN).

use std::fmt;
use std::io::{BufRead, Read, Seek};
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;

use heimdall_core::config::{FeedFormat, FeedKind, HashAlgo, IndicatorCategory, ValueTransform};
use heimdall_core::{Md5, Sha256};

use heimdall_core::i18n::t;
use heimdall_core::tr;
/// Максимальная доля отклонённых строк, при которой фид ещё принимается.
const MAX_REJECT_RATIO: f64 = 0.05;
/// Порог, ниже которого доля мусора не проверяется (маленькие списки).
const MIN_LINES_FOR_RATIO: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NetIndicator {
    Ip(IpAddr),
    Cidr { addr: IpAddr, prefix: u8 },
    Domain(String),
}

impl NetIndicator {
    /// Разбирает и проверяет индикатор. Отклоняет то, что при отравлении фида
    /// могло бы сломать систему: loopback, частные сети, слишком широкие CIDR.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let s = raw.trim().trim_end_matches('.');
        if let Ok(ip) = IpAddr::from_str(s) {
            check_public(ip)?;
            return Ok(Self::Ip(ip));
        }
        if let Some((addr, prefix)) = s.split_once('/') {
            let addr = IpAddr::from_str(addr).map_err(|_| tr!("некорректный CIDR: {raw}", "invalid CIDR: {raw}"))?;
            let prefix: u8 = prefix.parse().map_err(|_| tr!("некорректная маска: {raw}", "invalid mask: {raw}"))?;
            let (max, min) = if addr.is_ipv4() { (32, 8) } else { (128, 16) };
            if prefix > max {
                return Err(tr!("маска больше {max}: {raw}", "mask larger than {max}: {raw}"));
            }
            if prefix < min {
                return Err(tr!("слишком широкая сеть /{prefix}: {raw}", "network too wide /{prefix}: {raw}"));
            }
            check_public(addr)?;
            return Ok(Self::Cidr { addr: mask(addr, prefix), prefix });
        }
        validate_domain(s).map(Self::Domain)
    }

    pub fn kind_code(&self) -> i64 {
        match self {
            Self::Ip(_) => 0,
            Self::Cidr { .. } => 1,
            Self::Domain(_) => 2,
        }
    }
}

impl fmt::Display for NetIndicator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => write!(f, "{ip}"),
            Self::Cidr { addr, prefix } => write!(f, "{addr}/{prefix}"),
            Self::Domain(d) => f.write_str(d),
        }
    }
}

fn check_public(ip: IpAddr) -> Result<(), String> {
    let bad = match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
        }
    };
    if bad { Err(tr!("непубличный адрес отклонён: {ip}", "non-public address rejected: {ip}")) } else { Ok(()) }
}

fn mask(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(v4) => {
            let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            IpAddr::V4((u32::from(v4) & m).into())
        }
        IpAddr::V6(v6) => {
            let m = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            IpAddr::V6((u128::from(v6) & m).into())
        }
    }
}

fn validate_domain(s: &str) -> Result<String, String> {
    let d = s.to_ascii_lowercase();
    let ok_len = !d.is_empty() && d.len() <= 253 && d.contains('.');
    let ok_labels = d.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    let reserved = matches!(d.as_str(), "localhost" | "localhost.localdomain" | "local") || d.ends_with(".local");
    if ok_len && ok_labels && !reserved { Ok(d) } else { Err(tr!("некорректный домен: {s}", "invalid domain: {s}")) }
}

/// Результат разбора текстового фида.
#[derive(Debug)]
pub enum ParsedFeed {
    Hashes { algo: HashAlgo, items: Vec<Vec<u8>> },
    Net { category: IndicatorCategory, items: Vec<NetIndicator> },
}

#[derive(Debug, Default)]
pub struct ParseStats {
    pub accepted: usize,
    pub rejected: usize,
    /// Первые несколько ошибок — для лога и UI.
    pub sample_errors: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error("{p}{0:?}", p = heimdall_core::i18n::t("формат пока не поддерживается: ", "format not supported yet: "))]
    Unsupported(&'static str),
    #[error("{}", heimdall_core::i18n::t("фид не содержит ни одной валидной записи", "the feed has no valid records"))]
    Empty,
    #[error("{p}{0}", p = heimdall_core::i18n::t("повреждённый архив: ", "corrupted archive: "))]
    Archive(String),
    #[error("{p}{0}", p = heimdall_core::i18n::t("распакованный архив больше лимита, байт: ", "unpacked archive exceeds the limit, bytes: "))]
    UnpackedTooLarge(u64),
    #[error("{p} ({0})", p = heimdall_core::i18n::t("YARA: ни одно правило не скомпилировалось", "YARA: no rule compiled"))]
    NoYaraRules(String),
    #[error("{p}{rejected} / {total} ({e}{samples:?})", p = heimdall_core::i18n::t("слишком много некорректных строк: ", "too many invalid lines: "), e = heimdall_core::i18n::t("примеры: ", "examples: "))]
    TooManyRejected { rejected: usize, total: usize, samples: Vec<String> },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Текстовый ли формат (без архиватора).
pub fn is_text_format(format: &FeedFormat) -> bool {
    matches!(format, FeedFormat::PlainLines | FeedFormat::HostsFile | FeedFormat::Csv { .. })
}

/// Достаёт значение-кандидат из строки согласно формату.
fn extract<'a>(format: &FeedFormat, line: &'a str) -> Option<&'a str> {
    let line = line.trim().trim_start_matches('\u{feff}');
    if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
        return None;
    }
    match format {
        FeedFormat::PlainLines => {
            let token = line.split('#').next()?.split_whitespace().next()?;
            Some(token)
        }
        FeedFormat::HostsFile => {
            let mut it = line.split('#').next()?.split_whitespace();
            let _sink = it.next()?; // 0.0.0.0 / 127.0.0.1
            it.next()
        }
        FeedFormat::Csv { column, transform, filter } => {
            let fields = csv_fields(line);
            if let Some(f) = filter
                && fields.get(f.column).is_none_or(|v| !v.eq_ignore_ascii_case(&f.equals))
            {
                return None;
            }
            let raw = *fields.get(*column)?;
            Some(match transform {
                ValueTransform::None => raw,
                ValueTransform::StripPort => strip_port_suffix(raw),
                ValueTransform::UrlHost => url_host(raw)?,
            })
        }
        FeedFormat::Zip { .. } | FeedFormat::YaraZip { .. } => None,
    }
}

/// Поля CSV-строки с учётом кавычек (запятые внутри `"..."` не разделяют поля).
/// Удвоенные кавычки внутри поля не раскрываются: для IP, хешей и доменов они
/// всё равно означают мусор, который отклонит валидатор.
fn csv_fields(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut in_quotes = false;
    for (i, b) in line.bytes().enumerate() {
        match b {
            b'"' => in_quotes = !in_quotes,
            b',' if !in_quotes => {
                out.push(line[start..i].trim().trim_matches('"').trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(line[start..].trim().trim_matches('"').trim());
    out
}

/// `https://user@evil.example:8080/a?b` → `evil.example`; `http://[2001:db8::1]/` → `2001:db8::1`.
fn url_host(url: &str) -> Option<&str> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    (!host.is_empty()).then_some(host)
}

fn strip_port_suffix(s: &str) -> &str {
    if let Ok(sa) = SocketAddr::from_str(s) {
        // `[2001:db8::1]:443` → `2001:db8::1`
        return match sa {
            SocketAddr::V4(_) => s.rsplit_once(':').map_or(s, |(h, _)| h),
            SocketAddr::V6(_) => s.trim_start_matches('[').split(']').next().unwrap_or(s),
        };
    }
    match s.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) && !host.contains(':') => host,
        _ => s,
    }
}

pub fn parse_feed(
    kind: &FeedKind,
    format: &FeedFormat,
    reader: impl BufRead,
) -> Result<(ParsedFeed, ParseStats), ValidationError> {
    let mut parser = FeedParser::new(kind, format)?;
    parser.feed(reader)?;
    parser.finish()
}

/// Zip-архив (полные выгрузки abuse.ch): каждый файл внутри разбирается форматом
/// `inner`, результат один на весь архив. `unpacked_limit` — защита от zip-бомбы.
pub fn parse_zip_feed(
    kind: &FeedKind,
    inner: &FeedFormat,
    file: impl Read + Seek,
    unpacked_limit: u64,
) -> Result<(ParsedFeed, ParseStats), ValidationError> {
    let mut archive = zip::ZipArchive::new(file).map_err(|e| ValidationError::Archive(e.to_string()))?;
    let mut parser = FeedParser::new(kind, inner)?;
    let mut budget = unpacked_limit;
    for i in 0..archive.len() {
        let entry = archive.by_index(i).map_err(|e| ValidationError::Archive(e.to_string()))?;
        if entry.is_dir() {
            continue;
        }
        // Объявленному размеру не верим: считаем фактически распакованные байты.
        let mut limited = CountingReader { inner: entry.take(budget + 1), count: 0 };
        parser.feed(std::io::BufReader::new(&mut limited))?;
        if limited.count > budget {
            return Err(ValidationError::UnpackedTooLarge(unpacked_limit));
        }
        budget -= limited.count;
    }
    parser.finish()
}

pub(crate) struct CountingReader<R> {
    pub inner: R,
    pub count: u64,
}

impl<R: Read> Read for CountingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.count += n as u64;
        Ok(n)
    }
}

/// Построчный разбор: один экземпляр на фид, данные можно подавать частями
/// (файлы внутри архива).
struct FeedParser<'a> {
    format: &'a FeedFormat,
    parsed: ParsedFeed,
    stats: ParseStats,
}

impl<'a> FeedParser<'a> {
    fn new(kind: &FeedKind, format: &'a FeedFormat) -> Result<Self, ValidationError> {
        if !is_text_format(format) {
            return Err(ValidationError::Unsupported(t("архив", "archive")));
        }
        let parsed = match kind {
            FeedKind::Hashes { algo } => ParsedFeed::Hashes { algo: *algo, items: Vec::new() },
            FeedKind::NetIndicators { category } => ParsedFeed::Net { category: *category, items: Vec::new() },
            FeedKind::YaraRules => return Err(ValidationError::Unsupported("YARA")),
        };
        Ok(Self { format, parsed, stats: ParseStats::default() })
    }

    fn reject(&mut self, msg: String) {
        self.stats.rejected += 1;
        if self.stats.sample_errors.len() < 5 {
            self.stats.sample_errors.push(msg);
        }
    }

    fn feed(&mut self, reader: impl BufRead) -> Result<(), ValidationError> {
        for line in reader.lines() {
            let line = line?;
            let Some(value) = extract(self.format, &line) else { continue };
            let result = match &mut self.parsed {
                ParsedFeed::Hashes { algo, items } => {
                    let bytes = match algo {
                        HashAlgo::Sha256 => value.parse::<Sha256>().map(|h| h.0.to_vec()),
                        HashAlgo::Md5 => value.parse::<Md5>().map(|h| h.0.to_vec()),
                    };
                    bytes.map(|b| items.push(b)).map_err(|e| format!("{value:.80}: {e}"))
                }
                ParsedFeed::Net { items, .. } => NetIndicator::parse(value).map(|ind| items.push(ind)),
            };
            match result {
                Ok(()) => self.stats.accepted += 1,
                Err(e) => self.reject(e),
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<(ParsedFeed, ParseStats), ValidationError> {
        let Self { mut parsed, stats, .. } = self;
        let total = stats.accepted + stats.rejected;
        if stats.accepted == 0 {
            return Err(ValidationError::Empty);
        }
        if total >= MIN_LINES_FOR_RATIO && (stats.rejected as f64 / total as f64) > MAX_REJECT_RATIO {
            return Err(ValidationError::TooManyRejected {
                rejected: stats.rejected,
                total,
                samples: stats.sample_errors.clone(),
            });
        }
        // Дубликаты внутри одного фида — норма (ThreatFox: один IP на разных портах).
        match &mut parsed {
            ParsedFeed::Hashes { items, .. } => {
                items.sort_unstable();
                items.dedup();
            }
            ParsedFeed::Net { items, .. } => {
                let mut seen = std::collections::HashSet::new();
                items.retain(|i| seen.insert(i.clone()));
            }
        }
        Ok((parsed, stats))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heimdall_core::config::CsvFilter;

    const SHA: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn sha256_plain_lines_with_comments() {
        let feed = format!("################\n# MalwareBazaar recent\n{SHA}\n{}\n\n", SHA.to_uppercase());
        let (parsed, stats) =
            parse_feed(&FeedKind::Hashes { algo: HashAlgo::Sha256 }, &FeedFormat::PlainLines, feed.as_bytes())
                .unwrap();
        assert_eq!(stats.accepted, 2);
        let ParsedFeed::Hashes { items, .. } = parsed else { panic!() };
        assert_eq!(items.len(), 1, "дубликаты схлопнуты");
    }

    #[test]
    fn zip_dump_is_parsed_and_bomb_rejected() {
        use std::io::{Cursor, Write};
        let mut w = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        w.start_file("full.csv", opts).unwrap();
        w.write_all(format!("# header\n\"2026-12-01\",\"{SHA}\",\"x\"\n").as_bytes()).unwrap();
        let zip = w.finish().unwrap().into_inner();
        let csv = FeedFormat::Csv { column: 1, transform: ValueTransform::None, filter: None };
        let kind = FeedKind::Hashes { algo: HashAlgo::Sha256 };

        let (parsed, _) = parse_zip_feed(&kind, &csv, Cursor::new(zip.clone()), 1 << 20).unwrap();
        let ParsedFeed::Hashes { items, .. } = parsed else { panic!() };
        assert_eq!(items.len(), 1);
        assert!(matches!(parse_zip_feed(&kind, &csv, Cursor::new(zip), 16), Err(ValidationError::UnpackedTooLarge(16))));
    }

    #[test]
    fn html_instead_of_feed_is_rejected() {
        let html = "<!DOCTYPE html>\n<html><head><title>Login</title></head>\n<body>Wi-Fi</body></html>\n";
        let err = parse_feed(&FeedKind::Hashes { algo: HashAlgo::Sha256 }, &FeedFormat::PlainLines, html.as_bytes())
            .unwrap_err();
        assert!(matches!(err, ValidationError::Empty));
    }

    #[test]
    fn mostly_garbage_feed_is_rejected() {
        let mut feed = String::new();
        for i in 0..30 {
            feed.push_str(if i % 3 == 0 { "203.0.113.5\n" } else { "garbage line\n" });
        }
        let kind = FeedKind::NetIndicators { category: IndicatorCategory::C2 };
        assert!(matches!(
            parse_feed(&kind, &FeedFormat::PlainLines, feed.as_bytes()),
            Err(ValidationError::TooManyRejected { .. })
        ));
    }

    #[test]
    fn dangerous_indicators_are_rejected() {
        for bad in ["127.0.0.1", "10.0.0.0/8", "0.0.0.0/0", "1.0.0.0/4", "::1", "fe80::1", "localhost", "-bad-.com"] {
            assert!(NetIndicator::parse(bad).is_err(), "{bad} должен быть отклонён");
        }
        assert_eq!(NetIndicator::parse("198.51.100.77/24").unwrap().to_string(), "198.51.100.0/24");
        assert_eq!(NetIndicator::parse("Pool.Example.COM.").unwrap().to_string(), "pool.example.com");
    }

    #[test]
    fn hosts_and_threatfox_csv() {
        let hosts = "# URLhaus\n127.0.0.1\tlocalhost\n0.0.0.0 evil.example.net\n0.0.0.0 bad.example.org # c\n";
        let kind = FeedKind::NetIndicators { category: IndicatorCategory::MalwareDistribution };
        let (parsed, stats) = parse_feed(&kind, &FeedFormat::HostsFile, hosts.as_bytes()).unwrap();
        assert!(matches!(&parsed, ParsedFeed::Net { items, .. } if items.len() == 2));
        assert_eq!(stats.rejected, 1); // localhost

        let csv = "# \"first_seen_utc\",\"ioc_id\",\"ioc_value\"\n\
                   \"2026-12-01 10:00:00\", \"1\", \"203.0.113.9:443\", \"botnet_cc\"\n\
                   \"2026-12-01 10:05:00\", \"2\", \"203.0.113.9:8443\", \"botnet_cc\"\n\
                   \"2026-12-01 10:06:00\", \"3\", \"[2001:db8:1::5]:443\", \"botnet_cc\"\n";
        let (parsed, _) = parse_feed(
            &FeedKind::NetIndicators { category: IndicatorCategory::C2 },
            &FeedFormat::Csv {
                column: 2,
                transform: ValueTransform::StripPort,
                filter: Some(CsvFilter { column: 3, equals: "botnet_cc".into() }),
            },
            csv.as_bytes(),
        )
        .unwrap();
        let ParsedFeed::Net { items, .. } = parsed else { panic!() };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].to_string(), "203.0.113.9");
        assert_eq!(items[1].to_string(), "2001:db8:1::5");
    }

    #[test]
    fn csv_url_hosts_and_filter() {
        let csv = "\"1\",\"2026-12-01\",\"http://evil.example.com:8080/a,b.exe\",\"online\"\n\
                   \"2\",\"2026-12-01\",\"https://user@[2001:db8::7]/x\",\"online\"\n\
                   \"3\",\"2026-12-01\",\"http://skip.example.org/\",\"offline\"\n";
        let fmt = FeedFormat::Csv {
            column: 2,
            transform: ValueTransform::UrlHost,
            filter: Some(CsvFilter { column: 3, equals: "online".into() }),
        };
        let kind = FeedKind::NetIndicators { category: IndicatorCategory::MalwareDistribution };
        let (parsed, stats) = parse_feed(&kind, &fmt, csv.as_bytes()).unwrap();
        let ParsedFeed::Net { items, .. } = parsed else { panic!() };
        let got: Vec<_> = items.iter().map(ToString::to_string).collect();
        assert_eq!(got, ["evil.example.com", "2001:db8::7"]);
        assert_eq!(stats.rejected, 0);
    }
}

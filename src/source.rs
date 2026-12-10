//! `unpin source` — the source code of everything a program is made of.
//!
//! A catalog binary embeds `unpin/sources`, tab-separated:
//!
//! ```text
//! component            <name>  <version>
//! source|patch|crates  <file name>  <NAR size>  <NAR sha256, hex>
//! ```
//!
//! Each file or tree is in the cache as a NAR (Nix's archive format) named by
//! that hash. A lone file is saved as it is, a tree as `.tar`; nothing is
//! extracted.

use std::collections::HashSet;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

use sha2::Digest;

use crate::bundle;
use crate::config::Config;
use crate::ctx::Ctx;
use crate::http::{self, HttpClient};
use crate::install;
use crate::meta::{self, Meta};
use crate::platform::Paths;
use crate::progress::human_bytes;
use crate::sigint;

const CACHE: &str = "https://cache.unpins.org";
const ENTRY: &str = "unpin/sources";

#[derive(Debug, PartialEq)]
struct Item {
    patch: bool,
    name: String,
    size: u64,
    hash: [u8; 32],
}

#[derive(Debug)]
struct Component {
    name: String,
    version: String,
    items: Vec<Item>,
}

/// The embedded metadata of `pkg`: the binary at a path, an installed package,
/// or, with a version or a target, or when it is not installed, the release's
/// binary, downloaded and checked but not installed.
pub fn embedded(paths: &Paths, pkg: &str, target: Option<&str>) -> Result<Option<Meta>, String> {
    let file = Path::new(pkg);
    if file.is_file() {
        if target.is_some() {
            return Err(format!("`{pkg}` is a file; --target takes a package name"));
        }
        return meta::read(file);
    }
    let spec = install::parse_spec(pkg)?;
    let local = target.is_none()
        && spec.version.is_none()
        && (pkg == "unpin" || install::is_installed(paths, pkg)?);
    if local {
        return bundle::read_bundle(paths, pkg);
    }
    let ctx = Ctx::new(false, paths.clone());
    let dir = std::env::temp_dir().join(format!("unpin-source-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    sigint::push_cleanup(&dir);
    let meta = install::fetch_binary(&ctx, &spec, target, &dir).and_then(|(bin, tag)| {
        eprintln!("{} {tag}", spec.display());
        meta::read(&bin)
    });
    let _ = fs::remove_dir_all(&dir);
    sigint::pop_cleanup(&dir);
    meta
}

/// List the source of `pkg`; with a component or `all`, download it into
/// `<name>-source/` in the current directory.
pub fn source(
    paths: &Paths,
    pkg: &str,
    component: Option<&str>,
    all: bool,
    target: Option<&str>,
) -> Result<(), String> {
    let meta = embedded(paths, pkg, target)?;
    let list = meta
        .as_ref()
        .and_then(|m| m.entry(ENTRY))
        .ok_or_else(|| format!("`{pkg}` has no embedded source list"))?;
    let mut parts = parse(&String::from_utf8_lossy(&list.data))?;
    if let Some(c) = component {
        let names: Vec<String> = parts.iter().map(|p| p.name.clone()).collect();
        parts.retain(|p| p.name == c);
        if parts.is_empty() {
            return Err(format!(
                "`{pkg}` has no component named `{c}`\n     available: {}",
                names.join(", ")
            ));
        }
    } else if !all {
        let cmd = match target {
            Some(t) => format!("{pkg} --target {t}"),
            None => pkg.to_string(),
        };
        print!("{}", listing(&parts, &cmd));
        return Ok(());
    }
    let file = Path::new(pkg);
    let stem = if file.is_file() {
        file.file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    } else {
        install::parse_spec(pkg)?.name
    };
    let dest = Path::new(&format!("{stem}-source")).to_path_buf();
    let http = http::default_client(Config::load(&paths.config).http_timeout());
    let mut missing = Vec::new();
    for part in &parts {
        fetch(&*http, part, &dest, &mut missing)?;
    }
    println!("saved in {}", dest.display());
    if missing.is_empty() {
        return Ok(());
    }
    Err(format!(
        "not in the cache, so not downloaded:\n  {}",
        missing.join("\n  ")
    ))
}

fn parse(list: &str) -> Result<Vec<Component>, String> {
    let bad = || "the embedded source list is damaged".to_string();
    let mut out: Vec<Component> = Vec::new();
    for line in list.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        match f[..] {
            ["component", name, version] => out.push(Component {
                name: safe(name),
                version: safe(version),
                items: Vec::new(),
            }),
            [kind @ ("source" | "patch" | "crates"), name, size, hash] => {
                out.last_mut().ok_or_else(bad)?.items.push(Item {
                    patch: kind == "patch",
                    name: safe(name),
                    size: size.parse().map_err(|_| bad())?,
                    hash: unhex(hash).ok_or_else(bad)?,
                })
            }
            _ => return Err(bad()),
        }
    }
    Ok(out)
}

/// A name that is one plain path component on every system.
fn safe(s: &str) -> String {
    let s: String = s
        .chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '+' => c,
            _ => '_',
        })
        .collect();
    if s.is_empty() || s.starts_with('.') {
        format!("_{s}")
    } else {
        s
    }
}

fn unhex(s: &str) -> Option<[u8; 32]> {
    let mut out = [0; 32];
    if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Nix's own base 32: no `e o u t`, last bits first.
fn nix32(hash: &[u8; 32]) -> String {
    (0..52)
        .rev()
        .map(|n| {
            let (i, j) = (n * 5 / 8, n * 5 % 8);
            let next = hash.get(i + 1).copied().unwrap_or(0);
            let c = (u16::from_le_bytes([hash[i], next]) >> j) & 31;
            b"0123456789abcdfghijklmnpqrsvwxyz"[usize::from(c)] as char
        })
        .collect()
}

fn listing(parts: &[Component], pkg: &str) -> String {
    let mut out = String::new();
    let mut total = 0;
    for p in parts {
        out.push_str(&format!("{} {}\n", p.name, p.version));
        for i in &p.items {
            total += i.size;
            let what = if i.patch { "  (patch)" } else { "" };
            out.push_str(&format!("  {}  {}{what}\n", i.name, human_bytes(i.size)));
        }
    }
    out.push_str(&format!(
        "\n{} in all, before compression. To download:\n  \
         unpin source {pkg} <component>\n  unpin source {pkg} --all\n",
        human_bytes(total)
    ));
    out
}

/// Save every item of `part` under `dest`. A file already there was complete
/// when it got its name, so it is kept. One the cache lacks goes in `missing`;
/// any other failure stops.
fn fetch(
    http: &dyn HttpClient,
    part: &Component,
    dest: &Path,
    missing: &mut Vec<String>,
) -> Result<(), String> {
    let root = format!("{}-{}", part.name, part.version);
    let dir = dest.join(&root);
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut used = HashSet::new();
    let mut patches = 0;
    for item in &part.items {
        // Patches are numbered in the order they are applied.
        let mut name = item.name.clone();
        if item.patch {
            patches += 1;
            name = format!("{patches:02}-{name}");
        }
        // Two sources can share a name ("source", usually).
        let mut n = 1;
        while !used.insert(name.to_lowercase()) {
            n += 1;
            name = format!("{n}-{}", item.name);
        }
        let file = dir.join(&name);
        let tree = dir.join(format!("{name}.tar"));
        if file.exists() || tree.exists() {
            continue;
        }
        println!("{root}/{name}  {}", human_bytes(item.size));
        let url = format!("{CACHE}/nar/{}.nar.zst", nix32(&item.hash));
        let stream = http.get_streaming(&url, &[]);
        if matches!(&stream, Ok(s) if s.status() == 404) {
            missing.push(format!("{root}/{name}"));
            continue;
        }
        let part_file = dir.join(format!("{name}.part"));
        sigint::push_cleanup(&part_file);
        let saved = stream
            .and_then(|s| match s.status() {
                200 => Ok(s),
                n => Err(format!("HTTP {n} from {url}")),
            })
            .and_then(|s| {
                let nar = ruzstd::StreamingDecoder::new(s).map_err(|e| e.to_string())?;
                let mut out = fs::File::create(&part_file).map_err(|e| e.to_string())?;
                unpack(nar, item, &root, &mut out)
            })
            .and_then(|is_tree| {
                let to = if is_tree { &tree } else { &file };
                fs::rename(&part_file, to).map_err(|e| e.to_string())
            });
        if saved.is_err() {
            let _ = fs::remove_file(&part_file);
        }
        sigint::pop_cleanup(&part_file);
        saved.map_err(|e| format!("{root}/{name}: {e}"))?;
    }
    Ok(())
}

/// Write the NAR of `item` to `out`: the bytes of a lone file, or a tar of a
/// tree under `root`. Returns whether it was a tree. Fails unless the size and
/// the hash are the ones embedded in the binary.
fn unpack(nar: impl Read, item: &Item, root: &str, out: &mut impl Write) -> Result<bool, String> {
    let mut nar = Nar {
        inner: nar.take(item.size),
        hasher: sha2::Sha256::new(),
    };
    let tree = nar.top(root, out).and_then(|tree| {
        // Whatever is left is hashed too, so it cannot go unnoticed.
        io::copy(&mut nar, &mut io::sink())?;
        out.flush()?;
        Ok(tree)
    });
    let tree = tree.map_err(|e| format!("bad archive: {e}"))?;
    let got: [u8; 32] = nar.hasher.finalize().into();
    if got != item.hash {
        return Err("the download does not match the hash in the program".into());
    }
    Ok(tree)
}

struct Nar<R> {
    inner: R,
    hasher: sha2::Sha256,
}

impl<R: Read> Read for Nar<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        sigint::check_io()?;
        let n = self.inner.read(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

impl<R: Read> Nar<R> {
    fn len(&mut self) -> io::Result<u64> {
        let mut b = [0; 8];
        self.read_exact(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn pad(&mut self, len: u64) -> io::Result<()> {
        let mut b = [0; 8];
        self.read_exact(&mut b[..(len.wrapping_neg() % 8) as usize])
    }

    /// A short string: a keyword, a name or a link target.
    fn bytes(&mut self) -> io::Result<Vec<u8>> {
        let len = self.len()?;
        if len > 4096 {
            return Err(invalid("string too long"));
        }
        let mut b = vec![0; len as usize];
        self.read_exact(&mut b)?;
        self.pad(len)?;
        Ok(b)
    }

    fn expect(&mut self, words: &[&str]) -> io::Result<()> {
        for w in words {
            if self.bytes()? != w.as_bytes() {
                return Err(invalid(&format!("expected `{w}`")));
            }
        }
        Ok(())
    }

    /// After `type regular`: (executable, size), with the content next.
    fn regular(&mut self) -> io::Result<(bool, u64)> {
        let mut word = self.bytes()?;
        let exec = word == b"executable";
        if exec {
            self.expect(&[""])?;
            word = self.bytes()?;
        }
        if word != b"contents" {
            return Err(invalid("expected `contents`"));
        }
        Ok((exec, self.len()?))
    }

    fn top(&mut self, root: &str, out: &mut impl Write) -> io::Result<bool> {
        self.expect(&["nix-archive-1", "(", "type"])?;
        match &self.bytes()?[..] {
            b"regular" => {
                let (_, size) = self.regular()?;
                if io::copy(&mut self.by_ref().take(size), out)? != size {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                self.pad(size)?;
                self.expect(&[")"])?;
                Ok(false)
            }
            b"directory" => {
                let mut tar = tar::Builder::new(out);
                self.directory(&mut tar, root.as_bytes(), 0)?;
                tar.finish()?;
                Ok(true)
            }
            _ => Err(invalid("neither a file nor a directory")),
        }
    }

    fn directory<W: Write>(
        &mut self,
        tar: &mut tar::Builder<W>,
        path: &[u8],
        depth: u32,
    ) -> io::Result<()> {
        if depth > 200 {
            return Err(invalid("nested too deep"));
        }
        let dir = [path, b"/"].concat();
        add(
            tar,
            tar::EntryType::Directory,
            0o755,
            &dir,
            b"",
            0,
            io::empty(),
        )?;
        loop {
            match &self.bytes()?[..] {
                b")" => return Ok(()),
                b"entry" => {}
                _ => return Err(invalid("expected `entry`")),
            }
            self.expect(&["(", "name"])?;
            let name = self.bytes()?;
            if matches!(&name[..], b"" | b"." | b"..") || name.iter().any(|b| matches!(b, b'/' | 0))
            {
                return Err(invalid("bad file name"));
            }
            let path = [&dir[..], &name].concat();
            self.expect(&["node", "(", "type"])?;
            match &self.bytes()?[..] {
                b"regular" => {
                    let (exec, size) = self.regular()?;
                    let mode = if exec { 0o755 } else { 0o644 };
                    let mut body = self.by_ref().take(size);
                    add(
                        tar,
                        tar::EntryType::Regular,
                        mode,
                        &path,
                        b"",
                        size,
                        &mut body,
                    )?;
                    if body.limit() != 0 {
                        return Err(io::ErrorKind::UnexpectedEof.into());
                    }
                    self.pad(size)?;
                    self.expect(&[")"])?;
                }
                b"symlink" => {
                    self.expect(&["target"])?;
                    let to = self.bytes()?;
                    add(
                        tar,
                        tar::EntryType::Symlink,
                        0o777,
                        &path,
                        &to,
                        0,
                        io::empty(),
                    )?;
                    self.expect(&[")"])?;
                }
                b"directory" => self.directory(tar, &path, depth + 1)?,
                _ => return Err(invalid("unknown node type")),
            }
            self.expect(&[")"])?;
        }
    }
}

/// One tar entry with its names as raw bytes: going through `Path` would
/// refuse or change some of them on Windows.
fn add<W: Write>(
    tar: &mut tar::Builder<W>,
    kind: tar::EntryType,
    mode: u32,
    path: &[u8],
    link: &[u8],
    size: u64,
    body: impl Read,
) -> io::Result<()> {
    let header = |kind, mode, size| {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_mode(mode);
        h.set_size(size);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(1);
        h
    };
    let mut h = header(kind, mode, size);
    let fields = [
        (path, 0, tar::EntryType::GNULongName),
        (link, 157, tar::EntryType::GNULongLink),
    ];
    for (value, at, long) in fields {
        if value.len() > 100 {
            let mut l = header(long, 0o644, value.len() as u64 + 1);
            l.as_mut_bytes()[..13].copy_from_slice(b"././@LongLink");
            l.set_cksum();
            tar.append(&l, value.chain(&b"\0"[..]))?;
        }
        let n = value.len().min(100);
        h.as_mut_bytes()[at..at + n].copy_from_slice(&value[..n]);
    }
    h.set_cksum();
    tar.append(&h, body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(b: &[u8]) -> Vec<u8> {
        let mut v = (b.len() as u64).to_le_bytes().to_vec();
        v.extend(b);
        v.resize(v.len().next_multiple_of(8), 0);
        v
    }

    fn nar(words: &[&[u8]]) -> Vec<u8> {
        let mut v = s(b"nix-archive-1");
        for w in words {
            v.extend(s(w));
        }
        v
    }

    fn item(nar: &[u8]) -> Item {
        Item {
            patch: false,
            name: "x".into(),
            size: nar.len() as u64,
            hash: sha2::Sha256::digest(nar).into(),
        }
    }

    #[test]
    fn nix32_matches_nix() {
        // nix hash convert --to nix32 of sha256("").
        let h: [u8; 32] = sha2::Sha256::digest(b"").into();
        assert_eq!(
            nix32(&h),
            "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73"
        );
    }

    #[test]
    fn lone_file_is_written_as_is() {
        let n = nar(&[b"(", b"type", b"regular", b"contents", b"hello", b")"]);
        let mut out = Vec::new();
        assert!(!unpack(&n[..], &item(&n), "r", &mut out).unwrap());
        assert_eq!(out, b"hello");
    }

    #[test]
    fn tree_becomes_a_tar() {
        let long = [b'n'; 150];
        let n = nar(&[
            b"(",
            b"type",
            b"directory", //
            b"entry",
            b"(",
            b"name",
            &long,
            b"node",
            b"(",
            b"type",
            b"regular",
            b"executable",
            b"",
            b"contents",
            b"body",
            b")",
            b")", //
            b"entry",
            b"(",
            b"name",
            b"z",
            b"node",
            b"(",
            b"type",
            b"symlink",
            b"target",
            &long,
            b")",
            b")", //
            b")",
        ]);
        let mut out = Vec::new();
        assert!(unpack(&n[..], &item(&n), "r-1", &mut out).unwrap());
        let mut tar = tar::Archive::new(&out[..]);
        let mut seen = Vec::new();
        for e in tar.entries().unwrap() {
            let mut e = e.unwrap();
            let mut body = String::new();
            e.read_to_string(&mut body).unwrap();
            let link = e.link_name_bytes().map(|l| l.len());
            let path = String::from_utf8(e.path_bytes().into_owned()).unwrap();
            seen.push((path, e.header().mode().unwrap(), link, body));
        }
        let long = "n".repeat(150);
        assert_eq!(seen[0].0, "r-1/");
        assert_eq!(seen[1], (format!("r-1/{long}"), 0o755, None, "body".into()));
        assert_eq!((&seen[2].0[..], seen[2].2), ("r-1/z", Some(150)));
    }

    #[test]
    fn changed_or_truncated_download_is_refused() {
        let n = nar(&[b"(", b"type", b"regular", b"contents", b"hello", b")"]);
        let good = item(&n);
        let mut bad = n.clone();
        let at = bad.windows(5).position(|w| w == b"hello").unwrap();
        bad[at] = b'j';
        assert!(unpack(&bad[..], &good, "r", &mut Vec::new()).is_err());
        assert!(unpack(&n[..n.len() - 30], &good, "r", &mut Vec::new()).is_err());
    }

    #[test]
    fn traversal_in_a_tree_is_refused() {
        for name in [&b".."[..], b"a/b", b""] {
            let n = nar(&[
                b"(",
                b"type",
                b"directory",
                b"entry",
                b"(",
                b"name",
                name,
                b"node",
                b"(",
                b"type",
                b"regular",
                b"contents",
                b"",
                b")",
                b")",
                b")",
            ]);
            assert!(unpack(&n[..], &item(&n), "r", &mut Vec::new()).is_err());
        }
    }

    #[test]
    fn list_names_are_plain_and_damage_is_an_error() {
        let h = "0".repeat(64);
        let c = parse(&format!("component\t../a\t1\nsource\tx/..\t5\t{h}\n")).unwrap();
        assert_eq!((&c[0].name[..], &c[0].items[0].name[..]), ("_.._a", "x_.."));
        assert!(parse("component\ta\t1\nsource\tx\t5\tzz\n").is_err());
        assert!(parse(&format!("source\tx\t5\t{h}\n")).is_err());
    }
}

//! `unpin license` — the licenses of everything a program is made of.
//!
//! A catalog binary embeds every distinct text, joined, as `unpin/licenses/texts`
//! and a tab-separated `unpin/licenses/index`:
//!
//! ```text
//! notice     <offset>  <length>
//! component  <name>  <version>  <SPDX expressions, comma separated>
//! text       <offset>  <length>  <file name in the source>
//! ```
//!
//! A `text` line belongs to the `component` line above it; components with
//! the same text point at the same bytes. `notice` is about the whole program:
//! who modified it, and the acknowledgements some licenses ask for.

use std::collections::HashMap;

use super::{Reflow, page};
use crate::platform::Paths;
use crate::source;

const INDEX: &str = "unpin/licenses/index";
const TEXTS: &str = "unpin/licenses/texts";

struct Plain(String);

impl Reflow for Plain {
    /// License texts keep their own line breaks.
    fn render(&self, _width: u16) -> String {
        self.0.clone()
    }
}

struct Component<'a> {
    name: &'a str,
    version: &'a str,
    spdx: &'a str,
    /// (offset, length, file name)
    texts: Vec<(usize, usize, &'a str)>,
}

/// Show the licenses in `pkg` (an installed package, or the path of a binary),
/// all of them or only `component`'s.
pub fn license(paths: &Paths, pkg: &str, component: Option<&str>) -> Result<(), String> {
    let meta = source::embedded(paths, pkg, None)?;
    let none = || format!("`{pkg}` has no embedded licenses");
    let meta = meta.ok_or_else(none)?;
    let index = clean(&meta.entry(INDEX).ok_or_else(none)?.data);
    let texts = &meta.entry(TEXTS).ok_or_else(none)?.data;
    let all = parse(&index);
    let shown: Vec<&Component> = match component {
        None => all.iter().collect(),
        Some(c) => all.iter().filter(|x| x.name == c).collect(),
    };
    if shown.is_empty() {
        let names: Vec<&str> = all.iter().map(|c| c.name).collect();
        return Err(format!(
            "`{pkg}` has no component named `{}`\n     available: {}",
            component.unwrap_or_default(),
            names.join(", ")
        ));
    }
    // One component alone is shown without what concerns the whole program.
    let notice = component.is_none().then(|| notice(&index)).flatten();
    page(&Plain(document(notice, &shown, texts)?));
    Ok(())
}

/// Without the control characters a terminal would act on.
fn clean(data: &[u8]) -> String {
    String::from_utf8_lossy(data)
        .chars()
        .filter(|c| matches!(c, '\n' | '\t') || !c.is_control())
        .collect()
}

fn parse(index: &str) -> Vec<Component<'_>> {
    let mut out: Vec<Component> = Vec::new();
    for line in index.lines() {
        let mut f = line.split('\t');
        match (f.next(), f.next(), f.next()) {
            (Some("component"), Some(name), Some(version)) => out.push(Component {
                name,
                version,
                spdx: f.next().unwrap_or(""),
                texts: Vec::new(),
            }),
            (Some("text"), Some(at), Some(len)) => {
                if let (Some(c), Ok(at), Ok(len), Some(file)) =
                    (out.last_mut(), at.parse(), len.parse(), f.next())
                {
                    c.texts.push((at, len, file));
                }
            }
            _ => {}
        }
    }
    out
}

fn notice(index: &str) -> Option<(usize, usize)> {
    let line = index.lines().find_map(|l| l.strip_prefix("notice\t"))?;
    let (at, len) = line.split_once('\t')?;
    Some((at.parse().ok()?, len.parse().ok()?))
}

fn slice(texts: &[u8], at: usize, len: usize) -> Result<String, String> {
    at.checked_add(len)
        .and_then(|end| texts.get(at..end))
        .map(clean)
        .ok_or_else(|| "the embedded license index is damaged".into())
}

/// The notice and the list of components, then each one's texts. A text several components
/// share is printed once.
fn document(
    notice: Option<(usize, usize)>,
    shown: &[&Component],
    texts: &[u8],
) -> Result<String, String> {
    let mut out = String::new();
    if let Some((at, len)) = notice {
        out.push_str(&format!("{}\n\n", slice(texts, at, len)?.trim_end()));
    }
    if shown.len() > 1 {
        out.push_str("This program contains:\n\n");
        for c in shown {
            out.push_str(&format!("  {} {}  {}\n", c.name, c.version, c.spdx));
        }
        out.push('\n');
    }
    let mut printed: HashMap<usize, String> = HashMap::new();
    for c in shown {
        let rule = "=".repeat(72);
        out.push_str(&format!(
            "{rule}\n{} {}  {}\n{rule}\n\n",
            c.name, c.version, c.spdx
        ));
        for &(at, len, file) in &c.texts {
            if let Some(first) = printed.get(&at) {
                out.push_str(&format!("--- {file}: same text as {first}\n\n"));
                continue;
            }
            let body = slice(texts, at, len)?;
            out.push_str(&format!("--- {file}\n\n{}\n\n", body.trim_end()));
            printed.insert(at, format!("{} {file}", c.name));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "component\ta\t1\tMIT\ntext\t0\t7\tLICENSE\n\
                         component\tb\t2\tGPL-2.0-only\ntext\t0\t7\tlib/LICENSE\ntext\t7\t7\tCOPYING\n";
    const TEXTS: &[u8] = b"body11\nbody22\n";

    #[test]
    fn index_groups_texts_by_component() {
        let c = parse(INDEX);
        assert_eq!(c.len(), 2);
        assert_eq!(
            (c[1].name, c[1].version, c[1].spdx),
            ("b", "2", "GPL-2.0-only")
        );
        assert_eq!(c[1].texts, [(0, 7, "lib/LICENSE"), (7, 7, "COPYING")]);
    }

    #[test]
    fn shared_text_is_printed_once() {
        let c = parse(INDEX);
        let d = document(None, &c.iter().collect::<Vec<_>>(), TEXTS).unwrap();
        assert_eq!(d.matches("body11").count(), 1);
        assert!(d.contains("--- lib/LICENSE: same text as a LICENSE"));
        // Alone, the second component still carries the text itself.
        let d = document(None, &[&c[1]], TEXTS).unwrap();
        assert!(d.contains("body11") && d.contains("body22"));
    }

    #[test]
    fn notice_comes_first() {
        let index = format!("notice\t7\t7\n{INDEX}");
        let c = parse(&index);
        assert_eq!(c.len(), 2);
        let d = document(notice(&index), &c.iter().collect::<Vec<_>>(), TEXTS).unwrap();
        assert!(d.starts_with("body22\n\nThis program contains:"));
        assert!(document(Some((7, 8)), &[], TEXTS).is_err());
        assert_eq!(notice(INDEX), None);
    }

    #[test]
    fn text_out_of_range_is_an_error() {
        let c = parse(INDEX);
        assert!(document(None, &[&c[1]], b"body11\n").is_err());
    }
}

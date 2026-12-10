//! Read a binary's embedded metadata *bundle* — its `unpin/*` ZIP entries
//! (aliases, man pages, README, future kinds; see `docs/embedded-metadata.md`).
//!
//! The builtin doc verbs (`man`, `readme`) read these entries *in-process* via
//! [`read_bundle`] + [`crate::meta`] — locate the binary carrying the package's
//! `unpin/*` entries, parse it once into a [`Meta`], and link the renderer. No
//! fetch, no subprocess.
//!
//! Reading a foreign binary is fine: this is not a security boundary — the alias
//! trust gate lives in the linker (`install/linker.rs`), not here.

use std::fs;
use std::path::{Path, PathBuf};

use crate::ctx::Ctx;
use crate::install;
use crate::meta::{self, Meta};
use crate::platform::Paths;
use crate::sigint;

/// Candidate binaries for `pkg`: the running binary for `unpin` itself, else the
/// installed package's binaries (primary first).
fn locate(paths: &Paths, pkg: &str) -> Result<Vec<PathBuf>, String> {
    if pkg == "unpin" {
        let exe = std::env::current_exe()
            .map_err(|e| format!("bundle: cannot locate own binary: {e}"))?;
        Ok(vec![exe])
    } else {
        install::installed_binaries(paths, pkg).map_err(|e| format!("bundle: {e}"))
    }
}

/// Read the bundle of the first candidate binary that carries one. `Ok(None)` =
/// no candidate has any `unpin/*` entries (not an error). A corrupt/oversized
/// bundle on a candidate is a hard error (propagated from `meta::read`).
///
/// The builtin doc verbs (`render::man` / `render::readme`) read embedded pages
/// through this, in-process.
pub(crate) fn read_bundle(paths: &Paths, pkg: &str) -> Result<Option<Meta>, String> {
    for cand in locate(paths, pkg)? {
        if let Some(m) = meta::read(&cand)? {
            return Ok(Some(m));
        }
    }
    Ok(None)
}

/// What `unpin license` and `unpin source` read: the embedded metadata of a
/// program, and its name.
pub(crate) struct Subject {
    pub meta: Option<Meta>,
    pub name: String,
}

/// The binary at the path `pkg`, an installed package, or, with a version or a
/// target, or when it is not installed, the release's binary, downloaded and
/// checked but not installed.
pub(crate) fn resolve(paths: &Paths, pkg: &str, target: Option<&str>) -> Result<Subject, String> {
    let file = Path::new(pkg);
    if file.is_file() {
        if target.is_some() {
            return Err(format!("`{pkg}` is a file; --target takes a package name"));
        }
        let name = file.file_stem().unwrap_or_default().to_string_lossy();
        return Ok(Subject {
            meta: meta::read(file)?,
            name: name.into_owned(),
        });
    }
    let spec = install::parse_spec(pkg)?;
    let local = target.is_none()
        && spec.version.is_none()
        && (pkg == "unpin" || install::is_installed(paths, pkg)?);
    let meta = if local {
        read_bundle(paths, pkg)?
    } else {
        let ctx = Ctx::new(false, paths.clone());
        let dir = std::env::temp_dir().join(format!("unpin-meta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        sigint::push_cleanup(&dir);
        let meta = install::fetch_binary(&ctx, &spec, target, &dir).and_then(|(bin, tag)| {
            eprintln!("{} {tag}", spec.display());
            meta::read(&bin)
        });
        let _ = fs::remove_dir_all(&dir);
        sigint::pop_cleanup(&dir);
        meta?
    };
    Ok(Subject {
        meta,
        name: spec.name,
    })
}

/// The error for a component `pkg` does not have.
pub(crate) fn no_component<'a>(pkg: &str, c: &str, names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    format!(
        "`{pkg}` has no component named `{c}`\n     available: {}",
        names.join(", ")
    )
}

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
    first_bundle(&locate(paths, pkg)?)
}

fn first_bundle(cands: &[PathBuf]) -> Result<Option<Meta>, String> {
    for cand in cands {
        if let Some(m) = meta::read(cand)? {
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
    /// Read from a release that has a license file, which holds the build
    /// recipe: the release's tag and the file's URL.
    pub recipe: Option<(String, String)>,
}

/// The binary at the path `pkg` (one with a `/`, as `./jq`), an installed
/// package, or, with a version or a target, or when it is not installed, the
/// release's binary, downloaded and checked but not installed.
pub(crate) fn resolve(ctx: &Ctx, pkg: &str, target: Option<&str>) -> Result<Subject, String> {
    let file = Path::new(pkg);
    if pkg.contains(['/', '\\']) && file.is_file() {
        if target.is_some() {
            return Err(format!("`{pkg}` is a file; --target takes a package name"));
        }
        let name = file.file_stem().unwrap_or_default().to_string_lossy();
        return Ok(Subject {
            meta: meta::read(file)?,
            name: name.into_owned(),
            recipe: None,
        });
    }
    let spec = install::parse_spec(pkg)?;
    let local = target.is_none()
        && spec.version.is_none()
        && (pkg == "unpin" || install::is_installed(&ctx.paths, pkg)?);
    if local {
        return Ok(Subject {
            meta: read_bundle(&ctx.paths, pkg)?,
            name: spec.name,
            recipe: None,
        });
    }
    let dir = private_temp_dir()?;
    let read = sigint::guarded(
        &dir,
        || {
            let (bins, release) = install::fetch_binary(ctx, &spec, target, &dir)?;
            eprintln!("{} {}", spec.display(), release.tag_name);
            let notice = release
                .assets
                .iter()
                .find(|a| a.name.ends_with("-licenses.txt"))
                .map(|a| a.browser_download_url.clone());
            Ok((first_bundle(&bins)?, notice.map(|u| (release.tag_name, u))))
        },
        |_| {
            let _ = fs::remove_dir_all(&dir);
        },
    );
    let (meta, recipe) = read?;
    Ok(Subject {
        meta,
        name: spec.name,
        recipe,
    })
}

/// A new directory in the system's temp dir that only this user can enter.
/// Created, never reused: a name someone else made first is skipped.
fn private_temp_dir() -> Result<PathBuf, String> {
    #[cfg(unix)]
    let builder = {
        let mut b = fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b
    };
    // The temp dir is already the user's own.
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut last = None;
    for n in 0..16u32 {
        let dir = std::env::temp_dir().join(format!(
            "unpin-meta-{}-{:x}",
            std::process::id(),
            seed.wrapping_add(n.into())
        ));
        match builder.create(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(format!("{}: {e}", dir.display())),
        }
    }
    Err(format!(
        "cannot create a temporary directory: {}",
        last.map_or_else(String::new, |e| e.to_string())
    ))
}

/// The error for a component `pkg` does not have.
pub(crate) fn no_component<'a>(pkg: &str, c: &str, names: impl Iterator<Item = &'a str>) -> String {
    let names: Vec<&str> = names.collect();
    format!(
        "`{pkg}` has no component named `{c}`\n     available: {}",
        names.join(", ")
    )
}

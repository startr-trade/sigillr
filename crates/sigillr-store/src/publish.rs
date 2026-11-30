//! Publishing: git's dumb-HTTP files of the bare registry, so anyone can `git clone` it.
//!
//! The file served is chosen from parsed, validated path components and never by joining a URL
//! string to a directory: [`Target::parse`] matches each of the six shapes explicitly, and
//! anything else is `None`. `HEAD`, `info/refs` and `objects/info/packs` are generated from the
//! repository's current state on each request, so they are never stale (no `update-server-info`
//! needed between commits); objects and packs are immutable files read from `objects/`.

use std::io;
use std::path::PathBuf;

use crate::{Reader, StoreError};

/// One servable file, parsed from the path below `/registry.git/`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    /// `HEAD`
    Head,
    /// `info/refs`
    InfoRefs,
    /// `objects/info/packs`
    InfoPacks,
    /// `objects/<2hex>/<38hex>`: a loose object, as lowercase hex.
    Loose(String, String),
    /// `objects/pack/pack-<40hex>.pack` (`idx == false`) or `.idx`; the 40 hex digits.
    Pack { hash: String, idx: bool },
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Target {
    /// Parses `rest`, the path below `/registry.git/` without a leading slash. Anything that is
    /// not exactly one of the six shapes is `None`: `..`, `%`, `\`, empty or extra segments,
    /// upper-case hex, `objects/info/alternates`, `config`, and every ref file.
    pub fn parse(rest: &str) -> Option<Target> {
        let parts: Vec<&str> = rest.split('/').collect();
        match parts.as_slice() {
            ["HEAD"] => Some(Target::Head),
            ["info", "refs"] => Some(Target::InfoRefs),
            ["objects", "info", "packs"] => Some(Target::InfoPacks),
            ["objects", "pack", name] => {
                let (stem, idx) = if let Some(s) = name.strip_suffix(".pack") {
                    (s, false)
                } else {
                    (name.strip_suffix(".idx")?, true)
                };
                let hash = stem.strip_prefix("pack-")?;
                is_hex(hash, 40).then(|| Target::Pack {
                    hash: hash.to_owned(),
                    idx,
                })
            }
            ["objects", a, b] if is_hex(a, 2) && is_hex(b, 38) => {
                Some(Target::Loose((*a).to_owned(), (*b).to_owned()))
            }
            _ => None,
        }
    }

    /// Whether the file never changes once it exists (objects and packs).
    pub fn immutable(&self) -> bool {
        matches!(self, Target::Loose(..) | Target::Pack { .. })
    }
}

/// What [`Published::open`] found.
#[derive(Debug)]
pub enum Served {
    /// A small generated file, in memory.
    Bytes(Vec<u8>),
    /// An object or pack file: the open handle and its length. Streamed by the caller.
    File { file: std::fs::File, len: u64 },
}

/// The registry's published files.
#[derive(Clone)]
pub struct Published {
    reader: Reader,
}

impl Published {
    /// Publishes what `reader` reads.
    pub fn new(reader: Reader) -> Published {
        Published { reader }
    }

    /// Opens `target` for serving, or `None` when the file does not exist. Object and pack
    /// files are returned as an open handle and a length, never read here; the three generated
    /// files are small and returned as bytes.
    pub fn open(&self, target: &Target) -> Result<Option<Served>, StoreError> {
        let root = self.reader.path();
        let file: PathBuf = match target {
            Target::Head => return Ok(Some(Served::Bytes(b"ref: refs/heads/main\n".to_vec()))),
            Target::InfoRefs => {
                let head = self.reader.head()?;
                return Ok(Some(Served::Bytes(
                    format!("{head}\trefs/heads/main\n").into_bytes(),
                )));
            }
            Target::InfoPacks => return Ok(Some(Served::Bytes(self.packs()?))),
            Target::Loose(a, b) => root.join("objects").join(a).join(b),
            Target::Pack { hash, idx } => root
                .join("objects")
                .join("pack")
                .join(format!("pack-{hash}.{}", if *idx { "idx" } else { "pack" })),
        };
        let opened = std::fs::File::open(&file).and_then(|f| {
            let m = f.metadata()?;
            Ok((f, m))
        });
        // a pack a merge replaced is still served, from beside the repository's objects, until
        // the packer deletes it after the grace (DEF-026)
        let opened = match (opened, target) {
            (Err(e), Target::Pack { .. }) if e.kind() == io::ErrorKind::NotFound => {
                let aside = root
                    .join(crate::pack::SUPERSEDED_DIR)
                    .join(file.file_name().unwrap_or_default());
                std::fs::File::open(aside).and_then(|f| {
                    let m = f.metadata()?;
                    Ok((f, m))
                })
            }
            (o, _) => o,
        };
        match opened {
            Ok((f, m)) if m.is_file() => Ok(Some(Served::File {
                file: f,
                len: m.len(),
            })),
            Ok(_) => Ok(None),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(StoreError::from(e)),
        }
    }

    /// The whole bytes of `target` (reads a file into memory; for tests and small callers).
    pub fn read(&self, target: &Target) -> Result<Option<Vec<u8>>, StoreError> {
        use std::io::Read;
        match self.open(target)? {
            None => Ok(None),
            Some(Served::Bytes(b)) => Ok(Some(b)),
            Some(Served::File { mut file, .. }) => {
                let mut v = Vec::new();
                file.read_to_end(&mut v)?;
                Ok(Some(v))
            }
        }
    }

    /// `objects/info/packs`: one `P pack-<hash>.pack` line per complete pack (its `.idx` exists
    /// too: a pack is installed data first), sorted, then a blank line.
    fn packs(&self) -> Result<Vec<u8>, StoreError> {
        let dir = self.reader.path().join("objects").join("pack");
        let mut names = Vec::new();
        match std::fs::read_dir(&dir) {
            Ok(rd) => {
                for e in rd {
                    let name = e?.file_name().to_string_lossy().into_owned();
                    if let Some(h) = name
                        .strip_suffix(".pack")
                        .and_then(|s| s.strip_prefix("pack-"))
                        && is_hex(h, 40)
                        && dir.join(format!("pack-{h}.idx")).is_file()
                    {
                        names.push(name);
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(StoreError::from(e)),
        }
        names.sort();
        let mut out = String::new();
        for n in names {
            out.push_str("P ");
            out.push_str(&n);
            out.push('\n');
        }
        out.push('\n');
        Ok(out.into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H40: &str = "0123456789abcdef0123456789abcdef01234567";
    const H38: &str = "23456789abcdef0123456789abcdef01234567";

    #[test]
    fn the_six_shapes_parse() {
        assert_eq!(Target::parse("HEAD"), Some(Target::Head));
        assert_eq!(Target::parse("info/refs"), Some(Target::InfoRefs));
        assert_eq!(Target::parse("objects/info/packs"), Some(Target::InfoPacks));
        assert_eq!(
            Target::parse(&format!("objects/01/{H38}")),
            Some(Target::Loose("01".into(), H38.into()))
        );
        assert_eq!(
            Target::parse(&format!("objects/pack/pack-{H40}.pack")),
            Some(Target::Pack {
                hash: H40.into(),
                idx: false
            })
        );
        assert_eq!(
            Target::parse(&format!("objects/pack/pack-{H40}.idx")),
            Some(Target::Pack {
                hash: H40.into(),
                idx: true
            })
        );
    }

    #[test]
    fn everything_else_is_refused() {
        let upper = H38.to_uppercase();
        let long = format!("{H38}0");
        let cases = [
            "",
            "/",
            "HEAD/",
            "head",
            "config",
            "description",
            "refs/heads/main",
            "refs/heads/main/",
            "packed-refs",
            "sigillr.lock",
            "objects/info/alternates",
            "objects/info/http-alternates",
            "objects/info",
            "objects/info/packs/",
            "info/refs/x",
            "info/exclude",
            "../config",
            "objects/../config",
            "objects/01/../../config",
            "objects/pack/..",
            "objects/pack/pack-x.pack",
            "objects/pack/pack-.pack",
            "objects/pack/../../config",
            "objects/%2e%2e/config",
            "objects/01%2f23456789abcdef0123456789abcdef01234567",
            "objects\\01\\23456789abcdef0123456789abcdef01234567",
            "objects//01/23456789abcdef0123456789abcdef01234567",
            "objects/01/23456789abcdef0123456789abcdef0123456",
            "objects/0/123456789abcdef0123456789abcdef01234567",
            "objects/pack/pack-0123456789abcdef0123456789abcdef0123456.pack",
            "objects/pack/pack-0123456789abcdef0123456789abcdef01234567.pack.sig",
            "objects/pack/pack-0123456789abcdef0123456789abcdef01234567.rev",
            "objects/pack/pack-0123456789abcdef0123456789abcdef01234567",
            "HEAD\0",
        ];
        for c in cases {
            assert_eq!(Target::parse(c), None, "{c:?}");
        }
        assert_eq!(Target::parse(&format!("objects/01/{upper}")), None);
        assert_eq!(Target::parse(&format!("objects/0A/{H38}")), None);
        assert_eq!(Target::parse(&format!("objects/01/{long}")), None);
        assert_eq!(
            Target::parse(&format!("objects/pack/pack-{}.pack", H40.to_uppercase())),
            None
        );
        assert_eq!(Target::parse(&format!("objects/01/{H38}/extra")), None);
        assert_eq!(Target::parse(&format!("x/objects/01/{H38}")), None);
    }

    /// DEF-026 (R-3): after a merge, the pack list names only the merged pack, and the packs it
    /// replaced are still served until a pass after the grace deletes them.
    #[test]
    fn superseded_pack_is_served_during_grace() {
        use std::time::{Duration, SystemTime};

        use crate::PackPolicy;
        use crate::registry::tests::{add, fresh};

        let (_dir, cfg, reg) = fresh();
        drop(reg);
        let mut cfg = cfg;
        cfg.pack = PackPolicy {
            grace: Duration::from_secs(3600),
            merge_min_age: Duration::ZERO,
            ..PackPolicy::default()
        };
        let reg = crate::Registry::open(&cfg).expect("open");
        let pack_dir = cfg.path.join("objects/pack");
        let names = || -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(&pack_dir)
                .expect("pack dir")
                .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".pack"))
                .collect();
            v.sort();
            v
        };
        let first = reg.housekeep().expect("first pass");
        assert_eq!(first.merged, 0, "{first:?}");
        let sources = names();
        assert_eq!(sources.len(), 1);
        add(&reg, "alice-1").expect("alice");
        let second = reg.housekeep().expect("second pass");
        assert_eq!(second.merged, 2, "{second:?}");
        let merged = names();
        assert_eq!(merged.len(), 1);
        let sources: Vec<String> = std::fs::read_dir(cfg.path.join(crate::SUPERSEDED_DIR))
            .expect("superseded dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".pack"))
            .collect();
        assert_eq!(sources.len(), 2);

        let published = Published::new(reg.reader().clone());
        let list = published
            .read(&Target::InfoPacks)
            .expect("list")
            .expect("served");
        assert_eq!(
            String::from_utf8(list).expect("utf-8"),
            format!("P {}\n\n", merged[0])
        );
        let target = |name: &str, idx: bool| {
            let hash = name
                .strip_prefix("pack-")
                .and_then(|n| n.strip_suffix(".pack"))
                .expect("pack name");
            Target::parse(&format!(
                "objects/pack/pack-{hash}.{}",
                if idx { "idx" } else { "pack" }
            ))
            .expect("target")
        };
        for s in &sources {
            for idx in [false, true] {
                assert!(
                    published.open(&target(s, idx)).expect("open").is_some(),
                    "{s} ({idx}) is served during the grace"
                );
            }
        }

        // the grace has passed: the next pass deletes them, and they are no longer served
        let back = SystemTime::now() - Duration::from_secs(2 * 3600);
        for e in std::fs::read_dir(cfg.path.join(crate::SUPERSEDED_DIR)).expect("dir") {
            let f = std::fs::File::options()
                .write(true)
                .open(e.expect("entry").path())
                .expect("open");
            f.set_modified(back).expect("set time");
        }
        let third = reg.housekeep().expect("third pass");
        assert_eq!(third.superseded_deleted, 2, "{third:?}");
        for s in &sources {
            for idx in [false, true] {
                assert!(
                    published.open(&target(s, idx)).expect("open").is_none(),
                    "{s} ({idx}) is gone after the grace"
                );
            }
        }
    }

    #[test]
    fn only_object_files_are_immutable() {
        assert!(!Target::Head.immutable());
        assert!(!Target::InfoRefs.immutable());
        assert!(
            Target::parse(&format!("objects/01/{H38}"))
                .unwrap()
                .immutable()
        );
    }
}

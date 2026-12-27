//! Path lists retain ordering, duplicates and pathname bytes. Only line
//! terminators are stripped; spaces within names are significant.
use std::{
    ffi::OsStr,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};
/// Why one line of a path list was not kept. `Root` is the entry `/`;
/// `NotADirectory` covers a path that does not stat as a directory, whether
/// it is missing or is a file, as in the C parser whose selection this is.
pub enum DropReason {
    Root,
    NotADirectory,
}
pub trait PathStat {
    /// False covers both non-directories and stat failures, as in the C
    /// parser. Implementations should follow symlinks, matching stat.
    fn is_directory(&self, path: &Path) -> bool;
    /// One line was dropped. The default is silence, which is what blank and
    /// comment lines deserve; implementations that can report say so there.
    fn dropped(&self, _path: &Path, _reason: DropReason) {}
}
pub struct FsPathStat;
impl PathStat for FsPathStat {
    fn is_directory(&self, path: &Path) -> bool {
        path.is_dir()
    }
}
/// A `PathStat` that says, through the caller's logger, which entries a path
/// list dropped, in C's wording, so both clients share the expectation.
/// `kind` is "include" or "exclude" for the line's context.
pub struct ReportingStat<L> {
    pub kind: &'static str,
    pub verbose: bool,
    pub logger: L,
}
impl<L: crate::cli::ListLogger> PathStat for ReportingStat<L> {
    fn is_directory(&self, path: &Path) -> bool {
        path.is_dir()
    }
    fn dropped(&self, path: &Path, reason: DropReason) {
        if !self.verbose {
            return;
        }
        let shown = path.display();
        let lines = match reason {
            DropReason::Root =>
                "ClamMisc: when parsing path list ... ignoring path '/' while DDD is enabled ... skipping\n\
                 ClamMisc: use the OnAccessMountPath configuration option to watch '/'"
                    .to_owned(),
            DropReason::NotADirectory => format!(
                "ClamMisc: when parsing {kind} path list ... could not stat '{shown}' ... skipping",
                kind = self.kind
            ),
        };
        self.logger.list_line(&lines);
    }
}
pub fn parse_opt_list(bytes: &[u8]) -> Vec<PathBuf> {
    parse_opt_list_with(bytes, &FsPathStat)
}
/// Empty lines and # or /# comment-ish lines are ignored per the migration
/// contract. No shell expansion, whitespace trimming or canonicalization.
pub fn parse_opt_list_with(bytes: &[u8], stat: &impl PathStat) -> Vec<PathBuf> {
    let mut kept = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b"#") || line.starts_with(b"/#") {
            continue;
        }
        let path = Path::new(OsStr::from_bytes(line));
        if line == b"/" {
            stat.dropped(path, DropReason::Root);
        } else if stat.is_directory(path) {
            kept.push(path.to_path_buf());
        } else {
            stat.dropped(path, DropReason::NotADirectory);
        }
    }
    kept
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Stat;
    impl PathStat for Stat {
        fn is_directory(&self, p: &Path) -> bool {
            ![Path::new("/file"), Path::new("/missing")].contains(&p)
        }
    }
    #[test]
    fn final_line_with_or_without_newline_keeps_last_byte() {
        for b in [b"/alpha\n/beta\n".as_slice(), b"/alpha\n/beta"] {
            assert_eq!(
                parse_opt_list_with(b, &Stat),
                vec![PathBuf::from("/alpha"), PathBuf::from("/beta")]
            );
        }
    }
    #[test]
    fn root_comments_blank_and_non_directories_are_skipped() {
        assert_eq!(
            parse_opt_list_with(
                b"/\n\n# comment\n/# comment-ish\n/file\n/missing\n/ok\n",
                &Stat
            ),
            vec![PathBuf::from("/ok")]
        );
    }
    #[test]
    fn dropped_lines_are_reported_in_file_order_and_kept_unchanged() {
        use super::DropReason;
        use std::cell::RefCell;
        #[derive(Default)]
        struct Recording {
            drops: RefCell<Vec<(PathBuf, &'static str)>>,
        }
        impl PathStat for Recording {
            fn is_directory(&self, p: &Path) -> bool {
                p == Path::new("/ok")
            }
            fn dropped(&self, path: &Path, reason: DropReason) {
                let reason = match reason {
                    DropReason::Root => "root",
                    DropReason::NotADirectory => "not-a-directory",
                };
                self.drops.borrow_mut().push((path.to_path_buf(), reason));
            }
        }
        let recording = Recording::default();
        let kept = parse_opt_list_with(b"/missing\n/\n/file\n/ok\n\n# c\n", &recording);
        assert_eq!(kept, vec![PathBuf::from("/ok")]);
        assert_eq!(
            recording.drops.into_inner(),
            vec![
                (PathBuf::from("/missing"), "not-a-directory"),
                (PathBuf::from("/"), "root"),
                (PathBuf::from("/file"), "not-a-directory"),
            ]
        );
    }
    #[test]
    fn crlf_spaces_duplicates_and_non_utf8_are_preserved() {
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(
            parse_opt_list_with(b"/a b\r\n/a b\n/raw/\xff", &Stat),
            vec![
                PathBuf::from("/a b"),
                PathBuf::from("/a b"),
                PathBuf::from(std::ffi::OsString::from_vec(b"/raw/\xff".to_vec()))
            ]
        );
        assert!(parse_opt_list_with(b"", &Stat).is_empty());
    }
    #[test]
    fn real_stat_accepts_directory_rejects_file_and_missing_path() {
        let root = std::env::temp_dir().join(format!("clamonacc-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                std::fs::remove_dir_all(&self.0).unwrap();
            }
        }
        let _cleanup = Cleanup(root.clone());
        let file = root.join("file");
        std::fs::write(&file, b"test").unwrap();
        let input = format!(
            "{}\n{}\n{}",
            root.display(),
            file.display(),
            root.join("missing").display()
        );
        assert_eq!(parse_opt_list(input.as_bytes()), vec![root]);
    }
}

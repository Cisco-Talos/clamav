use super::*;
use crate::excludes::path::ExcludePatterns;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs, io,
    os::unix::{
        ffi::OsStringExt,
        fs::{symlink, MetadataExt, PermissionsExt},
        process::CommandExt,
    },
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        // A killed run can leave its directory behind, and process numbers are
        // reused: take the next name when one exists.
        let p = loop {
            let p = std::env::temp_dir().join(format!(
                "clamonacc-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::create_dir(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                made => break made.map(|()| p).unwrap(),
            }
        };
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::set_permissions(self.0.join("blocked"), fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn paths(root: &Path, opts: WalkOptions<'_>) -> BTreeSet<PathBuf> {
    walk(root, opts)
        .map(|e| e.unwrap().path().strip_prefix(root).unwrap().to_path_buf())
        .collect()
}
fn expected(names: &[&str]) -> BTreeSet<PathBuf> {
    names.iter().map(PathBuf::from).collect()
}
#[test]
fn empty_directory_yields_root_once() {
    let t = Temp::new();
    let entries = walk(&t.0, WalkOptions::default())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].path(), t.0);
    assert!(entries[0].file_type().is_dir());
    assert_eq!(entries[0].depth(), 0);
}
#[test]
fn physical_walk_yields_links_without_following_targets_or_loops() {
    let t = Temp::new();
    fs::create_dir_all(t.0.join("real/nested")).unwrap();
    fs::write(t.0.join("real/data"), b"scan me").unwrap();
    symlink("real", t.0.join("alias")).unwrap();
    symlink("..", t.0.join("real/loop")).unwrap();
    symlink("missing", t.0.join("dangling")).unwrap();
    let entries = walk(&t.0, WalkOptions::default())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 7);
    for name in ["alias", "real/loop", "dangling"] {
        assert!(entries
            .iter()
            .find(|e| e.path() == t.0.join(name))
            .unwrap()
            .file_type()
            .is_symlink());
    }
    assert!(entries
        .iter()
        .all(|e| !e.path().starts_with(t.0.join("alias/nested"))));
    assert!(entries
        .iter()
        .any(|e| e.path() == t.0.join("real/data") && e.file_type().is_file()));
}
#[test]
fn root_directory_symlink_is_not_followed() {
    let t = Temp::new();
    fs::create_dir_all(t.0.join("target/child")).unwrap();
    symlink("target", t.0.join("root-link")).unwrap();
    let entries = walk(&t.0.join("root-link"), WalkOptions::default())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].file_type().is_symlink());
}
#[test]
fn dangling_root_symlink_is_an_entry_not_a_stat_error() {
    let t = Temp::new();
    symlink("absent", t.0.join("dangling")).unwrap();
    let entries = walk(&t.0.join("dangling"), WalkOptions::default())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert!(entries[0].file_type().is_symlink());
}
#[test]
fn regex_pruning_removes_entire_subtrees_without_removing_siblings() {
    let t = Temp::new();
    for dir in ["cache/123/hidden", "cache/abc/visible", "cache/1234/keep"] {
        fs::create_dir_all(t.0.join(dir)).unwrap();
    }
    let excludes = ExcludePatterns::compile(&[r"/cache/123$".into()]).unwrap();
    let prune = |p: &Path| excludes.is_excluded(p);
    assert_eq!(
        paths(
            &t.0,
            WalkOptions {
                prune: Some(&prune)
            }
        ),
        expected(&[
            "",
            "cache",
            "cache/abc",
            "cache/abc/visible",
            "cache/1234",
            "cache/1234/keep"
        ])
    );
}
#[test]
fn pruning_root_yields_nothing() {
    let t = Temp::new();
    fs::create_dir(t.0.join("child")).unwrap();
    assert!(paths(
        &t.0,
        WalkOptions {
            prune: Some(&|_| true)
        }
    )
    .is_empty());
}
#[test]
fn xdev_yields_proc_mountpoint_but_never_descends() {
    // Real unprivileged mount-boundary proof: all other / children are pruned.
    // Removing XDEV would expose /proc's immediate children and fail this test.
    assert_ne!(
        fs::metadata("/").unwrap().dev(),
        fs::metadata("/proc").unwrap().dev(),
        "this fixture requires procfs on a different device"
    );
    let prune = |p: &Path| {
        p != Path::new("/") && p != Path::new("/proc") && p.parent() != Some(Path::new("/proc"))
    };
    let entries = walk(
        Path::new("/"),
        WalkOptions {
            prune: Some(&prune),
        },
    )
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let names: BTreeSet<_> = entries.iter().map(|e| e.path().to_path_buf()).collect();
    assert_eq!(names, expected(&["/", "/proc"]));
}
#[test]
fn missing_root_surfaces_path_and_io_kind_then_finishes() {
    let t = Temp::new();
    let missing = t.0.join("missing");
    let mut entries = walk(&missing, WalkOptions::default());
    match entries
        .next()
        .expect("error item")
        .expect_err("missing root")
    {
        ClamonaccError::Io { context, source } => {
            assert!(context.contains(&missing.display().to_string()));
            assert_eq!(source.kind(), io::ErrorKind::NotFound);
        }
        e => panic!("unexpected error: {e}"),
    }
    assert!(entries.next().is_none());
}
#[test]
fn deep_nesting_preserves_every_directory() {
    let t = Temp::new();
    let mut leaf = t.0.clone();
    for _ in 0..80 {
        leaf.push("d");
        fs::create_dir(&leaf).unwrap();
    }
    let entries = walk(&t.0, WalkOptions::default())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(entries.len(), 81);
    assert_eq!(entries.last().unwrap().depth(), 80);
    assert_eq!(entries.last().unwrap().path(), leaf);
    assert!(entries.iter().all(|e| e.file_type().is_dir()));
}
#[test]
fn non_utf8_filenames_are_preserved() {
    let t = Temp::new();
    let name = OsString::from_vec(b"raw-\xff".to_vec());
    fs::write(t.0.join(&name), b"data").unwrap();
    assert_eq!(
        paths(&t.0, WalkOptions::default()),
        [PathBuf::new(), PathBuf::from(name)].into_iter().collect()
    );
}
fn assert_unreadable(root: &Path) {
    let entries: Vec<_> = walk(root, WalkOptions::default()).collect();
    assert!(
        entries
            .iter()
            .any(|e| matches!(e, Ok(d) if d.path() == root.join("visible"))),
        "must continue through accessible siblings: {entries:?}"
    );
    let errors: Vec<_> = entries.iter().filter_map(|e| e.as_ref().err()).collect();
    assert_eq!(errors.len(), 1, "{entries:?}");
    match errors[0] {
        ClamonaccError::Io { context, source } => {
            assert_eq!(
                context,
                &format!(
                    "traversing {:?} at depth 1 (root {root:?})",
                    root.join("blocked")
                )
            );
            // The I/O error itself: a caller tells one directory's loss from
            // a real failure by its errno.
            assert_eq!(source.raw_os_error(), Some(libc::EACCES));
        }
        e => panic!("unexpected error: {e}"),
    }
    assert!(!entries
        .iter()
        .any(|e| matches!(e, Ok(d) if d.path() == root.join("blocked/secret"))));
}
#[test]
fn unreadable_directory_surfaces_error_and_continues() {
    const CHILD: &str = "CLAMONACC_U05_UNREADABLE_ROOT";
    if let Some(root) = std::env::var_os(CHILD) {
        assert_unreadable(Path::new(&root));
        return;
    }
    let t = Temp::new();
    fs::create_dir(t.0.join("blocked")).unwrap();
    fs::write(t.0.join("blocked/secret"), b"hidden").unwrap();
    fs::write(t.0.join("visible"), b"visible").unwrap();
    fs::set_permissions(t.0.join("blocked"), fs::Permissions::from_mode(0o0)).unwrap();
    if fs::read_dir(t.0.join("blocked")).is_ok() {
        // Root bypasses mode bits. Exercise the same test under an unprivileged
        // UID using the standard library's safe child-process boundary.
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "traversal::tests::unreadable_directory_surfaces_error_and_continues",
                "--nocapture",
            ])
            .env(CHILD, &t.0)
            .uid(65534)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "child failed: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        assert_unreadable(&t.0);
    }
}

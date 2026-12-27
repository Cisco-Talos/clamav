//! Single-owner, fixed-capacity directory tree.
//!
//! Path keys are absolute lexical paths without `..`; no filesystem access or
//! canonicalization occurs here. The traversal module supplies a complete directory-only traversal.
//! Rust owns nodes and child names, so the C bucket/list use-after-free has no
//! equivalent. Dropping the tree frees all nodes without walking raw pointers.
use crate::error::ClamonaccError;
use rustc_hash::FxHashMap;
use std::{
    ffi::{OsStr, OsString},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirNode {
    pub children: Vec<OsString>,
    pub watched: bool,
    /// Content and directory marks, retained independently after errors.
    pub marked: [bool; 2],
}

/// The owning DDD task is the only writer. The requested entry limit is exact,
/// even when the underlying hash table rounds its allocation up.
pub struct DddTree {
    map: FxHashMap<PathBuf, DirNode>,
    limit: usize,
}

impl DddTree {
    /// Reserve the complete watch budget before admitting any watches. The CLI
    /// must propagate allocation failure rather than invoking the OOM handler.
    pub fn try_with_capacity(n: usize) -> Result<Self, ClamonaccError> {
        let mut map = FxHashMap::default();
        map.try_reserve(n).map_err(|source| ClamonaccError::Io {
            context: format!("reserving DDD tree for {n} watches"),
            source: std::io::Error::other(source),
        })?;
        Ok(Self { map, limit: n })
    }

    /// Low-level node insertion/replacement. Child edges are supplied by the
    /// caller; use add_hierarchy for complete, linked subtrees. Replacing a key
    /// at the limit is permitted and returns its previous node.
    pub fn insert(
        &mut self,
        path: PathBuf,
        node: DirNode,
    ) -> Result<Option<DirNode>, ClamonaccError> {
        validate_path(&path)?;
        for name in &node.children {
            validate_name(name)?;
        }
        if !self.map.contains_key(&path) && self.map.len() >= self.limit {
            return Err(self.capacity_error(&path));
        }
        Ok(self.map.insert(path, node))
    }

    /// Remove a single node and detach its parent edge. Descendants are retained;
    /// the watch-removal consumer must use rm_hierarchy to obtain every path.
    pub fn remove(&mut self, path: &Path) -> Option<DirNode> {
        let node = self.map.remove(path)?;
        if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
            if let Some(node) = self.map.get_mut(parent) {
                node.children.retain(|child| child != name);
            }
        }
        Some(node)
    }

    pub fn get(&self, path: &Path) -> Option<&DirNode> {
        self.map.get(path)
    }

    /// Update mark bookkeeping without exposing mutable child edges.
    /// Returns false when the node does not exist.
    pub fn set_watched(&mut self, path: &Path, watched: bool) -> bool {
        if let Some(node) = self.map.get_mut(path) {
            node.watched = watched;
            node.marked = [watched; 2];
            return true;
        }
        false
    }

    /// Record a child basename, creating an unwatched parent on demand. Does not
    /// insert the child node itself. Repeated create events do not duplicate edges.
    pub fn add_child(&mut self, parent: &Path, name: &OsStr) -> Result<(), ClamonaccError> {
        validate_path(parent)?;
        validate_name(name)?;
        if !self.map.contains_key(parent) {
            self.insert(parent.to_path_buf(), DirNode::default())?;
        }
        if let Some(node) = self.map.get_mut(parent) {
            if !node.children.iter().any(|child| child == name) {
                node.children.push(name.to_os_string());
            }
        }
        Ok(())
    }

    /// Exact OsStr equality intentionally fixes the C strncmp prefix bug.
    /// Missing parents or names are idempotent no-ops, reported as false.
    pub fn rm_child(&mut self, parent: &Path, name: &OsStr) -> Result<bool, ClamonaccError> {
        validate_path(parent)?;
        validate_name(name)?;
        if let Some(node) = self.map.get_mut(parent) {
            let before = node.children.len();
            node.children.retain(|child| child != name);
            return Ok(before != node.children.len());
        }
        Ok(false)
    }

    /// Merge a complete directory traversal rooted at root. The root is implicit,
    /// duplicates and arbitrary traversal order are accepted. Every descendant's
    /// parent must be present in the traversal or already stored. No filesystem
    /// walk is performed: symlink/XDEV/pruning and walk errors belong to the traversal and the watch task.
    /// Validation and capacity checks precede all mutation; failures are atomic.
    /// Existing marks and edges are preserved, including on overlapping sweeps.
    pub fn add_hierarchy(
        &mut self,
        root: &Path,
        traversal: &[PathBuf],
    ) -> Result<(), ClamonaccError> {
        validate_path(root)?;
        let mut paths = Vec::with_capacity(traversal.len() + 1);
        paths.push(root.to_path_buf());
        for path in traversal {
            validate_path(path)?;
            if !path.starts_with(root) {
                return Err(tree_error(
                    path,
                    format!("directory lies outside hierarchy {}", root.display()),
                ));
            }
            paths.push(path.clone());
        }
        paths.sort();
        paths.dedup();
        for path in &paths {
            if path != root {
                if let Some(parent) = path.parent() {
                    if !self.map.contains_key(parent)
                        && paths.binary_search_by(|p| p.as_path().cmp(parent)).is_err()
                    {
                        return Err(tree_error(
                            path,
                            format!("traversal missing parent {}", parent.display()),
                        ));
                    }
                }
            }
        }
        let additional = paths
            .iter()
            .filter(|path| !self.map.contains_key(*path))
            .count();
        if additional > self.limit - self.map.len() {
            return Err(self.capacity_error(root));
        }
        // reserve(limit) at construction guarantees room for all admitted keys;
        // never reserve/grow the live map during event processing.
        for path in &paths {
            self.map.entry(path.clone()).or_default();
        }
        for path in &paths {
            if let (Some(parent), Some(name)) = (path.parent(), path.file_name()) {
                if let Some(node) = self.map.get_mut(parent) {
                    if !node.children.iter().any(|child| child == name) {
                        node.children.push(name.to_os_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// Remove the reachable subtree in deterministic child-first order, returning
    /// each existing path exactly once for fanotify REMOVE marks. A stack avoids
    /// C's recursive depth limit. Missing child nodes (edge-only records) are OK.
    pub fn rm_hierarchy(&mut self, root: &Path) -> Vec<PathBuf> {
        let mut removed = Vec::new();
        let mut stack = vec![(root.to_path_buf(), false)];
        while let Some((path, expanded)) = stack.pop() {
            if expanded {
                if self.remove(&path).is_some() {
                    removed.push(path);
                }
            } else if let Some(node) = self.map.get(&path) {
                stack.push((path.clone(), true));
                for child in node.children.iter().rev() {
                    stack.push((path.join(child), false));
                }
            }
        }
        removed
    }

    fn capacity_error(&self, path: &Path) -> ClamonaccError {
        tree_error(
            path,
            format!(
                "fixed DDD capacity {} exceeded; increase the preallocated directory limit",
                self.limit
            ),
        )
    }
}

fn tree_error(path: &Path, reason: String) -> ClamonaccError {
    ClamonaccError::Config {
        option: "DDD tree".into(),
        value: path.as_os_str().to_string_lossy().into_owned(),
        reason,
    }
}

fn validate_path(path: &Path) -> Result<(), ClamonaccError> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(tree_error(
            path,
            "expected an absolute directory path without '..'".into(),
        ));
    }
    Ok(())
}

fn validate_name(name: &OsStr) -> Result<(), ClamonaccError> {
    let path = Path::new(name);
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::Normal(part)) if part == name)
        || parts.next().is_some()
    {
        return Err(tree_error(
            path,
            "child name must be one normal path component".into(),
        ));
    }
    Ok(())
}

/// Panicking convenience for tests; production must propagate allocation
/// failure via `try_with_capacity` instead of invoking the OOM handler.
#[cfg(test)]
impl DddTree {
    pub fn with_capacity(n: usize) -> Self {
        Self::try_with_capacity(n).expect("DDD tree capacity reservation")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn paths(values: &[&str]) -> Vec<PathBuf> {
        values.iter().map(PathBuf::from).collect()
    }

    #[test]
    fn insert_get_remove_preserves_node_and_watch_state() {
        let mut tree = DddTree::with_capacity(2);
        let node = DirNode {
            children: vec!["child".into()],
            watched: true,
            marked: [true; 2],
        };
        assert_eq!(tree.insert("/a".into(), node.clone()).unwrap(), None);
        assert_eq!(tree.get(Path::new("/a")), Some(&node));
        assert!(tree.set_watched(Path::new("/a"), false));
        assert!(!tree.set_watched(Path::new("/missing"), true));
        assert!(!tree.remove(Path::new("/a")).unwrap().watched);
        assert!(tree.get(Path::new("/a")).is_none());
        assert_eq!(tree.remove(Path::new("/a")), None);
    }

    #[test]
    fn add_child_creates_parent_and_deduplicates_names() {
        let mut tree = DddTree::with_capacity(1);
        tree.add_child(Path::new("/parent"), OsStr::new("a"))
            .unwrap();
        tree.add_child(Path::new("/parent"), OsStr::new("a"))
            .unwrap();
        tree.add_child(Path::new("/parent"), OsStr::new("ab"))
            .unwrap();
        assert_eq!(
            tree.get(Path::new("/parent")).unwrap(),
            &DirNode {
                children: vec!["a".into(), "ab".into()],
                watched: false,
                marked: [false; 2],
            }
        );
    }

    #[test]
    fn rm_child_matches_exact_name_not_prefix() {
        let mut tree = DddTree::with_capacity(1);
        // Put ab first: the C strncmp bug removes it when asked for a.
        tree.add_child(Path::new("/"), OsStr::new("ab")).unwrap();
        tree.add_child(Path::new("/"), OsStr::new("a")).unwrap();
        assert!(tree.rm_child(Path::new("/"), OsStr::new("a")).unwrap());
        assert_eq!(
            tree.get(Path::new("/")).unwrap().children,
            vec![OsString::from("ab")]
        );
        assert!(!tree.rm_child(Path::new("/"), OsStr::new("a")).unwrap());
        assert!(!tree
            .rm_child(Path::new("/missing"), OsStr::new("a"))
            .unwrap());
    }

    #[test]
    fn add_hierarchy_builds_edges_and_removal_returns_only_subtree_postorder() {
        let mut tree = DddTree::with_capacity(8);
        tree.insert("/".into(), DirNode::default()).unwrap();
        // Traversal need not arrive in parent-first order.
        tree.add_hierarchy(Path::new("/a"), &paths(&["/a/b/c", "/a", "/a/b", "/a/d"]))
            .unwrap();
        tree.add_hierarchy(Path::new("/ab"), &paths(&["/ab", "/ab/x"]))
            .unwrap();
        assert_eq!(
            tree.get(Path::new("/a")).unwrap().children,
            vec![OsString::from("b"), "d".into()]
        );
        let removed = tree.rm_hierarchy(Path::new("/a"));
        assert_eq!(removed, paths(&["/a/b/c", "/a/b", "/a/d", "/a"]));
        for path in removed {
            assert!(tree.get(&path).is_none());
        }
        assert!(tree.get(Path::new("/ab/x")).is_some());
        assert_eq!(
            tree.get(Path::new("/")).unwrap().children,
            vec![OsString::from("ab")]
        );
        assert!(tree.rm_hierarchy(Path::new("/a")).is_empty());
    }

    #[test]
    fn overlapping_hierarchy_preserves_marks_and_existing_edges() {
        let mut tree = DddTree::with_capacity(4);
        tree.add_hierarchy(Path::new("/a"), &paths(&["/a", "/a/old"]))
            .unwrap();
        assert!(tree.set_watched(Path::new("/a"), true));
        tree.add_hierarchy(Path::new("/a"), &paths(&["/a/new", "/a/new", "/a"]))
            .unwrap();
        assert!(tree.get(Path::new("/a")).unwrap().watched);
        assert_eq!(
            tree.get(Path::new("/a")).unwrap().children,
            vec![OsString::from("old"), "new".into()]
        );
        assert_eq!(
            tree.rm_hierarchy(Path::new("/a")),
            paths(&["/a/old", "/a/new", "/a"])
        );
    }

    #[test]
    fn exact_capacity_rejects_new_keys_but_allows_replace_and_reuse_without_rehash() {
        let mut tree = DddTree::with_capacity(2);
        let reserved = tree.map.capacity();
        tree.insert("/a".into(), DirNode::default()).unwrap();
        tree.insert("/b".into(), DirNode::default()).unwrap();
        let err = tree
            .insert("/c".into(), DirNode::default())
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("capacity") && err.contains('2') && err.contains("/c"),
            "{err}"
        );
        assert!(tree.get(Path::new("/c")).is_none());
        assert!(tree
            .insert(
                "/a".into(),
                DirNode {
                    watched: true,
                    ..DirNode::default()
                }
            )
            .unwrap()
            .is_some());
        tree.remove(Path::new("/b"));
        tree.insert("/c".into(), DirNode::default()).unwrap();
        assert_eq!(tree.map.capacity(), reserved);
        let mut zero = DddTree::with_capacity(0);
        assert!(zero.add_child(Path::new("/a"), OsStr::new("b")).is_err());
        assert!(zero.get(Path::new("/a")).is_none());
    }

    #[test]
    fn capacity_failure_in_hierarchy_is_atomic() {
        let mut tree = DddTree::with_capacity(2);
        tree.insert(
            "/".into(),
            DirNode {
                watched: true,
                ..DirNode::default()
            },
        )
        .unwrap();
        let err = tree
            .add_hierarchy(Path::new("/a"), &paths(&["/a", "/a/b"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("capacity"), "{err}");
        assert_eq!(tree.map.len(), 1);
        assert!(tree.get(Path::new("/")).unwrap().children.is_empty());
        assert!(tree.get(Path::new("/")).unwrap().watched);
    }

    #[test]
    fn invalid_child_names_and_paths_cannot_escape_subtree() {
        let mut tree = DddTree::with_capacity(16);
        for name in ["", ".", "..", "a/b", "/absolute", "a/"] {
            assert!(
                tree.add_child(Path::new("/a"), OsStr::new(name)).is_err(),
                "{name:?}"
            );
        }
        for path in ["", "relative", "/a/../b"] {
            assert!(
                tree.insert(path.into(), DirNode::default()).is_err(),
                "{path:?}"
            );
        }
        assert!(tree
            .insert(
                "/a".into(),
                DirNode {
                    children: vec!["../escape".into()],
                    watched: false,
                    marked: [false; 2],
                }
            )
            .is_err());
        assert!(tree.map.is_empty());
        assert!(tree
            .add_hierarchy(Path::new("/a"), &paths(&["/ab"]))
            .is_err());
        assert!(tree
            .add_hierarchy(Path::new("/a"), &paths(&["/a/missing/child"]))
            .is_err());
        assert!(tree.map.is_empty());
    }

    #[test]
    fn root_empty_and_deep_hierarchies_remove_without_recursion() {
        let mut tree = DddTree::with_capacity(2050);
        tree.add_hierarchy(Path::new("/"), &[]).unwrap();
        let mut traversal = vec![];
        let mut path = PathBuf::from("/");
        for _ in 0..2048 {
            path.push("d");
            traversal.push(path.clone());
        }
        tree.add_hierarchy(Path::new("/"), &traversal).unwrap();
        let removed = tree.rm_hierarchy(Path::new("/"));
        assert_eq!(removed.len(), 2049);
        assert_eq!(removed.first(), Some(&path));
        assert_eq!(removed.last(), Some(&PathBuf::from("/")));
        assert!(tree.map.is_empty());
    }

    #[test]
    fn raw_remove_detaches_exact_edge_without_removing_children() {
        let mut tree = DddTree::with_capacity(4);
        tree.add_hierarchy(Path::new("/"), &paths(&["/a", "/ab", "/a/b"]))
            .unwrap();
        assert!(tree.remove(Path::new("/a")).is_some());
        assert_eq!(
            tree.get(Path::new("/")).unwrap().children,
            vec![OsString::from("ab")]
        );
        assert!(tree.get(Path::new("/a/b")).is_some());
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_directory_names_are_preserved() {
        use std::os::unix::ffi::OsStringExt;
        let name = OsString::from_vec(vec![b'x', 0xff]);
        let path = Path::new("/a").join(&name);
        let mut tree = DddTree::with_capacity(2);
        tree.add_hierarchy(Path::new("/a"), std::slice::from_ref(&path))
            .unwrap();
        assert_eq!(tree.get(Path::new("/a")).unwrap().children, vec![name]);
        assert_eq!(tree.rm_hierarchy(Path::new("/a")), vec![path, "/a".into()]);
    }
}

/// Single-owner watch maintenance and bounded event admission.
pub mod task;

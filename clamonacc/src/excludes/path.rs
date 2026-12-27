use crate::error::ClamonaccError;
use regex::bytes::{Regex, RegexBuilder};
use std::{os::unix::ffi::OsStrExt, path::Path};
/// Compile once at configuration time; callers prune matching subtrees.
/// Byte regexes preserve Linux pathnames without lossy UTF-8 conversion.
/// Syntax is the approved Rust regex syntax; unsupported POSIX extensions
/// are reported as configuration errors rather than ignored.
pub struct ExcludePatterns {
    patterns: Vec<Regex>,
}
impl ExcludePatterns {
    pub fn compile(patterns: &[String]) -> Result<Self, ClamonaccError> {
        let patterns = patterns
            .iter()
            .map(|pattern| {
                RegexBuilder::new(pattern)
                    .unicode(false)
                    .build()
                    .map_err(|error| ClamonaccError::Config {
                        option: "OnAccessExcludePath".into(),
                        value: pattern.clone(),
                        reason: error.to_string(),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { patterns })
    }
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.is_match(path.as_os_str().as_bytes()))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn regex_is_not_literal_prefix() {
        let p = ExcludePatterns::compile(&[r"/cache/[0-9]+$".into()]).unwrap();
        assert!(p.is_excluded(Path::new("/srv/cache/123")));
        assert!(!p.is_excluded(Path::new("/srv/cache/abc")));
        assert!(!p.is_excluded(Path::new("/srv/cache/123/child")));
    }
    #[test]
    fn anchored_and_multiple_patterns() {
        let p = ExcludePatterns::compile(&[r"^/private(/|$)".into(), r"\.tmp$".into()]).unwrap();
        for s in ["/private", "/private/a", "/a.tmp"] {
            assert!(p.is_excluded(Path::new(s)));
        }
        for s in ["/privateer", "/srv/private", "/a.tmp/file"] {
            assert!(!p.is_excluded(Path::new(s)));
        }
    }
    #[test]
    fn empty_set_matches_nothing() {
        assert!(!ExcludePatterns::compile(&[])
            .unwrap()
            .is_excluded(Path::new("/a")));
    }
    #[test]
    fn invalid_regex_names_option_value_and_reason() {
        match ExcludePatterns::compile(&["[".into()]) {
            Err(ClamonaccError::Config {
                option,
                value,
                reason,
            }) => {
                assert_eq!(option, "OnAccessExcludePath");
                assert_eq!(value, "[");
                assert!(reason.contains("unclosed"));
            }
            _ => panic!("expected contextual Config error"),
        }
    }
    #[test]
    fn non_utf8_paths_match_without_lossy_replacement() {
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let p = ExcludePatterns::compile(&[r"^/raw/\xFF$".into()]).unwrap();
        assert!(p.is_excluded(Path::new(OsStr::from_bytes(b"/raw/\xff"))));
        assert!(!p.is_excluded(Path::new("/raw/�")));
    }
}

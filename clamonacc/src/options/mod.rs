//! clamonacc.conf, clamd.conf and command-line contract. Arguments exclude argv[0].
//!
//! clamonacc owns clamonacc.conf and reads it strictly. clamd.conf belongs to
//! clamd: clamonacc takes five settings from it and tolerates every other line.
use crate::error::{ClamonaccError, ConfigFile};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    time::Duration,
};

/// The lexical failure reported by optparser before typed option conversion.
pub(crate) const CONFIG_ARGUMENT_FORMAT: &str = "Incorrect argument format";
/// A name clamonacc does not read, in either file.
pub(crate) const UNKNOWN_OPTION: &str = "Unknown option";
/// An `OnAccess*` name that is not one of the fourteen clamonacc knows. It is
/// fatal in either file: a typo in policy must not disable protection.
pub(crate) const UNKNOWN_ONACCESS: &str = "unknown OnAccess option";
/// Why `OnAccessCurlTimeout 0` is refused: the setting is the deadline of
/// every exchange with clamd, and no deadline at all would fail each one.
pub(crate) const ZERO_CURL_TIMEOUT: &str =
    "must be a positive number of milliseconds: it is the deadline of every connect, send and receive with clamd";

/// The shared option table (`common/optparser.c`), read at compile time so
/// clamonacc's keys can be checked against the rows that carry its tool mask.
pub(crate) const OPTION_TABLE: &str = include_str!("../../../common/optparser.c");

/// The fourteen `OnAccess*` names, as spelled in the option table: keys of
/// clamonacc.conf and, for as long as a line is left there, a deprecated
/// fallback from clamd.conf.
pub(crate) const ONACCESS_KEYS: [&str; 14] = [
    "OnAccessCurlTimeout",
    "OnAccessDenyOnError",
    "OnAccessDisableDDD",
    "OnAccessExcludePath",
    "OnAccessExcludeRootUID",
    "OnAccessExcludeUID",
    "OnAccessExcludeUname",
    "OnAccessExtraScanning",
    "OnAccessIncludePath",
    "OnAccessMaxFileSize",
    "OnAccessMaxThreads",
    "OnAccessMountPath",
    "OnAccessPrevention",
    "OnAccessRetryAttempts",
];
/// clamd's settings that clamonacc reads from the clamd.conf named by
/// `ClamdConfig`, and refuses in its own file.
pub(crate) const CLAMD_SETTINGS: [&str; 5] = [
    "LocalSocket",
    "StreamMaxLength",
    "TCPSocket",
    "TCPAddr",
    "TemporaryDirectory",
];
const fn clamonacc_keys() -> [&'static str; 16] {
    let mut keys = [""; 16];
    keys[0] = "ClamdConfig";
    keys[1] = "LogFile";
    let mut i = 0;
    while i < ONACCESS_KEYS.len() {
        keys[i + 2] = ONACCESS_KEYS[i];
        i += 1;
    }
    keys
}
/// Everything clamonacc reads from clamonacc.conf. No key is renamed, and no
/// key is read from both files.
pub(crate) const CLAMONACC_KEYS: [&str; 16] = clamonacc_keys();

/// clamonacc's own file and the clamd.conf it reads clamd's settings from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfigFiles<'a> {
    pub clamonacc: &'a str,
    pub clamd: &'a str,
}

/// An `OnAccess*` key that clamonacc found in clamd.conf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeprecatedKey {
    pub key: String,
    /// 1-based line of the key's first occurrence in clamd.conf.
    pub line: usize,
    /// clamonacc.conf sets the same key, so the line was ignored.
    pub overridden: bool,
}

/// What clamonacc found in clamd.conf while reading it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Fallback {
    /// Each `OnAccess*` key taken from, or ignored in, clamd.conf: once per
    /// key, in file order.
    pub deprecated: Vec<DeprecatedKey>,
    /// `OnAccessExtraScanning` is present in either file.
    pub extra_scanning: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ping {
    pub attempts: u64,
    pub interval: Duration,
}
impl Ping {
    /// client.c validates interval before attempts, using cli_strntoul rather
    /// than the shared option parser's numeric grammar. Empty fields are zero;
    /// overflow saturates, and an in-range negative number wraps unsigned.
    pub fn parse(value: &str) -> Result<Self, ClamonaccError> {
        fn unsigned(value: &str) -> Option<u64> {
            if value.is_empty() {
                return Some(0);
            }
            let trimmed = value.trim_start_matches([' ', '\t', '\n', '\r', '\u{b}', '\u{c}']);
            let (negative, digits) = match trimmed.as_bytes().first() {
                Some(b'-') => (true, &trimmed[1..]),
                Some(b'+') => (false, &trimmed[1..]),
                _ => (false, trimmed),
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let number = digits.bytes().try_fold(0u64, |acc, digit| {
                acc.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
            });
            Some(match number {
                None => u64::MAX,
                Some(n) if negative => n.wrapping_neg(),
                Some(n) => n,
            })
        }
        let (attempts, interval) = value.split_once(':').unwrap_or((value, "1"));
        let interval = unsigned(interval)
            .ok_or_else(|| invalid("ping", value, "interval_str would go past end of buffer"))?;
        let attempts = unsigned(attempts)
            .ok_or_else(|| invalid("ping", value, "attempt_str would go past end of buffer"))?;
        Ok(Self {
            attempts,
            interval: Duration::from_secs(interval),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub prevention: bool,
    pub include_paths: Vec<PathBuf>,
    /// OnAccessCurlTimeout in milliseconds: the deadline of every exchange
    /// with clamd, the scan pool's and the CLI's alike. One deadline covers a
    /// whole exchange, connect and session PING included where one is made.
    pub curl_timeout: Duration,
    pub mount_paths: Vec<PathBuf>,
    pub exclude_unames: Vec<String>,
    pub exclude_uids: Vec<u32>,
    pub exclude_root_uid: bool,
    pub retry_attempts: u32,
    pub max_threads: usize,
    pub max_file_size: u64,
    pub exclude_paths: Vec<String>,
    pub disable_ddd: bool,
    pub deny_on_error: bool,
    pub local_socket: Option<PathBuf>,
    /// Shared config grammar accepts a number; endpoint selection validates its
    /// range only when TCP would be selected. LocalSocket takes precedence.
    pub tcp_socket: Option<u32>,
    pub tcp_addrs: Vec<String>,
    pub temporary_directory: Option<PathBuf>,
    pub stream_max_length: u64,
    pub foreground: bool,
    pub config_path: Option<PathBuf>,
    pub log: Option<PathBuf>,
    pub move_to: Option<PathBuf>,
    pub copy_to: Option<PathBuf>,
    pub remove: bool,
    pub version: bool,
    pub help: bool,
    pub ping: Option<Ping>,
    /// Retain C's string option, including invalid text. Startup validates it
    /// only after the discovery ping; `ping` supplies typed valid parameters.
    pub ping_argument: Option<String>,
    pub wait: bool,
    pub infected: bool,
    pub stream: bool,
    pub fdpass: bool,
    pub multiscan: bool,
    pub allmatch: bool,
    pub watch_list: Option<PathBuf>,
    pub exclude_list: Option<PathBuf>,
    pub verbose: bool,
    pub quiet: bool,
    pub stdout: bool,
    /// Retained CLI compatibility; signature loading belongs to clamd.
    pub fips_limits: bool,
}
impl Default for Options {
    fn default() -> Self {
        Self {
            prevention: false,
            include_paths: Vec::new(),
            curl_timeout: Duration::from_millis(5000),
            mount_paths: Vec::new(),
            exclude_unames: Vec::new(),
            exclude_uids: Vec::new(),
            exclude_root_uid: false,
            retry_attempts: 0,
            max_threads: 5,
            max_file_size: 5242880,
            exclude_paths: Vec::new(),
            disable_ddd: false,
            deny_on_error: false,
            local_socket: None,
            tcp_socket: None,
            tcp_addrs: Vec::new(),
            temporary_directory: None,
            stream_max_length: 104857600,
            foreground: false,
            config_path: None,
            log: None,
            move_to: None,
            copy_to: None,
            remove: false,
            version: false,
            help: false,
            ping: None,
            ping_argument: None,
            wait: false,
            infected: false,
            stream: false,
            fdpass: false,
            multiscan: false,
            allmatch: false,
            watch_list: None,
            exclude_list: None,
            verbose: false,
            quiet: false,
            stdout: false,
            fips_limits: false,
        }
    }
}

impl Options {
    /// Whether an infected file is to be moved, copied or removed.
    pub fn has_action(&self) -> bool {
        self.move_to.is_some() || self.copy_to.is_some() || self.remove
    }

    pub fn ping_requested(&self) -> bool {
        self.ping.is_some() || self.ping_argument.is_some()
    }

    /// Parse clamonacc.conf, then apply scanner CLI overrides. No I/O; no
    /// clamd.conf is read, so none of clamd's five settings can be set here.
    pub fn parse(clamonacc: &str, args: &[String]) -> Result<Self, ClamonaccError> {
        Self::parse_files(
            ConfigFiles {
                clamonacc,
                clamd: "",
            },
            args,
        )
        .map(|(options, _)| options)
    }

    /// Parse clamonacc.conf and clamd.conf, then apply scanner CLI overrides.
    /// No I/O. Returns the options and the deprecated lines that were read.
    pub fn parse_files(
        files: ConfigFiles<'_>,
        args: &[String],
    ) -> Result<(Self, Fallback), ClamonaccError> {
        let (options, fallback) =
            ClamonaccConf::parse(files.clamonacc)?.with_clamd(files.clamd, args)?;
        if options.max_threads == 0 {
            return Err(invalid(
                "OnAccessMaxThreads",
                "0",
                "worker count must be positive",
            ));
        }
        Ok((options, fallback))
    }

    fn apply_config(&mut self, name: &str, value: &str) -> Result<(), ClamonaccError> {
        match name {
            "OnAccessPrevention" => self.prevention = boolean(name, value)?,
            "OnAccessIncludePath" => self.include_paths.push(value.into()),
            // Not a setting: new directories and files renamed into the tree
            // are always scanned on arrival. The line is
            // still accepted (clamd shares this file) and checked for format only.
            "OnAccessExtraScanning" => {
                boolean(name, value)?;
            }
            "OnAccessCurlTimeout" => {
                let millis = number::<u64>(name, value)?;
                // Refused here, where the line is read, so that it carries the
                // file and its line, and binds every reader of the setting.
                if millis == 0 {
                    return Err(invalid(name, value, ZERO_CURL_TIMEOUT));
                }
                self.curl_timeout = Duration::from_millis(millis);
            }
            "OnAccessMountPath" => self.mount_paths.push(value.into()),
            "OnAccessExcludeUname" => self.exclude_unames.push(value.into()),
            "OnAccessExcludeUID" => self.exclude_uids.push(number(name, value)?),
            "OnAccessExcludeRootUID" => self.exclude_root_uid = boolean(name, value)?,
            "OnAccessRetryAttempts" => self.retry_attempts = number(name, value)?,
            "OnAccessMaxThreads" => {
                self.max_threads = number(name, value)?;
            }
            "OnAccessMaxFileSize" => self.max_file_size = size(name, value)?,
            "OnAccessExcludePath" => self.exclude_paths.push(value.into()),
            "OnAccessDisableDDD" => self.disable_ddd = boolean(name, value)?,
            "OnAccessDenyOnError" => self.deny_on_error = boolean(name, value)?,
            "LocalSocket" => self.local_socket = Some(value.into()),
            "TCPSocket" => self.tcp_socket = Some(number(name, value)?),
            "TCPAddr" => self.tcp_addrs.push(value.into()),
            "TemporaryDirectory" => self.temporary_directory = Some(value.into()),
            "StreamMaxLength" => self.stream_max_length = size(name, value)?,
            "LogFile" => self.log = Some(value.into()),
            // ClamdConfig is consumed by ClamonaccConf, never applied here.
            _ => return Err(invalid(name, value, UNKNOWN_OPTION)),
        }
        Ok(())
    }

    fn apply_cli(&mut self, name: &str, value: &str) -> Result<(), ClamonaccError> {
        match name {
            "foreground" => self.foreground = boolean(name, value)?,
            "config-file" => self.config_path = Some(value.into()),
            "log" => self.log = Some(value.into()),
            "move" => self.move_to = Some(value.into()),
            "copy" => self.copy_to = Some(value.into()),
            "watch-list" => self.watch_list = Some(value.into()),
            "exclude-list" => self.exclude_list = Some(value.into()),
            "remove" => self.remove = boolean(name, value)?,
            "version" => self.version = boolean(name, value)?,
            "help" => self.help = boolean(name, value)?,
            "wait" => self.wait = boolean(name, value)?,
            "infected" => self.infected = boolean(name, value)?,
            "stream" => self.stream = boolean(name, value)?,
            "fdpass" => self.fdpass = boolean(name, value)?,
            "multiscan" => self.multiscan = boolean(name, value)?,
            "allmatch" => self.allmatch = boolean(name, value)?,
            "verbose" => self.verbose = boolean(name, value)?,
            "quiet" => self.quiet = boolean(name, value)?,
            "stdout" => self.stdout = boolean(name, value)?,
            "fips-limits" => self.fips_limits = boolean(name, value)?,
            "ping" => {
                self.ping_argument = Some(value.to_owned());
                self.ping = Ping::parse(value).ok();
            }
            _ => return Err(invalid(name, value, "unknown CLI option")),
        }
        Ok(())
    }
}

fn invalid(option: &str, value: &str, reason: &str) -> ClamonaccError {
    ClamonaccError::Config {
        option: option.into(),
        value: value.into(),
        reason: reason.into(),
    }
}

fn boolean(name: &str, value: &str) -> Result<bool, ClamonaccError> {
    match value.to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Ok(true),
        "no" | "false" | "0" => Ok(false),
        _ => Err(invalid(name, value, "expected yes/no, true/false or 1/0")),
    }
}

fn number<T: std::str::FromStr>(name: &str, value: &str) -> Result<T, ClamonaccError> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(name, value, "expected an unsigned decimal integer"));
    }
    value
        .parse()
        .map_err(|_| invalid(name, value, "integer out of range"))
}

fn size(name: &str, value: &str) -> Result<u64, ClamonaccError> {
    let (digits, factor) = match value.as_bytes().last() {
        Some(b'k' | b'K') => (&value[..value.len() - 1], 1024),
        Some(b'm' | b'M') => (&value[..value.len() - 1], 1024 * 1024),
        Some(b'g' | b'G') => (&value[..value.len() - 1], 1024 * 1024 * 1024),
        _ => (value, 1),
    };
    let n: u64 = number(name, digits)?;
    let n = n
        .checked_mul(factor)
        .filter(|n| *n <= i64::MAX as u64)
        .ok_or_else(|| invalid(name, value, "size exceeds signed 64-bit limit"))?;
    // C CLOPT_TYPE_SIZE maps zero to the maximum representable limit.
    Ok(if n == 0 { i64::MAX as u64 } else { n })
}

fn config_value(name: &str, raw: &str) -> Result<String, ClamonaccError> {
    let raw = raw
        .trim_start_matches([' ', '\t'])
        .trim_end_matches([' ', '\t', '\n']);
    let value = if let Some(rest) = raw.strip_prefix('"') {
        let end = rest
            .find('"')
            .ok_or_else(|| invalid(name, raw, "missing closing quote"))?;
        let tail = rest[end + 1..].trim_matches([' ', '\t', '\r']);
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(invalid(name, raw, "unexpected text after closing quote"));
        }
        &rest[..end]
    } else {
        raw
    };
    // The legacy parser strips inline comments for all types, including strings.
    let value = value
        .split_once('#')
        .map_or(value, |(v, _)| v.trim_end_matches([' ', '\t']));
    if value.is_empty() {
        return Err(invalid(name, raw, "missing non-empty argument"));
    }
    // C applies the option table's anchored format regex before conversion.
    // Do not let Rust whitespace normalization accept CR in scalar arguments.
    let decimal = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let valid = match name {
        "OnAccessPrevention"
        | "OnAccessExtraScanning"
        | "OnAccessExcludeRootUID"
        | "OnAccessDisableDDD"
        | "OnAccessDenyOnError" => boolean(name, value).is_ok(),
        "OnAccessCurlTimeout"
        | "OnAccessExcludeUID"
        | "OnAccessRetryAttempts"
        | "OnAccessMaxThreads"
        | "TCPSocket" => decimal(value),
        "OnAccessMaxFileSize" | "StreamMaxLength" => {
            let digits = value
                .strip_suffix(['k', 'K', 'm', 'M', 'g', 'G'])
                .unwrap_or(value);
            decimal(digits)
        }
        _ => true,
    };
    if !valid {
        return Err(invalid(name, value, CONFIG_ARGUMENT_FORMAT));
    }
    Ok(value.into())
}

fn is_multiple(name: &str) -> bool {
    matches!(
        name,
        "OnAccessIncludePath"
            | "OnAccessMountPath"
            | "OnAccessExcludePath"
            | "OnAccessExcludeUID"
            | "OnAccessExcludeUname"
            | "TCPAddr"
    )
}

fn cli_kind(name: &str) -> Result<bool, ClamonaccError> {
    match name {
        "config-file" | "log" | "move" | "copy" | "watch-list" | "exclude-list" | "ping" => {
            Ok(true)
        }
        "foreground" | "remove" | "version" | "help" | "wait" | "infected" | "stream"
        | "fdpass" | "multiscan" | "allmatch" | "verbose" | "quiet" | "stdout" | "fips-limits" => {
            Ok(false)
        }
        _ => Err(invalid(name, "", "unknown CLI option")),
    }
}
fn short_name(c: char) -> Result<&'static str, ClamonaccError> {
    match c {
        'F' => Ok("foreground"),
        'c' => Ok("config-file"),
        'l' => Ok("log"),
        'W' => Ok("watch-list"),
        'e' => Ok("exclude-list"),
        'V' => Ok("version"),
        'h' => Ok("help"),
        'p' => Ok("ping"),
        'w' => Ok("wait"),
        'i' => Ok("infected"),
        'm' => Ok("multiscan"),
        'z' => Ok("allmatch"),
        'v' => Ok("verbose"),
        _ => Err(invalid(&format!("-{c}"), "", "unknown CLI option")),
    }
}

fn cli_pairs(args: &[String]) -> Result<Vec<(String, String)>, ClamonaccError> {
    let mut pairs = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let token = &args[i];
        if token == "--" {
            if i + 1 != args.len() {
                return Err(invalid(
                    "arguments",
                    &args[i + 1],
                    "unexpected positional argument",
                ));
            }
            break;
        }
        if let Some(long) = token.strip_prefix("--") {
            let (name, inline) = long
                .split_once('=')
                .map_or((long, None), |(n, v)| (n, Some(v)));
            let takes_value = cli_kind(name)?;
            let value = cli_value(name, takes_value, inline, args, &mut i)?;
            pairs.push((name.into(), value));
        } else if let Some(short) = token.strip_prefix('-').filter(|s| !s.is_empty()) {
            for (offset, c) in short.char_indices() {
                let name = short_name(c)?;
                let takes_value = cli_kind(name)?;
                let rest = &short[offset + c.len_utf8()..];
                let inline = if takes_value && !rest.is_empty() {
                    Some(rest)
                } else {
                    None
                };
                let value = cli_value(name, takes_value, inline, args, &mut i)?;
                pairs.push((name.into(), value));
                if takes_value {
                    break;
                }
            }
        } else {
            return Err(invalid(
                "arguments",
                token,
                "unexpected positional argument",
            ));
        }
        i += 1;
    }
    Ok(pairs)
}

fn cli_value(
    name: &str,
    takes_value: bool,
    inline: Option<&str>,
    args: &[String],
    i: &mut usize,
) -> Result<String, ClamonaccError> {
    let value = if let Some(value) = inline {
        value
    } else if !takes_value {
        "yes"
    } else if let Some(next) = args.get(*i + 1).filter(|s| !s.starts_with('-')) {
        *i += 1;
        next
    } else if name == "ping" {
        "31:1"
    } else {
        return Err(invalid(name, "", "missing argument"));
    };
    if value.is_empty() {
        return Err(invalid(name, value, "missing non-empty argument"));
    }
    Ok(value.into())
}

/// clamonacc.conf, parsed strictly. clamd.conf is read through it: the file's
/// `ClamdConfig` line names the one to read, so it has to be parsed first.
#[derive(Debug)]
pub struct ClamonaccConf<'a> {
    /// clamonacc.conf applied; clamd.conf and the command line are still to come.
    options: Options,
    /// The `OnAccess*` keys clamonacc.conf sets. clamd.conf lines for them are ignored.
    set: Vec<&'a str>,
    clamd_config: Option<String>,
    extra_scanning: bool,
}
impl<'a> ClamonaccConf<'a> {
    /// Every line has to be a key clamonacc reads: `ClamdConfig`, `LogFile` or
    /// one of the fourteen `OnAccess*` names. clamd's own settings are refused
    /// here, because a `LocalSocket` in this file would look authoritative and
    /// be ignored.
    pub fn parse(text: &'a str) -> Result<Self, ClamonaccError> {
        let mut options = Options::default();
        let mut set = Vec::new();
        let mut seen = HashSet::new();
        let mut clamd_config = None;
        let mut extra_scanning = false;
        for (line, (name, raw)) in lines(text) {
            if name == "Example" {
                return Err(at(
                    ConfigFile::Clamonacc,
                    line,
                    invalid(name, raw, "edit the example config before use"),
                ));
            }
            if !is_clamonacc_option(name) {
                let reason = if name.starts_with("OnAccess") {
                    UNKNOWN_ONACCESS
                } else {
                    UNKNOWN_OPTION
                };
                return Err(at(ConfigFile::Clamonacc, line, invalid(name, raw, reason)));
            }
            let value = config_value(name, raw).map_err(|e| at(ConfigFile::Clamonacc, line, e))?;
            if !is_multiple(name) && !seen.insert(name) {
                continue;
            }
            if name == "ClamdConfig" {
                clamd_config = Some(value);
            } else if name == "OnAccessExtraScanning" {
                extra_scanning = true;
            } else {
                options
                    .apply_config(name, &value)
                    .map_err(|e| at(ConfigFile::Clamonacc, line, e))?;
                if is_onaccess_option(name) {
                    set.push(name);
                }
            }
        }
        Ok(Self {
            options,
            set,
            clamd_config,
            extra_scanning,
        })
    }

    /// The clamd.conf this file names, used as written; `default` when it
    /// names none.
    pub fn clamd_config(&self, default: &Path) -> PathBuf {
        self.clamd_config
            .as_deref()
            .map_or_else(|| default.to_path_buf(), PathBuf::from)
    }

    /// Read clamd.conf and apply the command line. clamd.conf is not owned by
    /// clamonacc, so it is read tolerantly: the five shared settings and the
    /// `OnAccess*` fallback are taken and every other line is skipped without
    /// being validated. clamd reports typos in its own file, and clamonacc must
    /// not refuse to start because clamd learned a key it has never heard of.
    pub fn with_clamd(
        self,
        clamd: &str,
        args: &[String],
    ) -> Result<(Options, Fallback), ClamonaccError> {
        let Self {
            mut options,
            set,
            clamd_config: _,
            extra_scanning,
        } = self;
        let mut fallback = Fallback {
            deprecated: Vec::new(),
            extra_scanning,
        };
        let mut seen = HashSet::new();
        for (line, (name, raw)) in lines(clamd) {
            let onaccess = is_onaccess_option(name);
            if !onaccess && !is_clamd_setting(name) {
                if name.starts_with("OnAccess") {
                    return Err(at(
                        ConfigFile::Clamd,
                        line,
                        invalid(name, raw, UNKNOWN_ONACCESS),
                    ));
                }
                continue;
            }
            if name == "OnAccessExtraScanning" {
                config_value(name, raw).map_err(|e| at(ConfigFile::Clamd, line, e))?;
                fallback.extra_scanning = true;
                continue;
            }
            if onaccess {
                let overridden = set.contains(&name);
                if !fallback.deprecated.iter().any(|key| key.key == name) {
                    fallback.deprecated.push(DeprecatedKey {
                        key: name.into(),
                        line,
                        overridden,
                    });
                }
                // A key clamonacc.conf sets is taken from clamonacc.conf alone.
                // The lists are not merged either: that would keep excluding
                // accounts the administrator removed when they wrote the file.
                if overridden {
                    continue;
                }
            }
            let value = config_value(name, raw).map_err(|e| at(ConfigFile::Clamd, line, e))?;
            if !is_multiple(name) && !seen.insert(name) {
                continue;
            }
            options
                .apply_config(name, &value)
                .map_err(|e| at(ConfigFile::Clamd, line, e))?;
        }
        // The command line keeps its own rule: the first occurrence wins.
        let mut cli_seen = HashSet::new();
        for (name, value) in cli_pairs(args)? {
            if cli_seen.insert(name.clone()) {
                options.apply_cli(&name, &value)?;
            }
        }
        Ok((options, fallback))
    }
}

/// Which of the two files the one named with `-c` is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigFlagFile {
    /// clamonacc's own file, read strictly.
    Clamonacc,
    /// clamd's own file, with the line and name of its first socket statement.
    Clamd { line: usize, name: &'static str },
}

/// Whether the file `-c` names is clamonacc's or clamd's.
///
/// clamonacc.conf has no socket setting of its own, so a file that states
/// clamd's socket is not one. Unless it also names a clamd.conf with
/// `ClamdConfig`, it is what every clamonacc before the split was pointed at:
/// clamd's own file, which still carries the socket and the `OnAccess*` lines.
pub fn config_flag_file(text: &str) -> ConfigFlagFile {
    let mut names_clamd_conf = false;
    let mut socket = None;
    for (line, (name, _)) in lines(text) {
        if name == "ClamdConfig" {
            names_clamd_conf = true;
        } else if let Some(setting) = socket_setting(name) {
            socket = socket.or(Some((line, setting)));
        }
    }
    match socket {
        Some((line, name)) if !names_clamd_conf => ConfigFlagFile::Clamd { line, name },
        _ => ConfigFlagFile::Clamonacc,
    }
}

/// The 1-based line of the `Example` directive, if the file has one.
pub fn example_line(text: &str) -> Option<usize> {
    lines(text).find_map(|(line, (name, _))| (name == "Example").then_some(line))
}

fn socket_setting(name: &str) -> Option<&'static str> {
    match name {
        "LocalSocket" => Some("LocalSocket"),
        "TCPSocket" => Some("TCPSocket"),
        "TCPAddr" => Some("TCPAddr"),
        _ => None,
    }
}

/// The directive lines of a configuration file: 1-based line number, the name
/// and the raw argument. optparser.c reads with fgets and trims only SP/TAB/LF.
/// In particular, a CR in an unquoted CRLF argument remains part of that argument.
fn lines(text: &str) -> impl Iterator<Item = (usize, (&str, &str))> {
    text.split_inclusive('\n')
        .enumerate()
        .filter_map(|(index, line)| {
            let line = line
                .trim_start_matches([' ', '\t'])
                .trim_end_matches([' ', '\t', '\n']);
            if line.is_empty() || line.starts_with('#') {
                return None;
            }
            Some((
                index + 1,
                line.split_once([' ', '\t']).unwrap_or((line, "")),
            ))
        })
}

fn at(file: ConfigFile, line: usize, source: ClamonaccError) -> ClamonaccError {
    ClamonaccError::ConfigLine {
        file,
        line,
        source: Box::new(source),
    }
}

fn is_onaccess_option(name: &str) -> bool {
    ONACCESS_KEYS.contains(&name)
}
fn is_clamd_setting(name: &str) -> bool {
    CLAMD_SETTINGS.contains(&name)
}
fn is_clamonacc_option(name: &str) -> bool {
    CLAMONACC_KEYS.contains(&name)
}

/// Whether a `{"Name", ...}` row of the option table lists `tool` among its
/// owners. Owners are matched as whole words: OPT_CLAMD is not OPT_CLAMDSCAN.
pub(crate) fn carries(row: &str, tool: &str) -> bool {
    row.split(|c: char| c != '_' && !c.is_ascii_alphanumeric())
        .any(|word| word == tool)
}

/// Whether the option table has a row that names the directive `name` for `tool`.
pub(crate) fn table_owns(name: &str, tool: &str) -> bool {
    let prefix = format!("{{\"{name}\",");
    OPTION_TABLE
        .lines()
        .any(|row| row.trim_start().starts_with(&prefix) && carries(row, tool))
}

#[cfg(test)]
mod tests;

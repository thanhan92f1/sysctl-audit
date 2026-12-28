//! Where values come from: the running kernel (/proc/sys) or sysctl
//! configuration files (sysctl.conf, sysctl.d).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

/// Read one key from a /proc/sys tree. `Ok(None)` when the key does not exist
/// on this kernel.
pub fn read_proc(root: &Path, key: &str) -> io::Result<Option<String>> {
    let rel: PathBuf = key.split('.').collect();
    match std::fs::read_to_string(root.join(rel)) {
        Ok(v) => Ok(Some(v.trim_end_matches('\n').to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Where a configured value was set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    pub file: String,
    pub line: usize,
}

/// A configured value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub value: String,
    pub origin: Origin,
}

/// Settings parsed from configuration files, in application order.
#[derive(Debug, Default)]
pub struct Config {
    /// Exact keys, last assignment wins.
    exact: BTreeMap<String, Setting>,
    /// Glob keys (systemd-sysctl supports `*` segments), in order.
    globs: Vec<(String, Setting)>,
    /// Problems found while parsing (file:line: message).
    pub warnings: Vec<String>,
}

/// Normalise a key: systemd and procps accept "/" as separator too.
pub fn normalise_key(key: &str) -> String {
    let key = key.trim();
    if key.contains('/') && !key.contains('.') {
        key.trim_matches('/').replace('/', ".")
    } else {
        key.to_string()
    }
}

impl Config {
    /// Parse one file's contents and apply it on top of what is known.
    pub fn apply(&mut self, file: &str, text: &str) {
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                self.warnings
                    .push(format!("{file}:{}: expected key = value", i + 1));
                continue;
            };
            // a leading '-' means "ignore failures" for systemd-sysctl
            let key = normalise_key(k.trim().trim_start_matches('-'));
            if key.is_empty() {
                self.warnings.push(format!("{file}:{}: empty key", i + 1));
                continue;
            }
            let setting = Setting {
                value: v.trim().to_string(),
                origin: Origin {
                    file: file.to_string(),
                    line: i + 1,
                },
            };
            if key.contains('*') {
                self.globs.push((key, setting));
            } else {
                self.exact.insert(key, setting);
            }
        }
    }

    /// Effective setting for a key: explicit assignments win over globs
    /// (as in systemd-sysctl), otherwise the last matching glob.
    pub fn get(&self, key: &str) -> Option<&Setting> {
        self.exact.get(key).or_else(|| {
            self.globs
                .iter()
                .rev()
                .find(|(g, _)| glob_match(g, key))
                .map(|(_, s)| s)
        })
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.globs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Match a dotted key against a pattern where `*` matches within one
/// segment.
pub fn glob_match(pattern: &str, key: &str) -> bool {
    let ps: Vec<&str> = pattern.split('.').collect();
    let ks: Vec<&str> = key.split('.').collect();
    ps.len() == ks.len() && ps.iter().zip(&ks).all(|(p, k)| segment_match(p, k))
}

fn segment_match(p: &str, k: &str) -> bool {
    match p.split_once('*') {
        None => p == k,
        Some((pre, rest)) => {
            if !k.starts_with(pre) {
                return false;
            }
            let tail = &k[pre.len()..];
            (0..=tail.len()).any(|i| tail.is_char_boundary(i) && segment_match(rest, &tail[i..]))
        }
    }
}

/// Expand files and directories the way systemd-sysctl orders sysctl.d:
/// files from all directories are sorted by file name and a file name seen
/// in an earlier directory masks later ones. Plain files are applied in the
/// order given, after the directory contents.
pub fn collect_files(paths: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let mut by_name: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut plain = Vec::new();
    for p in paths {
        if p.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(p)?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|e| e.is_file() && e.extension().is_some_and(|x| x == "conf"))
                .collect();
            entries.sort();
            for e in entries {
                let name = e.file_name().unwrap().to_string_lossy().into_owned();
                by_name.entry(name).or_insert(e);
            }
        } else {
            plain.push(p.clone());
        }
    }
    let mut out: Vec<PathBuf> = by_name.into_values().collect();
    out.extend(plain);
    Ok(out)
}

/// Default configuration locations below `root` (normally "/").
pub fn default_locations(root: &Path) -> Vec<PathBuf> {
    [
        "etc/sysctl.d",
        "run/sysctl.d",
        "usr/local/lib/sysctl.d",
        "usr/lib/sysctl.d",
        "lib/sysctl.d",
    ]
    .iter()
    .map(|d| root.join(d))
    .filter(|d| d.is_dir())
    .chain(Some(root.join("etc/sysctl.conf")).filter(|f| f.is_file()))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob_match(
            "net.ipv4.conf.*.rp_filter",
            "net.ipv4.conf.all.rp_filter"
        ));
        assert!(glob_match(
            "net.ipv4.conf.eth*.rp_filter",
            "net.ipv4.conf.eth0.rp_filter"
        ));
        assert!(!glob_match(
            "net.ipv4.conf.eth*.rp_filter",
            "net.ipv4.conf.lo.rp_filter"
        ));
        assert!(!glob_match(
            "net.ipv4.conf.*",
            "net.ipv4.conf.all.rp_filter"
        ));
        assert!(glob_match("kernel.*_restrict", "kernel.kptr_restrict"));
    }

    #[test]
    fn keys() {
        assert_eq!(
            normalise_key("kernel/kptr_restrict"),
            "kernel.kptr_restrict"
        );
        assert_eq!(
            normalise_key(" kernel.kptr_restrict "),
            "kernel.kptr_restrict"
        );
    }

    #[test]
    fn later_assignments_win() {
        let mut c = Config::default();
        c.apply("a.conf", "x.y = 1\n# c\n\nx.y=2\nbroken\n=3\n");
        assert_eq!(c.get("x.y").unwrap().value, "2");
        assert_eq!(c.get("x.y").unwrap().origin.line, 4);
        assert_eq!(c.warnings.len(), 2);
        assert_eq!(c.len(), 1);
        assert!(!c.is_empty());
    }
}

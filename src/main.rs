//! Read-only audit of a trusted SHA256SUMS manifest and a flat case directory.
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, env, fs, io, path::Path, process::ExitCode};
fn regular(path: &Path) -> io::Result<fs::File> {
    if !path.symlink_metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Expected a regular file",
        ));
    }
    fs::File::open(path)
}
fn manifest(text: &str) -> Result<BTreeMap<&str, &str>, String> {
    let mut files = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let bad = || format!("Invalid manifest entry at line {}", i + 1);
        let (digest, name) = line.split_once("  ").ok_or_else(bad)?;
        if digest.len() != 64
            || !digest.bytes().all(|b| b.is_ascii_hexdigit())
            || !name.ends_with(".csv")
            || name.contains(['/', '\\', ':'])
            || name.chars().any(char::is_control)
            || files.insert(name, digest).is_some()
        {
            return Err(bad());
        }
    }
    if files.is_empty() {
        return Err("Empty manifest".into());
    }
    Ok(files)
}
fn audit(root: &Path) -> Result<bool, Box<dyn std::error::Error>> {
    let data = io::read_to_string(regular(&root.join("SHA256SUMS"))?.take(1048577))?;
    if data.len() > 1048576 {
        return Err("Manifest exceeds 1 MiB".into());
    }
    let files = manifest(&data)?;
    let mut valid = true;
    for (name, expected) in &files {
        let mut input = regular(&root.join(name))?;
        let mut sha = Sha256::new();
        let bytes = io::copy(&mut input, &mut sha)?;
        let matches = format!("{:x}", sha.finalize()).eq_ignore_ascii_case(expected);
        println!(
            "{}\t{bytes}\t{name:?}",
            if matches { "OK" } else { "MISMATCH" }
        );
        valid &= matches;
    }
    for entry in fs::read_dir(root)? {
        let file = entry?.file_name();
        let name = file.to_str().ok_or("Non-UTF-8 filename")?;
        if name.to_ascii_lowercase().ends_with(".csv") && !files.contains_key(name) {
            println!("UNLISTED\t-\t{name:?}");
            valid = false;
        }
    }
    Ok(valid)
}
use std::io::Read;
fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() > 1 {
        eprintln!("Usage: case-audit [FOLDER]");
        return ExitCode::from(2);
    }
    let path = args.first().map(Path::new).unwrap_or(Path::new("case-01"));
    match audit(path) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(3),
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sample() {
        assert!(audit(Path::new("case-01")).unwrap())
    }
    #[test]
    fn reject_paths_and_duplicates() {
        let digest = "a".repeat(64);
        for name in ["../a.csv", "a/b.csv", "a\\b.csv", "C:file.csv", "name.txt"] {
            assert!(manifest(&format!("{digest}  {name}")).is_err())
        }
        let line = format!("{digest}  a.csv\n");
        assert!(manifest(&line.repeat(2)).is_err())
    }
    #[test]
    fn bad_hash() {
        assert!(manifest("xyz  a.csv").is_err());
        assert!(manifest("").is_err())
    }
    #[test]
    fn manifest_edge_cases() {
        let lower = "a".repeat(64);
        let upper = "A".repeat(64);
        assert!(manifest(&format!("{upper}  a.csv\r\n")).is_ok());
        assert!(manifest(&format!("{lower}  a.csv\n\n")).is_err());
        assert!(manifest(&format!("{}  a.csv", "a".repeat(63))).is_err());
        assert!(manifest(&format!("{}  a.csv", "a".repeat(65))).is_err());
        assert!(manifest(&format!("{}  a.csv", "g".repeat(64))).is_err());
        assert!(manifest(&format!("{lower} a.csv")).is_err());
        assert!(manifest(&format!("{lower}  a\t.csv")).is_err());
        assert!(manifest(&format!("{lower}  A.CSV")).is_err());
    }
    #[test]
    fn audit_detects_mismatch_unlisted_and_missing() {
        let base = env::temp_dir().join(format!("case_audit_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let data = b"time,action,item\n";
        let digest = format!("{:x}", Sha256::digest(data));
        fs::write(base.join("a.csv"), data).unwrap();
        fs::write(base.join("SHA256SUMS"), format!("{digest}  a.csv\n")).unwrap();
        fs::write(base.join("notes.txt"), b"ignored").unwrap();
        assert!(audit(&base).unwrap());

        fs::write(base.join("extra.CSV"), b"unlisted").unwrap();
        assert!(!audit(&base).unwrap());
        fs::remove_file(base.join("extra.CSV")).unwrap();

        fs::write(base.join("a.csv"), b"tampered").unwrap();
        assert!(!audit(&base).unwrap());

        fs::remove_file(base.join("a.csv")).unwrap();
        assert!(audit(&base).is_err());
        let _ = fs::remove_dir_all(&base);
    }
}

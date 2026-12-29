use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use unicode_normalization::UnicodeNormalization;
pub type Result<T> = std::result::Result<T, String>;
const MAX_PLAN: u64 = 32 * 1024 * 1024;
const MAX_ENTRIES: usize = 10000;
fn err(p: &Path, e: io::Error) -> String {
    format!("{}: {e}", p.display())
}
fn hex(d: impl AsRef<[u8]>) -> String {
    let bytes = d.as_ref();
    let mut s = String::with_capacity(bytes.len() * 2);
    const HEX: &[u8] = b"0123456789abcdef";
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 15) as usize] as char);
    }
    s
}
fn hash(d: &[u8]) -> String {
    hex(Sha256::digest(d))
}
fn meta(p: &Path) -> Result<fs::Metadata> {
    fs::symlink_metadata(p).map_err(|e| err(p, e))
}
fn exists(p: &Path) -> Result<bool> {
    match fs::symlink_metadata(p) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(err(p, e)),
    }
}
fn safe_dir(p: &Path) -> Result<()> {
    let m = meta(p)?;
    if !m.is_dir() || m.file_type().is_symlink() || reparse(&m) {
        return Err(format!("not an ordinary directory: {}", p.display()));
    }
    Ok(())
}
#[cfg(windows)]
fn reparse(m: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & 0x400 != 0
}
#[cfg(not(windows))]
fn reparse(_: &fs::Metadata) -> bool {
    false
}
pub fn key(s: &str) -> String {
    s.nfc()
        .flat_map(char::to_lowercase)
        .collect::<String>()
        .nfc()
        .collect()
}
pub fn valid_name(s: &str) -> Result<()> {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.ends_with(' ')
        || s.ends_with('.')
        || key(s).starts_with(".metka-")
        || key(s) == ".metka.lock"
        || s.len() > 255
        || s.encode_utf16().count() > 255
        || s.chars().any(|c| {
            c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return Err(format!("invalid or reserved component: {s:?}"));
    }
    let stem = s
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || ((stem.starts_with("COM") || stem.starts_with("LPT"))
        && stem[3..].chars().count() == 1
        && stem[3..]
            .chars()
            .all(|c| matches!(c, '1'..='9' | '¹' | '²' | '³')))
    {
        return Err(format!("reserved Windows name: {s:?}"));
    }
    Ok(())
}
#[cfg(unix)]
fn identity(_f: &File, m: &fs::Metadata) -> Result<String> {
    use std::os::unix::fs::MetadataExt;
    if m.nlink() != 1 {
        return Err("hard-linked files are not allowed".into());
    }
    Ok(format!("{}:{}", m.dev(), m.ino()))
}
#[cfg(windows)]
fn identity(f: &File, _m: &fs::Metadata) -> Result<String> {
    use std::os::windows::io::AsRawHandle;
    #[repr(C)]
    struct Info {
        attributes: u32,
        create: [u32; 2],
        access: [u32; 2],
        write: [u32; 2],
        volume: u32,
        size_hi: u32,
        size_lo: u32,
        links: u32,
        index_hi: u32,
        index_lo: u32,
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFileInformationByHandle(h: *mut std::ffi::c_void, i: *mut Info) -> i32;
    }
    let mut i = std::mem::MaybeUninit::<Info>::zeroed();
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), i.as_mut_ptr()) };
    if ok == 0 {
        return Err(format!("file identity: {}", io::Error::last_os_error()));
    }
    let i = unsafe { i.assume_init() };
    if i.links != 1 {
        return Err("hard-linked files are not allowed".into());
    }
    Ok(format!("{}:{}:{}", i.volume, i.index_hi, i.index_lo))
}
#[cfg(not(any(unix, windows)))]
fn identity(_: &File, _: &fs::Metadata) -> Result<String> {
    Err("unsupported identity API".into())
}
fn mtime(m: &fs::Metadata) -> Result<String> {
    let t = m.modified().map_err(|e| e.to_string())?;
    Ok(match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_nanos().to_string(),
        Err(e) => format!("-{}", e.duration().as_nanos()),
    })
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Fingerprint {
    pub size: u64,
    pub sha256: String,
    pub modified_ns: String,
    pub identity: String,
}
fn open_regular(p: &Path) -> Result<File> {
    let m = meta(p)?;
    if !m.is_file() || m.file_type().is_symlink() || reparse(&m) {
        return Err(format!("not an ordinary file: {}", p.display()));
    }
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(0x20000);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x00200000);
    }
    o.open(p).map_err(|e| err(p, e))
}
pub fn fingerprint(p: &Path) -> Result<Fingerprint> {
    let mut f = open_regular(p)?;
    let a = f.metadata().map_err(|e| err(p, e))?;
    if !a.is_file() || reparse(&a) {
        return Err(format!("not a regular file: {}", p.display()));
    }
    let id = identity(&f, &a)?;
    let t = mtime(&a)?;
    let mut h = Sha256::new();
    let mut b = [0u8; 65536];
    let mut len = 0u64;
    loop {
        let n = f.read(&mut b).map_err(|e| err(p, e))?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
        len = len.checked_add(n as u64).ok_or("size overflow")?
    }
    let end = f.metadata().map_err(|e| err(p, e))?;
    if len != a.len() || end.len() != a.len() || mtime(&end)? != t || identity(&f, &end)? != id {
        return Err(format!("file changed while hashing: {}", p.display()));
    }
    Ok(Fingerprint {
        size: len,
        sha256: hex(h.finalize()),
        modified_ns: t,
        identity: id,
    })
}
fn verify(p: &Path, want: &Fingerprint) -> Result<()> {
    let got = fingerprint(p)?;
    if &got != want {
        return Err(format!(
            "file changed or identity mismatch: {}",
            p.display()
        ));
    }
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub from: String,
    pub to: String,
    pub fingerprint: Fingerprint,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Body {
    pub schema: u32,
    pub root: PathBuf,
    pub nonce: String,
    pub entries: Vec<Entry>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub body: Body,
    pub sha256: String,
}
fn digest(b: &Body) -> Result<String> {
    Ok(hash(&serde_json::to_vec(b).map_err(|e| e.to_string())?))
}
fn new_nonce() -> Result<String> {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    Ok(format!("{n:x}-{:x}", std::process::id()))
}
fn root_canonical(root: &Path) -> Result<PathBuf> {
    let r = fs::canonicalize(root).map_err(|e| err(root, e))?;
    safe_dir(&r)?;
    if r.to_str().is_none_or(|x| x.chars().any(|c| c.is_control())) {
        return Err("invalid or non-UTF8 root path".into());
    }
    Ok(r)
}
fn validate_plan(p: &Plan) -> Result<()> {
    let b = &p.body;
    if b.schema != 1
        || b.entries.is_empty()
        || b.entries.len() > MAX_ENTRIES
        || b.nonce.is_empty()
        || b.nonce.len() > 64
        || !b.nonce.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
    {
        return Err("unsupported or invalid plan".into());
    }
    if digest(b)? != p.sha256 {
        return Err("plan checksum mismatch".into());
    }
    if root_canonical(&b.root)? != b.root {
        return Err("plan root changed".into());
    }
    let mut from = BTreeSet::new();
    let mut to = BTreeSet::new();
    for e in &b.entries {
        valid_name(&e.from)?;
        valid_name(&e.to)?;
        if e.from == e.to || !from.insert(key(&e.from)) || !to.insert(key(&e.to)) {
            return Err("duplicate/no-op source or target".into());
        }
        if e.fingerprint.sha256.len() != 64
            || !e.fingerprint.sha256.chars().all(|c| c.is_ascii_hexdigit())
            || e.fingerprint.identity.is_empty()
        {
            return Err("invalid content fingerprint".into());
        }
    }
    Ok(())
}
fn scan(root: &Path) -> Result<BTreeMap<String, String>> {
    let mut m = BTreeMap::new();
    for a in fs::read_dir(root).map_err(|e| err(root, e))? {
        let a = a.map_err(|e| err(root, e))?;
        let n = a
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 filename in root; refusing ambiguous scan")?;
        let k = key(&n);
        if m.insert(k, n).is_some() {
            return Err(
                "case/Unicode-equivalent names present in root; resolve conflicts first".into(),
            );
        }
    }
    Ok(m)
}
fn preflight(p: &Plan) -> Result<()> {
    validate_plan(p)?;
    let root = &p.body.root;
    let files = scan(root)?;
    let sources: BTreeSet<_> = p.body.entries.iter().map(|e| key(&e.from)).collect();
    for e in &p.body.entries {
        if files.get(&key(&e.from)) != Some(&e.from) {
            return Err(format!("source missing or changed: {}", e.from));
        }
        if files.contains_key(&key(&e.to)) && !sources.contains(&key(&e.to)) {
            return Err(format!("target already exists: {}", e.to));
        }
        verify(&root.join(&e.from), &e.fingerprint)?;
    }
    Ok(())
}
pub fn plan_map(root: &Path, map: &[(String, String)]) -> Result<Plan> {
    if map.len() > MAX_ENTRIES {
        return Err("too many entries".into());
    }
    let root = root_canonical(root)?;
    let mut entries = Vec::new();
    for (from, to) in map {
        valid_name(from)?;
        valid_name(to)?;
        if from == to {
            continue;
        }
        let fp = fingerprint(&root.join(from))?;
        entries.push(Entry {
            from: from.clone(),
            to: to.clone(),
            fingerprint: fp,
        })
    }
    let body = Body {
        schema: 1,
        root,
        nonce: new_nonce()?,
        entries,
    };
    let p = Plan {
        sha256: digest(&body)?,
        body,
    };
    preflight(&p)?;
    Ok(p)
}
#[derive(Default)]
pub struct Rules {
    pub prefix: String,
    pub suffix: String,
    pub replace: Option<(String, String)>,
    pub lower: bool,
    pub number: Option<u32>,
    pub extension: Option<String>,
}
pub fn plan_rules(root: &Path, r: &Rules) -> Result<Plan> {
    let root = root_canonical(root)?;
    let mut files = Vec::new();
    for ent in fs::read_dir(&root).map_err(|e| err(&root, e))? {
        let ent = ent.map_err(|e| err(&root, e))?;
        let n = ent
            .file_name()
            .into_string()
            .map_err(|_| "non-UTF8 filename")?;
        if n.starts_with('.') || !ent.file_type().map_err(|e| err(&ent.path(), e))?.is_file() {
            continue;
        }
        if let Some(ext) = &r.extension {
            if Path::new(&n)
                .extension()
                .and_then(|x| x.to_str())
                .map(|x| x.eq_ignore_ascii_case(ext))
                != Some(true)
            {
                continue;
            }
        }
        files.push(n);
    }
    files.sort();
    if files.len() > MAX_ENTRIES {
        return Err("too many files".into());
    }
    let mut map = Vec::new();
    for (i, n) in files.into_iter().enumerate() {
        let f = Path::new(&n);
        let stem = f
            .file_stem()
            .and_then(|x| x.to_str())
            .ok_or("invalid stem")?;
        let ext = f.extension().and_then(|e| e.to_str()).unwrap_or("");
        let mut s = if let Some((a, b)) = &r.replace {
            if a.is_empty() {
                return Err("empty replacement source".into());
            }
            stem.replace(a, b)
        } else {
            stem.to_string()
        };
        if r.lower {
            s = s.to_lowercase()
        }
        let no = if let Some(a) = r.number {
            format!("{:04}_", a.checked_add(i as u32).ok_or("number overflow")?)
        } else {
            String::new()
        };
        let to = format!(
            "{}{}{}{}{}",
            r.prefix,
            no,
            s,
            r.suffix,
            if ext.is_empty() {
                String::new()
            } else {
                format!(".{ext}")
            }
        );
        map.push((n, to))
    }
    plan_map(&root, &map)
}
fn read_bounded(p: &Path, max: u64) -> Result<Vec<u8>> {
    let f = open_regular(p)?;
    if f.metadata().map_err(|e| err(p, e))?.len() > max {
        return Err("file too large".into());
    }
    let mut b = Vec::new();
    f.take(max + 1).read_to_end(&mut b).map_err(|e| err(p, e))?;
    if b.len() as u64 > max {
        return Err("file too large".into());
    }
    Ok(b)
}
fn write_new(p: &Path, b: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(p)
        .map_err(|e| err(p, e))?;
    f.write_all(b)
        .and_then(|_| f.sync_all())
        .map_err(|e| err(p, e))
}
pub fn save_plan(p: &Plan, path: &Path) -> Result<()> {
    validate_plan(p)?;
    let parent = path
        .parent()
        .filter(|x| !x.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let canonical_parent = root_canonical(parent)?;
    if canonical_parent == p.body.root {
        let n = path
            .file_name()
            .and_then(|x| x.to_str())
            .ok_or("invalid plan filename")?;
        if p.body
            .entries
            .iter()
            .any(|e| key(&e.from) == key(n) || key(&e.to) == key(n))
        {
            return Err("plan path conflicts with file transaction".into());
        }
    }
    write_new(
        path,
        &serde_json::to_vec_pretty(p).map_err(|e| e.to_string())?,
    )?;
    sync_dir(&canonical_parent)
}
pub fn load_plan(path: &Path) -> Result<Plan> {
    let p: Plan = serde_json::from_slice(&read_bounded(path, MAX_PLAN)?)
        .map_err(|e| format!("invalid plan: {e}"))?;
    validate_plan(&p)?;
    Ok(p)
}
#[cfg(target_os = "linux")]
pub fn atomic_noreplace(a: &Path, b: &Path) -> Result<()> {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    extern "C" {
        fn renameat2(
            oldfd: i32,
            old: *const std::ffi::c_char,
            newfd: i32,
            new: *const std::ffi::c_char,
            flags: u32,
        ) -> i32;
    }
    let x = CString::new(a.as_os_str().as_bytes()).map_err(|_| "nul path")?;
    let y = CString::new(b.as_os_str().as_bytes()).map_err(|_| "nul path")?;
    if unsafe { renameat2(-100, x.as_ptr(), -100, y.as_ptr(), 1) } != 0 {
        return Err(format!(
            "no-replace {} -> {}: {}",
            a.display(),
            b.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}
#[cfg(windows)]
pub fn atomic_noreplace(a: &Path, b: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    extern "system" {
        fn MoveFileExW(a: *const u16, b: *const u16, flags: u32) -> i32;
    }
    let x = a
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    let y = b
        .as_os_str()
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<_>>();
    if unsafe { MoveFileExW(x.as_ptr(), y.as_ptr(), 8) } == 0 {
        return Err(format!(
            "no-replace {} -> {}: {}",
            a.display(),
            b.display(),
            io::Error::last_os_error()
        ));
    }
    Ok(())
}
#[cfg(not(any(target_os = "linux", windows)))]
pub fn atomic_noreplace(_: &Path, _: &Path) -> Result<()> {
    Err("native atomic no-replace supported on Linux and Windows only".into())
}
#[cfg(target_os = "linux")]
fn sync_dir(p: &Path) -> Result<()> {
    File::open(p)
        .and_then(|f| f.sync_all())
        .map_err(|e| err(p, e))
}
#[cfg(not(target_os = "linux"))]
fn sync_dir(_: &Path) -> Result<()> {
    Ok(())
}
struct RootLock(File);
impl Drop for RootLock {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.0);
    }
}
fn lock(root: &Path) -> Result<RootLock> {
    let p = root.join(".metka.lock");
    if exists(&p)? {
        let m = meta(&p)?;
        if !m.is_file() || m.file_type().is_symlink() || reparse(&m) {
            return Err("unsafe root lock file".into());
        }
    }
    let mut op = OpenOptions::new();
    op.read(true).write(true).create(true).truncate(false);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        op.custom_flags(0x20000);
    }
    let f = op.open(&p).map_err(|e| err(&p, e))?;
    FileExt::try_lock_exclusive(&f)
        .map_err(|e| format!("another transaction holds the folder lock: {e}"))?;
    Ok(RootLock(f))
}
fn tx_path(p: &Plan) -> PathBuf {
    p.body.root.join(format!(".metka-tx-{}", &p.sha256[..24]))
}
fn stage(tx: &Path, i: usize) -> PathBuf {
    tx.join(format!("stage-{i:04}"))
}
fn append_phase(tx: &Path, s: &str) -> Result<()> {
    let p = tx.join("phase.log");
    let bytes = read_bounded(&p, 8192)?;
    // The only discarded bytes are an unterminated phase record. No file moves
    // occur until a complete phase record has been synced.
    let complete = bytes
        .iter()
        .rposition(|c| *c == b'\n')
        .map(|i| i + 1)
        .ok_or("missing journal record")?;
    // Both apply and recover hold the exclusive root lock. Use write access,
    // since Windows append-only handles cannot truncate an incomplete record.
    let mut f = OpenOptions::new()
        .write(true)
        .open(&p)
        .map_err(|e| err(&p, e))?;
    if complete < bytes.len() {
        f.set_len(complete as u64)
            .and_then(|_| f.sync_all())
            .map_err(|e| err(&p, e))?;
    }
    f.seek(SeekFrom::Start(complete as u64))
        .and_then(|_| f.write_all(format!("{s}\n").as_bytes()))
        .and_then(|_| f.sync_all())
        .map_err(|e| err(&p, e))?;
    sync_dir(tx)
}
fn phase(tx: &Path) -> Result<String> {
    let b = read_bounded(&tx.join("phase.log"), 8192)?;
    let s = std::str::from_utf8(&b).map_err(|_| "invalid journal")?;
    let mut prior = "";
    for line in s.split_inclusive('\n') {
        if !line.ends_with('\n') {
            break;
        }
        let next = line.trim_end_matches('\n');
        let valid = matches!(
            (prior, next),
            ("", "STAGING")
                | ("STAGING", "PUBLISHING")
                | ("STAGING", "RESTORING")
                | ("PUBLISHING", "COMMITTED")
                | ("PUBLISHING", "ROLLBACK_STAGE")
                | ("COMMITTED", "ROLLBACK_STAGE")
                | ("ROLLBACK_STAGE", "RESTORING")
                | ("RESTORING", "ROLLED_BACK")
        );
        if !valid {
            return Err("invalid journal transition".into());
        }
        prior = next
    }
    if prior.is_empty() {
        return Err("missing phase".into());
    }
    Ok(prior.into())
}
fn move_checked(a: &Path, b: &Path, fp: &Fingerprint) -> Result<()> {
    verify(a, fp)?;
    atomic_noreplace(a, b)?;
    // When a process is killed after the rename, recovery inspects the actual names.
    sync_dir(a.parent().ok_or("source parent")?)?;
    sync_dir(b.parent().ok_or("target parent")?)?;
    verify(b, fp)?;
    #[cfg(feature = "fault-injection")]
    {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst) + 1;
        if std::env::var("METKA_TEST_STOP_AFTER")
            .ok()
            .and_then(|x| x.parse::<usize>().ok())
            == Some(n)
        {
            std::process::exit(97)
        }
    }
    Ok(())
}
pub fn check(p: &Plan) -> Result<()> {
    preflight(p)
}
pub fn journals(root: &Path) -> Result<Vec<(PathBuf, String)>> {
    let root = root_canonical(root)?;
    let mut v = Vec::new();
    for ent in fs::read_dir(&root).map_err(|e| err(&root, e))? {
        let ent = ent.map_err(|e| err(&root, e))?;
        if !ent.file_name().to_string_lossy().starts_with(".metka-tx-") {
            continue;
        }
        let path = ent.path();
        let state = match tx_load(&path) {
            Ok((t, _)) => phase(&t).unwrap_or_else(|e| format!("ERROR: {e}")),
            Err(e) => format!("ERROR: {e}"),
        };
        v.push((path, state));
    }
    v.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(v)
}
pub fn apply(p: &Plan) -> Result<PathBuf> {
    preflight(p)?;
    let root = &p.body.root;
    let _lock = lock(root)?;
    preflight(p)?;
    for (path, state) in journals(root)? {
        if state != "COMMITTED" && state != "ROLLED_BACK" {
            return Err(format!(
                "unfinished transaction {} ({state}); recover before applying a new plan",
                path.display()
            ));
        }
    }
    let tx = tx_path(p);
    fs::create_dir(&tx).map_err(|e| err(&tx, e))?;
    sync_dir(root)?;
    let result: Result<()> = (|| {
        write_new(
            &tx.join("plan.json"),
            &serde_json::to_vec_pretty(p).map_err(|e| e.to_string())?,
        )?;
        write_new(&tx.join("phase.log"), b"STAGING\n")?;
        sync_dir(&tx)?;
        for (i, e) in p.body.entries.iter().enumerate() {
            move_checked(&root.join(&e.from), &stage(&tx, i), &e.fingerprint)?
        }
        append_phase(&tx, "PUBLISHING")?;
        for (i, e) in p.body.entries.iter().enumerate() {
            move_checked(&stage(&tx, i), &root.join(&e.to), &e.fingerprint)?
        }
        append_phase(&tx, "COMMITTED")?;
        Ok(())
    })();
    match result {
        Ok(()) => Ok(tx),
        Err(e) => Err(format!(
            "{e}; transaction at {}; use status/recover",
            tx.display()
        )),
    }
}
fn tx_load(tx: &Path) -> Result<(PathBuf, Plan)> {
    safe_dir(tx)?;
    let tx = fs::canonicalize(tx).map_err(|e| err(tx, e))?;
    let p = load_plan(&tx.join("plan.json"))?;
    if tx != tx_path(&p) {
        return Err("transaction path does not match plan".into());
    }
    Ok((tx, p))
}
pub fn status(tx: &Path) -> Result<(String, String, usize)> {
    let (tx, p) = tx_load(tx)?;
    Ok((phase(&tx)?, p.sha256, p.body.entries.len()))
}
#[derive(Serialize)]
pub struct AuditRow {
    pub from: String,
    pub to: String,
    pub expected: String,
    pub actual: String,
    pub verified: bool,
    pub detail: String,
}
#[derive(Serialize)]
pub struct Audit {
    pub phase: String,
    pub plan_sha256: String,
    pub rows: Vec<AuditRow>,
    pub verified: bool,
}
pub fn audit(tx: &Path) -> Result<Audit> {
    let (tx, p) = tx_load(tx)?;
    let state = phase(&tx)?;
    let mut rows = Vec::new();
    for (i, e) in p.body.entries.iter().enumerate() {
        let s = stage(&tx, i);
        let expected = if state == "COMMITTED" {
            "target"
        } else if state == "ROLLED_BACK" {
            "original"
        } else if state == "STAGING" || state == "RESTORING" {
            "staged/original"
        } else {
            "staged/target"
        };
        let staged = exists(&s)?;
        let (actual, path) = if staged {
            ("staged", s)
        } else if state == "STAGING" || state == "RESTORING" || state == "ROLLED_BACK" {
            ("original", p.body.root.join(&e.from))
        } else {
            ("target", p.body.root.join(&e.to))
        };
        let check = verify(&path, &e.fingerprint);
        let valid = check.is_ok() && expected.contains(actual);
        let detail = if valid {
            "identity + SHA-256 verified".into()
        } else {
            check.err().unwrap_or_else(|| "unexpected location".into())
        };
        rows.push(AuditRow {
            from: e.from.clone(),
            to: e.to.clone(),
            expected: expected.into(),
            actual: actual.into(),
            verified: valid,
            detail,
        });
    }
    let verified = rows.iter().all(|r| r.verified);
    Ok(Audit {
        phase: state,
        plan_sha256: p.sha256,
        rows,
        verified,
    })
}
fn all_accounted(tx: &Path, p: &Plan, use_target: bool) -> Result<()> {
    for (i, e) in p.body.entries.iter().enumerate() {
        let s = stage(tx, i);
        if exists(&s)? {
            verify(&s, &e.fingerprint)?
        } else {
            verify(
                &p.body.root.join(if use_target { &e.to } else { &e.from }),
                &e.fingerprint,
            )?
        }
    }
    Ok(())
}
pub fn recover(tx: &Path) -> Result<String> {
    let (tx, p) = tx_load(tx)?;
    let root = &p.body.root;
    let _lock = lock(root)?;
    let mut state = phase(&tx)?;
    if state == "ROLLED_BACK" {
        for (i, e) in p.body.entries.iter().enumerate() {
            if exists(&stage(&tx, i))? {
                return Err("unexpected staged data after rollback".into());
            }
            verify(&root.join(&e.from), &e.fingerprint)?;
        }
        return Ok(state);
    }
    if state == "STAGING" {
        all_accounted(&tx, &p, false)?;
        append_phase(&tx, "RESTORING")?;
        state = "RESTORING".into();
    }
    if state == "PUBLISHING" || state == "COMMITTED" {
        all_accounted(&tx, &p, true)?;
        append_phase(&tx, "ROLLBACK_STAGE")?;
        state = "ROLLBACK_STAGE".into();
    }
    if state == "ROLLBACK_STAGE" {
        all_accounted(&tx, &p, true)?;
        for (i, e) in p.body.entries.iter().enumerate() {
            let s = stage(&tx, i);
            if !exists(&s)? {
                move_checked(&root.join(&e.to), &s, &e.fingerprint)?
            }
        }
        append_phase(&tx, "RESTORING")?;
        state = "RESTORING".into();
    }
    if state == "RESTORING" {
        all_accounted(&tx, &p, false)?;
        for (i, e) in p.body.entries.iter().enumerate() {
            let s = stage(&tx, i);
            if exists(&s)? && exists(&root.join(&e.from))? {
                return Err(format!(
                    "restore blocked: original name occupied: {}",
                    e.from
                ));
            }
        }
        for (i, e) in p.body.entries.iter().enumerate() {
            let s = stage(&tx, i);
            if exists(&s)? {
                move_checked(&s, &root.join(&e.from), &e.fingerprint)?
            }
        }
        append_phase(&tx, "ROLLED_BACK")?;
        return Ok("ROLLED_BACK".into());
    }
    Err("unknown phase".into())
}

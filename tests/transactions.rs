use metka::{
    apply, atomic_noreplace, load_plan, plan_map, plan_rules, recover, save_plan, status,
    valid_name, Rules,
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};
static N: AtomicUsize = AtomicUsize::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "metka-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn root(&self) -> &Path {
        &self.0
    }
    fn write(&self, n: &str, b: &[u8]) {
        fs::write(self.0.join(n), b).unwrap()
    }
    fn read(&self, n: &str) -> Vec<u8> {
        fs::read(self.0.join(n)).unwrap()
    }
    fn tx(&self) -> PathBuf {
        fs::read_dir(&self.0)
            .unwrap()
            .filter_map(|x| x.ok())
            .find(|x| x.file_name().to_string_lossy().starts_with(".metka-tx-"))
            .unwrap()
            .path()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn filemap(a: &[(&str, &str)]) -> Vec<(String, String)> {
    a.iter()
        .map(|(x, y)| (x.to_string(), y.to_string()))
        .collect()
}
fn cycle() -> (Fixture, metka::Plan) {
    let f = Fixture::new();
    f.write("a.txt", b"alpha");
    f.write("b.txt", b"bravo");
    f.write("c.txt", b"charlie");
    let p = plan_map(
        f.root(),
        &filemap(&[("a.txt", "b.txt"), ("b.txt", "c.txt"), ("c.txt", "a.txt")]),
    )
    .unwrap();
    (f, p)
}
fn original(f: &Fixture) {
    assert_eq!(f.read("a.txt"), b"alpha");
    assert_eq!(f.read("b.txt"), b"bravo");
    assert_eq!(f.read("c.txt"), b"charlie");
}
#[test]
fn pure_plan() {
    let (f, p) = cycle();
    original(&f);
    assert_eq!(p.body.entries.len(), 3);
    assert_eq!(fs::read_dir(f.root()).unwrap().count(), 3)
}
#[test]
fn save_load() {
    let (f, p) = cycle();
    let path = f.root().join("plan.json");
    save_plan(&p, &path).unwrap();
    assert_eq!(load_plan(&path).unwrap().sha256, p.sha256)
}
#[test]
fn plan_no_overwrite() {
    let (f, p) = cycle();
    let path = f.root().join("plan.json");
    f.write("plan.json", b"do not touch");
    assert!(save_plan(&p, &path).is_err());
    assert_eq!(f.read("plan.json"), b"do not touch")
}
#[test]
fn plan_target_conflict() {
    let f = Fixture::new();
    f.write("a", b"1");
    let p = plan_map(f.root(), &filemap(&[("a", "plan.json")])).unwrap();
    assert!(save_plan(&p, &f.root().join("plan.json")).is_err())
}
#[test]
fn tampered_plan() {
    let (f, p) = cycle();
    let path = f.root().join("plan.json");
    save_plan(&p, &path).unwrap();
    let mut j: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    j["body"]["entries"][0]["to"] = "evil.txt".into();
    fs::write(&path, serde_json::to_vec(&j).unwrap()).unwrap();
    assert!(load_plan(&path).is_err())
}
#[test]
fn occupied_target() {
    let f = Fixture::new();
    f.write("a", b"1");
    f.write("b", b"2");
    assert!(plan_map(f.root(), &filemap(&[("a", "b")])).is_err());
    assert_eq!(f.read("b"), b"2")
}
#[test]
fn duplicate_target() {
    let f = Fixture::new();
    f.write("a", b"1");
    f.write("b", b"2");
    assert!(plan_map(f.root(), &filemap(&[("a", "x"), ("b", "X")])).is_err())
}
#[test]
fn duplicate_source() {
    let f = Fixture::new();
    f.write("a", b"1");
    assert!(plan_map(f.root(), &filemap(&[("a", "b"), ("a", "c")])).is_err())
}
#[test]
fn unicode_collision() {
    let f = Fixture::new();
    f.write("a", b"1");
    f.write("b", b"2");
    assert!(plan_map(f.root(), &filemap(&[("a", "é"), ("b", "e\u{301}")])).is_err())
}
#[test]
fn reserved_names() {
    for s in [
        "CON.txt",
        "nul",
        "COM9.a",
        "LPT¹",
        "../x",
        "a:b",
        "a?",
        "a.",
        "a ",
        ".metka-lock",
        ".METKA.LOCK",
        "a\n",
    ] {
        assert!(valid_name(s).is_err(), "{s:?}")
    }
}
#[test]
fn no_op() {
    let f = Fixture::new();
    f.write("a", b"x");
    assert!(plan_map(f.root(), &filemap(&[("a", "a")])).is_err())
}
#[test]
fn stale_content() {
    let (f, p) = cycle();
    f.write("a.txt", b"x");
    assert!(apply(&p).is_err());
    assert_eq!(f.read("a.txt"), b"x");
    assert_eq!(f.read("b.txt"), b"bravo")
}
#[test]
fn stale_destination() {
    let f = Fixture::new();
    f.write("a", b"x");
    let p = plan_map(f.root(), &filemap(&[("a", "b")])).unwrap();
    f.write("b", b"foreign");
    assert!(apply(&p).is_err());
    assert_eq!(f.read("a"), b"x");
    assert_eq!(f.read("b"), b"foreign")
}
#[test]
fn atomic_no_replace() {
    let f = Fixture::new();
    f.write("a", b"1");
    f.write("b", b"2");
    assert!(atomic_noreplace(&f.root().join("a"), &f.root().join("b")).is_err());
    assert_eq!(f.read("a"), b"1");
    assert_eq!(f.read("b"), b"2")
}
#[test]
fn cycle_roundtrip() {
    let (f, p) = cycle();
    let tx = apply(&p).unwrap();
    assert_eq!(status(&tx).unwrap().0, "COMMITTED");
    assert_eq!(f.read("a.txt"), b"charlie");
    assert_eq!(f.read("b.txt"), b"alpha");
    assert_eq!(f.read("c.txt"), b"bravo");
    assert_eq!(recover(&tx).unwrap(), "ROLLED_BACK");
    original(&f);
    assert_eq!(recover(&tx).unwrap(), "ROLLED_BACK")
}
#[test]
fn case_only() {
    let f = Fixture::new();
    f.write("Photo.JPG", b"x");
    let p = plan_map(f.root(), &filemap(&[("Photo.JPG", "photo.jpg")])).unwrap();
    let tx = apply(&p).unwrap();
    assert_eq!(f.read("photo.jpg"), b"x");
    recover(&tx).unwrap();
    assert_eq!(f.read("Photo.JPG"), b"x")
}
#[test]
fn undo_modified_refused() {
    let (f, p) = cycle();
    let tx = apply(&p).unwrap();
    f.write("b.txt", b"modified");
    assert!(recover(&tx).is_err());
    assert_eq!(f.read("b.txt"), b"modified");
    assert_eq!(f.read("a.txt"), b"charlie")
}
#[test]
fn undo_conflict_refused() {
    let f = Fixture::new();
    f.write("a", b"one");
    let p = plan_map(f.root(), &filemap(&[("a", "b")])).unwrap();
    let tx = apply(&p).unwrap();
    f.write("a", b"foreign");
    assert!(recover(&tx).is_err());
    assert_eq!(f.read("a"), b"foreign");
    assert_eq!(fs::read(tx.join("stage-0000")).unwrap(), b"one");
    fs::remove_file(f.root().join("a")).unwrap();
    recover(&tx).unwrap();
    assert_eq!(f.read("a"), b"one")
}
#[test]
fn rules_det_order() {
    let f = Fixture::new();
    f.write("Z.JPG", b"z");
    f.write("A.jpg", b"a");
    f.write("ignored.txt", b"t");
    let p = plan_rules(
        f.root(),
        &Rules {
            prefix: "shot_".into(),
            suffix: "_v2".into(),
            lower: true,
            number: Some(1),
            extension: Some("jpg".into()),
            replace: None,
        },
    )
    .unwrap();
    assert_eq!(p.body.entries[0].to, "shot_0001_a_v2.jpg");
    assert_eq!(p.body.entries[1].to, "shot_0002_z_v2.JPG")
}
#[cfg(unix)]
#[test]
fn symlink_refused() {
    let f = Fixture::new();
    f.write("a", b"x");
    std::os::unix::fs::symlink(f.root().join("a"), f.root().join("s")).unwrap();
    assert!(plan_map(f.root(), &filemap(&[("s", "b")])).is_err())
}
#[test]
fn hardlink_refused() {
    let f = Fixture::new();
    f.write("a", b"x");
    fs::hard_link(f.root().join("a"), f.root().join("link")).unwrap();
    assert!(plan_map(f.root(), &filemap(&[("a", "b")])).is_err())
}
#[test]
fn lock_refused() {
    use fs2::FileExt;
    let (f, p) = cycle();
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(f.root().join(".metka.lock"))
        .unwrap();
    lock.try_lock_exclusive().unwrap();
    assert!(apply(&p).is_err());
    original(&f)
}
#[test]
fn cli_requires_yes() {
    let (f, p) = cycle();
    let path = f.root().join("plan.json");
    save_plan(&p, &path).unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_metka"))
        .arg("apply")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!result.status.success());
    original(&f)
}
#[test]
fn cli_full_roundtrip() {
    let (f, p) = cycle();
    let path = f.root().join("plan.json");
    save_plan(&p, &path).unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_metka"))
        .arg("apply")
        .arg(&path)
        .arg("--yes")
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let tx = f.tx();
    let run = Command::new(env!("CARGO_BIN_EXE_metka"))
        .arg("recover")
        .arg(&tx)
        .arg("--yes")
        .output()
        .unwrap();
    assert!(run.status.success());
    original(&f)
}
#[cfg(feature = "fault-injection")]
#[test]
fn process_crash_each_apply_move() {
    for at in 1..=6 {
        let (f, p) = cycle();
        let path = f.root().join("plan.json");
        save_plan(&p, &path).unwrap();
        let r = Command::new(env!("CARGO_BIN_EXE_metka"))
            .arg("apply")
            .arg(&path)
            .arg("--yes")
            .env("METKA_TEST_STOP_AFTER", at.to_string())
            .output()
            .unwrap();
        assert_eq!(
            r.status.code(),
            Some(97),
            "at {at}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        let tx = f.tx();
        recover(&tx).unwrap();
        original(&f)
    }
}
#[cfg(feature = "fault-injection")]
#[test]
fn process_crash_each_recovery_move() {
    for at in 1..=6 {
        let (f, p) = cycle();
        let tx = apply(&p).unwrap();
        let r = Command::new(env!("CARGO_BIN_EXE_metka"))
            .arg("recover")
            .arg(&tx)
            .arg("--yes")
            .env("METKA_TEST_STOP_AFTER", at.to_string())
            .output()
            .unwrap();
        assert_eq!(
            r.status.code(),
            Some(97),
            "at {at}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
        recover(&tx).unwrap();
        original(&f)
    }
}
#[test]
fn partial_journal_tail() {
    use std::io::Write;
    let (f, p) = cycle();
    let tx = apply(&p).unwrap();
    let mut log = fs::OpenOptions::new()
        .append(true)
        .open(tx.join("phase.log"))
        .unwrap();
    log.write_all(b"ROLLB").unwrap();
    log.sync_all().unwrap();
    drop(log);
    recover(&tx).unwrap();
    original(&f)
}
#[test]
fn repeated_partial_tail_preserves_complete_records() {
    use std::io::Write;
    let f = Fixture::new();
    f.write("a", b"original");
    let p = plan_map(f.root(), &filemap(&[("a", "b")])).unwrap();
    let tx = apply(&p).unwrap();
    let path = tx.join("phase.log");
    let append_tail = |tail: &[u8]| {
        let mut log = fs::OpenOptions::new().append(true).open(&path).unwrap();
        log.write_all(tail).unwrap();
        log.sync_all().unwrap();
    };
    append_tail(b"ROLLB");
    f.write("a", b"unrelated");
    assert!(recover(&tx).unwrap_err().contains("restore blocked"));
    assert_eq!(f.read("a"), b"unrelated");
    assert_eq!(fs::read(tx.join("stage-0000")).unwrap(), b"original");
    assert_eq!(
        fs::read(&path).unwrap(),
        b"STAGING\nPUBLISHING\nCOMMITTED\nROLLBACK_STAGE\nRESTORING\n"
    );

    append_tail(b"ROLLED_");
    fs::rename(f.root().join("a"), f.root().join("unrelated-saved")).unwrap();
    assert_eq!(recover(&tx).unwrap(), "ROLLED_BACK");
    assert_eq!(f.read("a"), b"original");
    assert_eq!(f.read("unrelated-saved"), b"unrelated");
    assert!(!f.root().join("b").exists());
    assert!(!tx.join("stage-0000").exists());
    assert_eq!(
        fs::read(&path).unwrap(),
        b"STAGING\nPUBLISHING\nCOMMITTED\nROLLBACK_STAGE\nRESTORING\nROLLED_BACK\n"
    );
    assert_eq!(recover(&tx).unwrap(), "ROLLED_BACK");
}
#[test]
fn audit_roundtrip() {
    let (f, p) = cycle();
    let tx = apply(&p).unwrap();
    let a = metka::audit(&tx).unwrap();
    assert!(a.verified);
    assert_eq!(a.rows.len(), 3);
    assert!(a.rows.iter().all(|x| x.actual == "target"));
    recover(&tx).unwrap();
    let a = metka::audit(&tx).unwrap();
    assert!(a.verified);
    assert!(a.rows.iter().all(|x| x.actual == "original"));
    original(&f)
}
#[test]
fn audit_modified() {
    let (f, p) = cycle();
    let tx = apply(&p).unwrap();
    f.write("b.txt", b"modified");
    let a = metka::audit(&tx).unwrap();
    assert!(!a.verified)
}
#[cfg(feature = "fault-injection")]
#[test]
fn unfinished_blocks_other_apply() {
    let (f, p) = cycle();
    let path = f.root().join("plan.json");
    save_plan(&p, &path).unwrap();
    let r = Command::new(env!("CARGO_BIN_EXE_metka"))
        .arg("apply")
        .arg(&path)
        .arg("--yes")
        .env("METKA_TEST_STOP_AFTER", "2")
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(97));
    f.write("other.txt", b"other");
    let changed = plan_map(f.root(), &filemap(&[("other.txt", "new.txt")])).unwrap();
    assert!(apply(&changed)
        .unwrap_err()
        .contains("unfinished transaction"));
    recover(&f.tx()).unwrap();
    assert!(apply(&changed).is_ok())
}
#[test]
fn audit_cli_json() {
    let (_f, p) = cycle();
    let tx = apply(&p).unwrap();
    let x = Command::new(env!("CARGO_BIN_EXE_metka"))
        .arg("audit")
        .arg(&tx)
        .arg("--json")
        .output()
        .unwrap();
    assert!(x.status.success());
    let j: serde_json::Value = serde_json::from_slice(&x.stdout).unwrap();
    assert_eq!(j["verified"], true)
}
#[test]
fn same_size_mutation_refused() {
    let f = Fixture::new();
    f.write("a", b"1234");
    let p = plan_map(f.root(), &filemap(&[("a", "b")])).unwrap();
    f.write("a", b"2234");
    assert!(check_plan(&p).is_err());
    assert!(apply(&p).is_err());
    assert_eq!(f.read("a"), b"2234");
}
fn check_plan(p: &metka::Plan) -> metka::Result<()> {
    metka::check(p)
}
#[test]
fn identical_content_distinct_identities() {
    let f = Fixture::new();
    f.write("a", b"same");
    f.write("b", b"same");
    let p = plan_map(f.root(), &filemap(&[("a", "b"), ("b", "a")])).unwrap();
    assert_ne!(
        p.body.entries[0].fingerprint.identity,
        p.body.entries[1].fingerprint.identity
    );
    let tx = apply(&p).unwrap();
    assert!(metka::audit(&tx).unwrap().verified);
    recover(&tx).unwrap();
    assert!(metka::audit(&tx).unwrap().verified);
}

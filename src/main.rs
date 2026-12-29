use metka::{
    apply, audit, check, journals, load_plan, plan_map, plan_rules, recover, save_plan, status,
    Plan, Result, Rules,
};
use std::{
    env, fs,
    io::{self, IsTerminal, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
const HELP: &str = r#"METKA / transaction-first batch rename (0.1)
 
  metka plan DIR --out PLAN.json [--prefix X] [--suffix X]
      [--replace OLD NEW] [--lower] [--number START] [--ext jpg]
  metka plan DIR --out PLAN.json --map MAP.tsv
  metka inspect PLAN.json
  metka apply PLAN.json --yes
  metka check PLAN.json             revalidate without changes
  metka journal DIR                list previous transactions
  metka status TX_DIRECTORY
  metka audit TX_DIRECTORY [--json]  verify current file locations
  metka recover TX_DIRECTORY --yes
  metka ui                        interactive plan wizard
 
Plan hashes every selected file; it never renames data.
Map: one UTF-8 "old<TAB>new" pair per line, one folder only.
Apply/recover require --yes. Linux/Windows native no-overwrite.
Interrupted transactions are recovered from their .metka-tx-* directory.
No directories, symlink/reparse points, or multiple hard-linked sources.
Use a local filesystem, backup irreplaceable data, close other writers.
"#;
fn color(s: &str, code: &str) -> String {
    if cfg!(not(windows)) && io::stdout().is_terminal() && env::var_os("NO_COLOR").is_none() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}
fn banner(title: &str) {
    println!("\n +----------------------------------------------------------+\n | METKA // {:<48}|\n +----------------------------------------------------------+",title)
}
fn short(s: &str, n: usize) -> String {
    let mut out = String::new();
    let mut w = 0;
    let trim = s.width() > n;
    let limit = if trim { n.saturating_sub(1) } else { n };
    for c in s.chars() {
        let a = c.width().unwrap_or(0);
        if w + a > limit {
            break;
        }
        w += a;
        out.push(c)
    }
    if trim {
        out.push('…');
        w += 1
    }
    out.push_str(&" ".repeat(n.saturating_sub(w)));
    out
}
fn preview(p: &Plan) {
    banner("REVIEW THE TRANSACTION");
    println!(
        " Folder: {}\n Changes: {}  |  Plan SHA-256: {}\n",
        p.body.root.display(),
        p.body.entries.len(),
        p.sha256
    );
    println!(" #    SOURCE                       TARGET\n ------------------------------------------------------------");
    let max = 50;
    for (i, e) in p.body.entries.iter().take(max).enumerate() {
        println!(
            " {:>3}  {} -> {}",
            i + 1,
            short(&e.from, 26),
            color(&short(&e.to, 28), "1;36")
        )
    }
    if p.body.entries.len() > max {
        println!(
            " ... {} more in saved JSON plan",
            p.body.entries.len() - max
        )
    }
    println!(" ------------------------------------------------------------\n Files untouched. Apply requires a separate --yes.\n");
}
fn take<'a>(a: &'a [String], i: &mut usize, opt: &str) -> Result<&'a str> {
    *i += 1;
    a.get(*i)
        .map(String::as_str)
        .ok_or_else(|| format!("{opt} needs a value"))
}
fn read_map(p: &Path) -> Result<Vec<(String, String)>> {
    let m = fs::metadata(p).map_err(|e| e.to_string())?;
    if m.len() > 4 * 1024 * 1024 {
        return Err("map too large".into());
    }
    let s = fs::read_to_string(p).map_err(|e| e.to_string())?;
    let mut pairs = Vec::new();
    for (i, line) in s.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let (a, b) = line
            .split_once('\t')
            .ok_or_else(|| format!("map line {} needs TAB", i + 1))?;
        if b.contains('\t') {
            return Err(format!("map line {} has extra fields", i + 1));
        }
        pairs.push((a.into(), b.into()));
    }
    Ok(pairs)
}
fn plan_cmd(a: &[String]) -> Result<()> {
    if a.is_empty() {
        return Err("plan needs DIR".into());
    }
    let root = Path::new(&a[0]);
    let mut rules = Rules::default();
    let mut out = None;
    let mut map = None;
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 1;
    while i < a.len() {
        let opt = &a[i];
        if !seen.insert(opt.clone()) {
            return Err(format!("duplicate option: {opt}"));
        }
        match opt.as_str() {
            "--out" => out = Some(PathBuf::from(take(a, &mut i, opt)?)),
            "--map" => map = Some(PathBuf::from(take(a, &mut i, opt)?)),
            "--prefix" => rules.prefix = take(a, &mut i, opt)?.into(),
            "--suffix" => rules.suffix = take(a, &mut i, opt)?.into(),
            "--replace" => {
                let from = take(a, &mut i, opt)?.to_string();
                let to = take(a, &mut i, opt)?.to_string();
                rules.replace = Some((from, to))
            }
            "--lower" => rules.lower = true,
            "--number" => {
                rules.number = Some(
                    take(a, &mut i, opt)?
                        .parse()
                        .map_err(|_| "invalid number start")?,
                )
            }
            "--ext" => rules.extension = Some(take(a, &mut i, opt)?.trim_start_matches('.').into()),
            _ => return Err(format!("unknown option: {opt}")),
        }
        i += 1;
    }
    let out = out.ok_or("--out is required; choose a NEW plan file")?;
    let p = if let Some(map) = map {
        if seen.iter().any(|x| x != "--out" && x != "--map") {
            return Err("map cannot be combined with naming rules".into());
        }
        plan_map(root, &read_map(&map)?)?
    } else {
        plan_rules(root, &rules)?
    };
    preview(&p);
    save_plan(&p, &out)?;
    println!(" Plan saved: {}", out.display());
    Ok(())
}
fn prompt(q: &str) -> Result<String> {
    print!(" {q}: ");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut b = String::new();
    if io::stdin().read_line(&mut b).map_err(|e| e.to_string())? == 0 {
        return Err("input closed".into());
    }
    Ok(b.trim_end_matches(['\r', '\n']).to_string())
}
fn wizard() -> Result<()> {
    banner("SAFE RENAME WIZARD");
    println!(" Preview first. A plan alone changes no files.\n");
    let root = prompt("Folder path")?;
    let prefix = prompt("Prefix (empty = none)")?;
    let suffix = prompt("Suffix before extension")?;
    let ext = prompt("Only extension (empty = all)")?;
    let lower = prompt("Lowercase stem? [y/N]")?.eq_ignore_ascii_case("y");
    let number = prompt("Numbering start (empty = off)")?;
    let number = if number.is_empty() {
        None
    } else {
        Some(number.parse::<u32>().map_err(|_| "invalid number")?)
    };
    let p = plan_rules(
        Path::new(&root),
        &Rules {
            prefix,
            suffix,
            lower,
            number,
            extension: if ext.is_empty() { None } else { Some(ext) },
            replace: None,
        },
    )?;
    preview(&p);
    let out = prompt("Save plan as NEW JSON path (empty = cancel)")?;
    if out.is_empty() {
        println!(" Cancelled. No files modified.");
        return Ok(());
    }
    save_plan(&p, Path::new(&out))?;
    println!(" Plan saved. To proceed run: metka apply <plan.json> --yes");
    Ok(())
}
fn execute(a: &[String]) -> Result<()> {
    if a.is_empty() {
        if io::stdin().is_terminal() {
            return wizard();
        }
        print!("{HELP}");
        return Ok(());
    }
    match a[0].as_str() {
        "help" | "--help" | "-h" => {
            print!("{HELP}");
            Ok(())
        }
        "version" | "--version" => {
            println!("metka 0.1.0");
            Ok(())
        }
        "ui" if a.len() == 1 => wizard(),
        "plan" => plan_cmd(&a[1..]),
        "inspect" if a.len() == 2 => {
            let p = load_plan(Path::new(&a[1]))?;
            preview(&p);
            Ok(())
        }
        "check" if a.len() == 2 => {
            let p = load_plan(Path::new(&a[1]))?;
            check(&p)?;
            banner("READY");
            println!(
                " All {} identity + SHA-256 fingerprints verified.",
                p.body.entries.len()
            );
            Ok(())
        }
        "journal" if a.len() == 2 => {
            banner("FOLDER JOURNAL");
            for (path, state) in journals(Path::new(&a[1]))? {
                println!(" {:<15} {}", state, path.display())
            }
            Ok(())
        }
        "audit" if a.len() == 2 || (a.len() == 3 && a[2] == "--json") => {
            let result = audit(Path::new(&a[1]))?;
            if a.len() == 3 {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&result).map_err(|e| e.to_string())?
                )
            } else {
                banner("TRANSACTION AUDIT");
                println!(" Phase: {} ", result.phase);
                for r in &result.rows {
                    println!(
                        " {}  {} -> {} {}",
                        color(
                            if r.verified { "OK  " } else { "FAIL" },
                            if r.verified { "1;32" } else { "1;31" }
                        ),
                        short(&r.from, 24),
                        short(&r.to, 24),
                        r.actual
                    );
                    if !r.verified {
                        println!("   {}", r.detail)
                    }
                }
            }
            if !result.verified {
                return Err("audit mismatches found".into());
            }
            Ok(())
        }
        "status" if a.len() == 2 => {
            let (phase, id, n) = status(Path::new(&a[1]))?;
            banner("TRANSACTION STATUS");
            println!(" Phase: {phase}\n Plan: {id}\n Files: {n}");
            Ok(())
        }
        "apply" if a.len() == 3 && a[2] == "--yes" => {
            let p = load_plan(Path::new(&a[1]))?;
            let tx = apply(&p)?;
            banner("COMMITTED");
            println!(
                " {} files renamed.\n Journal: {}\n Recover: metka recover <TX_DIRECTORY> --yes",
                p.body.entries.len(),
                tx.display()
            );
            Ok(())
        }
        "recover" if a.len() == 3 && a[2] == "--yes" => {
            let s = recover(Path::new(&a[1]))?;
            banner("RECOVERY");
            println!(" Phase: {s}");
            Ok(())
        }
        _ => Err("invalid command; use --help (apply/recover require exact --yes)".into()),
    }
}
fn main() -> ExitCode {
    let a = match env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| "non-UTF8 argument unsupported"))
        .collect::<std::result::Result<Vec<_>, _>>()
    {
        Ok(a) => a,
        Err(e) => {
            eprintln!("METKA: {e}");
            return ExitCode::from(2);
        }
    };
    match execute(&a) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("METKA: {e}");
            ExitCode::from(1)
        }
    }
}

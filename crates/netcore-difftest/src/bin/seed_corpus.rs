//! Writes the seed corpus (CONTRACTS.md C9 › Liveness) under a corpus root:
//! `seed_corpus <fuzz/corpus>` writes `<root>/<target>/seed-<name>` for every seed, and
//! fails if a written file would differ from what is already there under that name (rerun
//! with `--force` to rewrite). The last line is the verdict.

use std::path::PathBuf;
use std::process::ExitCode;

use netcore_difftest::seeds;

fn main() -> ExitCode {
    let mut force = false;
    let mut root = None;
    for arg in std::env::args_os().skip(1) {
        if arg == "--force" {
            force = true;
        } else if root.is_none() {
            root = Some(PathBuf::from(arg));
        } else {
            eprintln!("usage: seed_corpus [--force] <corpus-root>");
            return ExitCode::from(2);
        }
    }
    let Some(root) = root else {
        eprintln!("usage: seed_corpus [--force] <corpus-root>");
        return ExitCode::from(2);
    };
    let seeds = match seeds::all() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("seed_corpus: {e}");
            println!("seed_corpus: FAIL");
            return ExitCode::from(1);
        }
    };
    let (mut written, mut same, mut changed) = (0usize, 0usize, 0usize);
    for s in &seeds {
        let dir = root.join(s.target.name());
        let path = dir.join(format!("seed-{}", s.name));
        match std::fs::read(&path) {
            Ok(old) if old == s.data => {
                same += 1;
                continue;
            }
            Ok(_) if !force => {
                eprintln!(
                    "seed_corpus: {} differs (rerun with --force)",
                    path.display()
                );
                changed += 1;
                continue;
            }
            _ => {}
        }
        if let Err(e) = std::fs::create_dir_all(&dir).and_then(|()| std::fs::write(&path, &s.data))
        {
            eprintln!("seed_corpus: {}: {e}", path.display());
            println!("seed_corpus: FAIL");
            return ExitCode::from(2);
        }
        written += 1;
    }
    let ok = changed == 0;
    println!(
        "seed_corpus: {} seeds={} written={written} unchanged={same} differing={changed}",
        if ok { "PASS" } else { "FAIL" },
        seeds.len()
    );
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

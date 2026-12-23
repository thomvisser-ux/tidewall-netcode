//! The committed corpus and its differential replay (CONTRACTS.md C9; SPEC M1 exit 3).
//!
//! The corpus lives at `fuzz/corpus/<target name>/`, one file per input, each file the
//! target's payload (no target byte). A replay runs every input on both sides, and reports
//! per target what it reached (verdict classes and per-event codes) and every divergence,
//! sorting those a canary build planted from real ones.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use netcore_proto::base::ErrorCode;

use crate::canary::Canary;
use crate::diff::{self, Divergence, StepError};
use crate::oracle::Oracle;
use crate::target::{Class, Target};

/// A corpus that cannot be read.
#[derive(Debug)]
pub enum CorpusError {
    /// A directory or file could not be read.
    Io(PathBuf, std::io::Error),
    /// A directory under the corpus root names no target.
    UnknownTarget(PathBuf),
}

impl ErrorCode for CorpusError {
    fn code(&self) -> u16 {
        match self {
            Self::Io(..) => 0x2160,
            Self::UnknownTarget(_) => 0x2161,
        }
    }
}

impl fmt::Display for CorpusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(p, e) => write!(f, "{}: {e}", p.display()),
            Self::UnknownTarget(p) => write!(f, "{}: no C9 target has this name", p.display()),
        }
    }
}

impl std::error::Error for CorpusError {}

/// One corpus input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Input {
    /// Its target.
    pub target: Target,
    /// Where it was read from.
    pub path: PathBuf,
    /// The payload.
    pub data: Vec<u8>,
}

/// The corpus root of the repository at `repo_root`.
#[must_use]
pub fn root(repo_root: &Path) -> PathBuf {
    repo_root.join("fuzz/corpus")
}

fn read_dir_sorted(dir: &Path) -> Result<Vec<PathBuf>, CorpusError> {
    let mut paths = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| CorpusError::Io(dir.to_path_buf(), e))? {
        let entry = entry.map_err(|e| CorpusError::Io(dir.to_path_buf(), e))?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

/// Reads every file of `dir` as an input for `target`, in name order.
///
/// # Errors
/// [`CorpusError::Io`].
pub fn load_target_dir(target: Target, dir: &Path) -> Result<Vec<Input>, CorpusError> {
    let mut inputs = Vec::new();
    for path in read_dir_sorted(dir)? {
        if path.is_file() {
            let data = std::fs::read(&path).map_err(|e| CorpusError::Io(path.clone(), e))?;
            inputs.push(Input { target, path, data });
        }
    }
    Ok(inputs)
}

/// Reads a whole corpus root: one directory per target, each named by the target.
///
/// # Errors
/// [`CorpusError`]; a directory naming no target is refused, so a misspelt directory is
/// never silently skipped.
pub fn load_root(root: &Path) -> Result<Vec<Input>, CorpusError> {
    let mut inputs = Vec::new();
    for dir in read_dir_sorted(root)? {
        if !dir.is_dir() {
            continue;
        }
        let target = dir
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(Target::from_name)
            .ok_or_else(|| CorpusError::UnknownTarget(dir.clone()))?;
        inputs.extend(load_target_dir(target, &dir)?);
    }
    Ok(inputs)
}

/// A divergence the replay found.
#[derive(Clone, Debug)]
pub struct Found {
    /// The input.
    pub path: PathBuf,
    /// How the sides differ.
    pub divergence: Divergence,
    /// The canary this build planted for it, if any.
    pub canary: Option<Canary>,
}

/// What a replay saw for one target.
#[derive(Clone, Debug, Default)]
pub struct TargetReport {
    /// Inputs run.
    pub inputs: usize,
    /// The honest verdict classes reached (before any canary).
    pub classes: BTreeSet<Class>,
    /// The per-event codes reached (honest).
    pub codes: BTreeSet<u8>,
    /// Divergences with no canary planted: real ones.
    pub real: Vec<Found>,
    /// Canaries planted and caught.
    pub caught: BTreeSet<Canary>,
    /// Canaries planted and NOT caught: the comparison is not live.
    pub missed: Vec<(PathBuf, Canary)>,
}

impl TargetReport {
    /// The classes and codes `target` must reach and this replay did not (C9 › Liveness).
    #[must_use]
    pub fn unreached(&self, target: Target) -> Vec<String> {
        let mut missing = Vec::new();
        for class in [Class::Accept, Class::Reject] {
            // Every target can reject; a trace target accepts every payload that parses.
            if !self.classes.contains(&class) {
                missing.push(format!("{class:?}"));
            }
        }
        for code in target.codes() {
            if !self.codes.contains(code) {
                missing.push(format!("code {code}"));
            }
        }
        missing
    }
}

/// Replays `inputs` on both sides.
///
/// # Errors
/// [`StepError`]: a side failed the run.
pub fn replay(
    oracle: &mut Oracle,
    inputs: &[Input],
) -> Result<BTreeMap<Target, TargetReport>, (PathBuf, StepError)> {
    let mut reports: BTreeMap<Target, TargetReport> = BTreeMap::new();
    for input in inputs {
        let step =
            diff::step(oracle, input.target, &input.data).map_err(|e| (input.path.clone(), e))?;
        let r = reports.entry(input.target).or_default();
        r.inputs += 1;
        r.classes.insert(step.rust.honest.class);
        r.codes.extend(step.rust.codes.iter().copied());
        match (step.rust.planted, step.result) {
            (None, Ok(())) => {}
            (None, Err(divergence)) => r.real.push(Found {
                path: input.path.clone(),
                divergence,
                canary: None,
            }),
            (Some(c), Err(_)) => {
                r.caught.insert(c);
            }
            (Some(c), Ok(())) => r.missed.push((input.path.clone(), c)),
        }
    }
    Ok(reports)
}

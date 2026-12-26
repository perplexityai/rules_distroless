//! Finds the packages to install.
//!
//! The solver translates the problem to boolean variables, and searches a solution like a
//! SAT solver (CDCL): it tries the preferred candidate of a dependency, and after a
//! conflict it learns a clause that excludes the reason for it. Unlike with plain
//! backtracking, it never fails in the same way twice.
//!
//! A package has the variable "installed", and one variable for each scope that needs it.
//! The scope tells which suites its dependencies can come from.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::index::{Index, Package};
use crate::control::{Clause as Alternatives, Relation, Stanza, parse_clauses};
use crate::err;
use crate::util::{Context, Error, Result};

/// Applies to a requested package and all of its dependencies.
#[derive(PartialEq)]
pub struct Scope {
    /// All suites, if it is empty.
    pub suites: Vec<String>,
    pub transitive: bool,
}

impl Scope {
    pub fn allows(&self, p: &Package) -> bool {
        self.suites.is_empty() || self.suites.contains(&p.suite)
    }
}

/// A requested package for a single architecture.
pub struct Requested {
    pub relation: Relation,
    /// Its position in the list of scopes.
    pub scope: usize,
}

/// The solution for an architecture.
#[derive(Default)]
pub struct Selection {
    pub packages: Vec<usize>,
    pub depends: HashMap<usize, Vec<usize>>,
    pub roots: Vec<usize>,
    pub warnings: Vec<String>,
}

#[derive(Clone, Copy, PartialEq)]
enum Subject {
    Installed(usize),
    /// A package that a scope needs.
    Needed(usize, usize),
    /// The problem of this clause is ignored.
    Ignored(usize),
}

struct Variable {
    subject: Subject,
    /// Not there if it is not known yet.
    value: Option<bool>,
    level: usize,
    /// The clause that made the value necessary. A decision has none.
    reason: Option<usize>,
    /// The position in the trail.
    pos: usize,
    /// The clauses that have the variable.
    occurs: Vec<usize>,
    /// Whether the clauses for the dependencies exist.
    expanded: bool,
    needs: Vec<usize>,
}

/// A variable, or its negation.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Literal {
    negated: bool,
    var: usize,
}

fn yes(var: usize) -> Literal {
    Literal {
        negated: false,
        var,
    }
}

fn no(var: usize) -> Literal {
    Literal { negated: true, var }
}

/// One of the literals is true.
#[derive(Default)]
struct Clause {
    literals: Vec<Literal>,
    /// The variables to choose from, with the preferred first. It is empty for clauses
    /// that only forbid something.
    options: Vec<usize>,
    /// Explains the clause.
    text: String,
    /// The clauses that a learned clause follows from.
    from: Vec<usize>,
}

struct Solver<'a> {
    index: &'a Index,
    arch: &'a str,
    scopes: &'a [Scope],
    requests: &'a [Requested],
    allow_unmet: bool,
    allow_conflicts: bool,

    vars: Vec<Variable>,
    installed: HashMap<usize, usize>,
    needed: HashMap<(usize, usize), usize>,
    /// The variables "installed" by name.
    names: HashMap<&'a str, Vec<usize>>,
    clauses: Vec<Clause>,
    /// Clauses with options. Those with a single name are first.
    choices: [Vec<usize>; 2],
    trail: Vec<usize>,
    /// The first variable of the trail that is not propagated.
    head: usize,
    level: usize,
    pairs: HashSet<(usize, usize)>,
}

/// Stops a search that is too hard. Real repositories need a few.
const MAX_CONFLICTS: usize = 20000;

/// Why there is no solution.
enum Failure {
    /// The requests exclude each other.
    Unsolvable(Error),
    Other(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::Other(e)
    }
}

impl<'a> Solver<'a> {
    fn value(&self, l: Literal) -> Option<bool> {
        self.vars[l.var].value.map(|value| value != l.negated)
    }

    fn package(&self, var: usize) -> Option<usize> {
        match self.vars[var].subject {
            Subject::Installed(p) | Subject::Needed(p, _) => Some(p),
            Subject::Ignored(_) => None,
        }
    }

    fn new_variable(&mut self, subject: Subject) -> usize {
        self.vars.push(Variable {
            subject,
            value: None,
            level: 0,
            reason: None,
            pos: 0,
            occurs: Vec::new(),
            expanded: false,
            needs: Vec::new(),
        });
        self.vars.len() - 1
    }

    /// Returns the variable that a package is installed.
    fn installed(&mut self, p: usize) -> usize {
        if let Some(&var) = self.installed.get(&p) {
            return var;
        }
        let var = self.new_variable(Subject::Installed(p));
        self.installed.insert(p, var);
        let name = self.index[p].name.as_str();
        for other in self.names.get(name).cloned().unwrap_or_default() {
            self.add(Clause {
                literals: vec![no(var), no(other)],
                text: format!("only one version of {name} can be installed"),
                ..Clause::default()
            });
        }
        self.names.entry(name).or_default().push(var);
        var
    }

    /// Returns the variable that a package is needed in a scope.
    fn needed(&mut self, p: usize, scope: usize) -> usize {
        if let Some(&var) = self.needed.get(&(p, scope)) {
            return var;
        }
        let installed = self.installed(p);
        let var = self.new_variable(Subject::Needed(p, scope));
        self.needed.insert((p, scope), var);
        self.add(Clause {
            literals: vec![no(var), yes(installed)],
            ..Clause::default()
        });
        var
    }

    fn add(&mut self, c: Clause) -> usize {
        let id = self.clauses.len();
        for l in &c.literals {
            self.vars[l.var].occurs.push(id);
        }
        self.clauses.push(c);
        id
    }

    fn assign(&mut self, l: Literal, reason: Option<usize>) {
        let v = &mut self.vars[l.var];
        v.value = Some(!l.negated);
        v.level = self.level;
        v.reason = reason;
        v.pos = self.trail.len();
        self.trail.push(l.var);
    }

    /// Assigns the last open literal of a clause. Returns false if there is none, and the
    /// clause is not met.
    fn check(&mut self, c: usize) -> bool {
        let mut open = None;
        let mut n = 0;
        for &l in &self.clauses[c].literals {
            match self.value(l) {
                Some(true) => return true,
                Some(false) => {}
                None => {
                    open = Some(l);
                    n += 1;
                }
            }
        }
        if let (Some(open), 1) = (open, n) {
            self.assign(open, Some(c));
        }
        n > 0
    }

    /// Assigns everything that follows from the values so far. Returns a clause that is not
    /// met, if there is one.
    fn propagate(&mut self) -> Result<Option<usize>> {
        while let Some(&var) = self.trail.get(self.head) {
            self.head += 1;
            let v = &mut self.vars[var];
            if v.value == Some(true) && !v.expanded {
                v.expanded = true;
                let before = self.clauses.len();
                self.expand(var)?;
                for c in before..self.clauses.len() {
                    if !self.check(c) {
                        return Ok(Some(c));
                    }
                }
            }
            for i in 0..self.vars[var].occurs.len() {
                let c = self.vars[var].occurs[i];
                if !self.check(c) {
                    return Ok(Some(c));
                }
            }
        }
        Ok(None)
    }

    /// Adds the clauses that follow from a package.
    fn expand(&mut self, var: usize) -> Result<()> {
        let (package, scope) = match self.vars[var].subject {
            Subject::Installed(p) => return self.expand_conflicts(var, p),
            Subject::Needed(p, scope) => (p, scope),
            Subject::Ignored(_) => return Ok(()),
        };
        if !self.scopes[scope].transitive {
            return Ok(());
        }
        let stanza = self.index.stanza(package)?;
        for field in ["Pre-Depends", "Depends"] {
            for mut wanted in self.clauses_of(package, &stanza, field)? {
                wanted.0.retain(|r| r.applies_to(self.arch));
                if wanted.0.is_empty() {
                    continue;
                }
                let mut c = self.choice(&wanted, scope, false);
                c.text = format!("{} depends on {wanted}", self.index[package]);
                if c.options.is_empty() {
                    c.text += &self.why_missing(&wanted, scope);
                }
                if self.allow_unmet {
                    c.options
                        .push(self.new_variable(Subject::Ignored(self.clauses.len())));
                }
                c.literals = vec![no(var)];
                c.literals.extend(c.options.iter().map(|&o| yes(o)));
                let c = self.add_choice(c);
                self.vars[var].needs.push(c);
            }
        }
        Ok(())
    }

    fn clauses_of(
        &self,
        package: usize,
        stanza: &Stanza,
        field: &str,
    ) -> Result<Vec<Alternatives>> {
        parse_clauses(stanza.get(field))
            .with_context(|| format!("package {}: {field}", self.index[package]))
    }

    fn expand_conflicts(&mut self, var: usize, package: usize) -> Result<()> {
        let index = self.index;
        let p = &index[package];
        let stanza = index.stanza(package)?;
        for (field, verb) in [("Conflicts", "conflicts with"), ("Breaks", "breaks")] {
            for r in self
                .clauses_of(package, &stanza, field)?
                .iter()
                .flat_map(|clause| &clause.0)
            {
                if !r.applies_to(self.arch) {
                    continue;
                }
                for other in index.candidates(self.arch, r) {
                    let o = &index[other];
                    // A package can provide what it conflicts with.
                    if o.name == p.name {
                        continue;
                    }
                    let other = self.installed(other);
                    if !self.pairs.insert((var.min(other), var.max(other))) {
                        continue;
                    }
                    let how = if r.name == o.name { "is" } else { "provides" };
                    let mut literals = vec![no(var), no(other)];
                    if self.allow_conflicts {
                        literals.push(yes(self.new_variable(Subject::Ignored(self.clauses.len()))));
                    }
                    self.add(Clause {
                        literals,
                        text: format!("{p} {verb} {r}, which {o} {how}"),
                        ..Clause::default()
                    });
                }
            }
        }
        Ok(())
    }

    /// Makes a clause whose options are the candidates of the alternatives.
    fn choice(&mut self, alternatives: &Alternatives, scope: usize, root: bool) -> Clause {
        let index = self.index;
        let mut c = Clause::default();
        let mut other = Vec::new();
        let mut seen = HashSet::new();
        for r in &alternatives.0 {
            for p in index.candidates(self.arch, r) {
                if !seen.insert(p) {
                    continue;
                }
                if self.scopes[scope].allows(&index[p]) {
                    c.options.push(self.needed(p, scope));
                } else if !root {
                    other.push(p);
                }
            }
        }
        // As in apt, a request is for the package itself, and not for another one that
        // provides its name.
        let has_name = |&o: &usize| {
            let p = self.package(o).map(|p| &index[p].name);
            p.is_some_and(|name| alternatives.0.iter().any(|r| r.name == *name))
        };
        if root && c.options.iter().any(has_name) {
            c.options.retain(has_name);
        }
        // Only one version of a package can be installed. If another request has one from
        // its own suites, a dependency can use the same.
        for p in other {
            if self
                .requests
                .iter()
                .any(|r| self.scopes[r.scope].allows(&index[p]))
            {
                c.options.push(self.needed(p, scope));
            }
        }
        c
    }

    fn add_choice(&mut self, c: Clause) -> usize {
        let packages = c.options.iter().filter_map(|&o| self.package(o));
        let names: HashSet<&str> = packages.map(|p| self.index[p].name.as_str()).collect();
        // Versions of the same package are not a real choice. Others are left for later,
        // when another package may have answered them already.
        let i = usize::from(names.len() > 1);
        let id = self.add(c);
        self.choices[i].push(id);
        id
    }

    /// Explains why a dependency has no candidates.
    fn why_missing(&self, alternatives: &Alternatives, scope: usize) -> String {
        let versions = alternatives
            .0
            .iter()
            .flat_map(|r| self.index.versions(self.arch, &r.name));
        let have: Vec<String> = versions.map(|&p| self.index[p].to_string()).collect();
        let suites = &self.scopes[scope].suites;
        let mut result = if suites.is_empty() {
            ", but no suite has it".into()
        } else {
            format!(", but none of the suites {} has it", suites.join(", "))
        };
        if !have.is_empty() {
            result += &format!("; available: {}", have.join(", "));
        }
        result
    }

    /// Picks an option for the next clause that needs one. Returns false if there is no
    /// such clause, so that the search is done.
    fn decide(&mut self) -> bool {
        let next = self.choices.iter().flatten().find_map(|&c| {
            let c = &self.clauses[c];
            if c.literals.iter().any(|&l| self.value(l) == Some(true)) {
                return None;
            }
            // The first literal is the negated owner, if there is one.
            if c.literals.len() > c.options.len() && self.value(c.literals[0]).is_none() {
                return None;
            }
            let open = || {
                c.options
                    .iter()
                    .copied()
                    .filter(|&o| self.vars[o].value.is_none())
            };
            // Another scope may have it already.
            let is_installed = |o: &usize| {
                let var = self.package(*o).and_then(|p| self.installed.get(&p));
                var.is_some_and(|&var| self.vars[var].value == Some(true))
            };
            open().find(is_installed).or_else(|| open().next())
        });
        let Some(best) = next else {
            return false;
        };
        self.level += 1;
        self.assign(yes(best), None);
        true
    }

    fn backtrack(&mut self, level: usize) {
        while let Some(&var) = self.trail.last() {
            let v = &mut self.vars[var];
            if v.level <= level {
                break;
            }
            v.value = None;
            v.reason = None;
            self.trail.pop();
        }
        self.level = level;
        self.head = self.head.min(self.trail.len());
    }

    /// Finds the reason for a conflict, and goes back to where it was made. If there is no
    /// way to avoid it, this returns the clauses that it follows from.
    fn learn(&mut self, conflict: usize) -> Result<(), Vec<usize>> {
        let mut from = vec![conflict];
        let mut literals: BTreeSet<Literal> =
            self.clauses[conflict].literals.iter().copied().collect();
        loop {
            let level = |l: &Literal| self.vars[l.var].level;
            let top = literals.iter().map(level).max().unwrap_or(0);
            let last = literals
                .iter()
                .filter(|l| level(l) == top)
                .max_by_key(|l| self.vars[l.var].pos);
            let Some(&last) = last else {
                return Err(from);
            };
            if top > 0 && literals.iter().filter(|l| level(l) == top).count() == 1 {
                let second = literals
                    .iter()
                    .map(level)
                    .filter(|&level| level < top)
                    .max()
                    .unwrap_or(0);
                self.backtrack(second);
                self.add(Clause {
                    literals: literals.into_iter().collect(),
                    from,
                    ..Clause::default()
                });
                return Ok(());
            }
            // Replace the last literal with the reason for its value. A decision is the
            // first of its level, so it is never the last of several.
            let reason = self.vars[last.var].reason.expect("the value has a reason");
            from.push(reason);
            literals.remove(&last);
            literals.extend(
                self.clauses[reason]
                    .literals
                    .iter()
                    .filter(|l| l.var != last.var),
            );
        }
    }

    /// Lists the original clauses that a conflict follows from.
    fn explain(&self, from: Vec<usize>) -> Error {
        let mut seen = BTreeSet::new();
        let mut open = from;
        while let Some(c) = open.pop() {
            if seen.insert(c) {
                open.extend(&self.clauses[c].from);
            }
        }
        let mut reasons: Vec<&str> = Vec::new();
        for c in seen {
            let text = self.clauses[c].text.as_str();
            if !text.is_empty() && !reasons.contains(&text) {
                reasons.push(text);
            }
        }
        const LIMIT: usize = 25;
        let mut msg = String::from("the dependencies cannot be met, because:");
        for reason in reasons.iter().take(LIMIT) {
            msg += &format!("\n  - {reason}");
        }
        if reasons.len() > LIMIT {
            msg += &format!("\n  - ... and {} more", reasons.len() - LIMIT);
        }
        Error::new(msg)
    }

    /// Searches a solution for the requests that were added.
    fn run(&mut self) -> Result<(), Failure> {
        for _ in 0..=MAX_CONFLICTS {
            // Going back can undo what follows from an earlier level, so check all.
            let mut conflict = (0..self.clauses.len()).find(|&c| !self.check(c));
            let conflict = loop {
                if let Some(c) = conflict {
                    break c;
                }
                conflict = self.propagate()?;
                if conflict.is_none() && !self.decide() {
                    return Ok(());
                }
            };
            self.learn(conflict)
                .map_err(|from| Failure::Unsolvable(self.explain(from)))?;
        }
        Err(err!(
            "the search for a solution takes too long; request exact versions to make it easier"
        )
        .into())
    }
}

/// Collects what the solution needs. Later choices can make an earlier one superfluous.
struct Collector<'a> {
    solver: &'a Solver<'a>,
    result: Selection,
    installed: HashSet<usize>,
    visited: HashSet<usize>,
}

impl Collector<'_> {
    fn warn(&mut self, clause: usize) {
        let text = &self.solver.clauses[clause].text;
        if !self.result.warnings.contains(text) {
            self.result.warnings.push(text.clone());
        }
    }

    /// Returns the package that meets a clause.
    fn visit(&mut self, clause: usize) -> Option<usize> {
        let solver = self.solver;
        let options = &solver.clauses[clause].options;
        let chosen = options
            .iter()
            .find(|&&o| solver.vars[o].value == Some(true));
        let &var = chosen.expect("the solver leaves no clause open");
        let Some(p) = solver.package(var) else {
            self.warn(clause);
            return None;
        };
        if !self.visited.insert(var) {
            return Some(p);
        }
        if self.installed.insert(p) {
            self.result.packages.push(p);
        }
        for &need in &solver.vars[var].needs {
            if let Some(d) = self.visit(need).filter(|&d| d != p) {
                let depends = self.result.depends.entry(p).or_default();
                if !depends.contains(&d) {
                    depends.push(d);
                }
            }
        }
        Some(p)
    }
}

fn solve_once(
    index: &Index,
    arch: &str,
    scopes: &[Scope],
    requests: &[Requested],
    [allow_unmet, allow_conflicts]: [bool; 2],
) -> Result<Selection, Failure> {
    let mut s = Solver {
        index,
        arch,
        scopes,
        requests,
        allow_unmet,
        allow_conflicts,
        vars: Vec::new(),
        installed: HashMap::new(),
        needed: HashMap::new(),
        names: HashMap::new(),
        clauses: Vec::new(),
        choices: Default::default(),
        trail: Vec::new(),
        head: 0,
        level: 0,
        pairs: HashSet::new(),
    };
    let mut roots = Vec::new();
    for r in requests {
        let alternatives = Alternatives(vec![r.relation.clone()]);
        let mut c = s.choice(&alternatives, r.scope, true);
        c.text = format!("the manifest has {}", r.relation);
        if c.options.is_empty() {
            return Err(err!("{}{}", c.text, s.why_missing(&alternatives, r.scope)).into());
        }
        c.literals = c.options.iter().map(|&o| yes(o)).collect();
        roots.push(s.add_choice(c));
    }
    s.run()?;

    let mut c = Collector {
        solver: &s,
        result: Selection::default(),
        installed: HashSet::new(),
        visited: HashSet::new(),
    };
    for (r, &clause) in requests.iter().zip(&roots) {
        let Some(p) = c.visit(clause) else { continue };
        if !c.result.roots.contains(&p) {
            c.result.roots.push(p);
        }
        let best = s.package(s.clauses[clause].options[0]).unwrap_or(p);
        let (chosen, best_package) = (&index[p], &index[best]);
        if best != p && best_package.name == chosen.name {
            c.result.warnings.push(format!(
                "{} uses {chosen}, because the dependencies of {best_package} cannot be met",
                r.relation
            ));
        }
    }
    for (id, clause) in s.clauses.iter().enumerate() {
        let &[a, b, ignored] = clause.literals.as_slice() else {
            continue;
        };
        let is_installed = |l: Literal| s.package(l.var).is_some_and(|p| c.installed.contains(&p));
        let v = &s.vars[ignored.var];
        if clause.options.is_empty()
            && v.subject == Subject::Ignored(id)
            && v.value == Some(true)
            && is_installed(a)
            && is_installed(b)
        {
            c.warn(id);
        }
    }
    let mut result = c.result;
    for list in [&mut result.packages, &mut result.roots]
        .into_iter()
        .chain(result.depends.values_mut())
    {
        list.sort_by_cached_key(|&p| index[p].id());
    }
    Ok(result)
}

/// Finds the packages to install. It only ignores a problem if the options allow that, and
/// there is no solution without it.
pub fn solve(
    index: &Index,
    arch: &str,
    scopes: &[Scope],
    requests: &[Requested],
    strict: bool,
    allow_conflicts: bool,
) -> Result<Selection> {
    let mut first = None;
    for relaxed @ [unmet, conflicts] in [[false, false], [true, false], [false, true], [true, true]]
    {
        if unmet && strict || conflicts && !allow_conflicts {
            continue;
        }
        match solve_once(index, arch, scopes, requests, relaxed) {
            Ok(result) => return Ok(result),
            Err(Failure::Other(e)) => return Err(e),
            Err(Failure::Unsolvable(e)) => {
                first.get_or_insert(e);
            }
        }
    }
    match first {
        Some(e) => Err(e),
        None => unreachable!("the first attempt is always made"),
    }
}

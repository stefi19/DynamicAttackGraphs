//! Queries on one completed epoch. All alternatives belong to the slice,
//! including back edges. A witness uses strictly decreasing proof ranks.
use crate::{
    DerivationStep, DifferentialEngine, ExplanationTree, Fact, GraphDelta, Grounding,
    JustificationGraph,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write;

pub(crate) fn derived(key: &Fact) -> bool {
    matches!(
        key,
        Fact::EffectiveAccess { .. }
            | Fact::ExecCode { .. }
            | Fact::OwnsMachine { .. }
            | Fact::GoalReached { .. }
    )
}

pub(crate) fn slice(
    root: &Fact,
    incoming: impl Fn(&Fact) -> Vec<Grounding>,
) -> BTreeSet<Grounding> {
    let mut work = vec![root.clone()];
    let mut seen = BTreeSet::new();
    let mut result = BTreeSet::new();
    while let Some(key) = work.pop() {
        if !seen.insert(key.clone()) {
            continue;
        }
        for app in incoming(&key) {
            work.extend(app.premises().into_iter().filter(derived));
            result.insert(app);
        }
    }
    result
}

impl JustificationGraph {
    pub fn goal_slice(&self, root: &Fact) -> BTreeSet<Grounding> {
        slice(root, |key| self.incoming(key).cloned().collect())
    }

    /// Return one finite proof of a derived root. FIFO gives increasing
    /// height. Only previously settled premises can enable a choice.
    pub fn explain_one(&self, root: &Fact) -> Option<ExplanationTree> {
        let apps = self.goal_slice(root);
        let mut waiting: BTreeMap<Fact, Vec<&Grounding>> = BTreeMap::new();
        let mut remaining = BTreeMap::new();
        let mut ready = VecDeque::new();
        for app in &apps {
            let mut count = 0usize;
            for p in app.premises().into_iter().filter(derived) {
                waiting.entry(p).or_default().push(app);
                count += 1;
            }
            if count == 0 {
                ready.push_back(app);
            }
            remaining.insert(app, count);
        }
        let mut chosen = BTreeMap::new();
        while let Some(app) = ready.pop_front() {
            let head = app.head();
            if chosen.contains_key(&head) {
                continue;
            }
            chosen.insert(head.clone(), app);
            if &head == root {
                break;
            }
            for next in waiting.remove(&head).unwrap_or_default() {
                let n = remaining.get_mut(next).unwrap();
                *n -= 1;
                if *n == 0 {
                    ready.push_back(next);
                }
            }
        }
        fn tree(f: Fact, chosen: &BTreeMap<Fact, &Grounding>) -> ExplanationTree {
            if !derived(&f) {
                return ExplanationTree::leaf(f);
            }
            let app = chosen[&f];
            let children = app
                .premises()
                .into_iter()
                .map(|p| tree(p, chosen))
                .collect();
            let mut rule = format!("{:?}", app.rule());
            if let Some(key) = app.absent() {
                write!(rule, " unless {key}").unwrap();
            }
            ExplanationTree::derived(f, DerivationStep::new(rule, app.premises()), children)
        }
        chosen
            .contains_key(root)
            .then(|| tree(root.clone(), &chosen))
    }
}

impl DifferentialEngine {
    /// None means no previous explicit epoch. An empty slice means false
    /// for a derived goal in that epoch.
    pub fn diff_goal(&self, root: &Fact) -> Option<GraphDelta> {
        let graph = self.graph()?;
        if self.last_delta().epoch == 0 {
            return None;
        }
        let delta = &self.last_delta().justifications;
        let mut restored: BTreeMap<Fact, Vec<Grounding>> = BTreeMap::new();
        for j in &delta.removed {
            restored.entry(j.head()).or_default().push(j.clone());
        }
        let before = slice(root, |key| {
            graph
                .incoming(key)
                .filter(|j| !delta.added.contains(*j))
                .chain(restored.get(key).into_iter().flatten())
                .cloned()
                .collect()
        });
        Some(GraphDelta::between(&before, &graph.goal_slice(root)))
    }
}

/// DOT identifiers encode structural keys, never display labels or iteration positions.
pub fn graph_dot<'a>(apps: impl IntoIterator<Item = &'a Grounding>) -> String {
    render(apps.into_iter().map(|j| (j, "black")))
}
impl GraphDelta {
    pub fn to_dot(&self) -> String {
        render(
            self.added
                .iter()
                .map(|j| (j, "forestgreen"))
                .chain(self.removed.iter().map(|j| (j, "firebrick"))),
        )
    }
}

fn render<'a>(items: impl Iterator<Item = (&'a Grounding, &'static str)>) -> String {
    fn quote(value: &str) -> String {
        format!(
            "\"{}\"",
            value
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r")
        )
    }
    fn node(out: &mut String, f: &Fact) -> String {
        let id = quote(&format!("fact {f:?}"));
        writeln!(out, "{id} [label={}];", quote(&f.to_string())).unwrap();
        id
    }
    let mut out = String::from("digraph provenance {\nrankdir=LR;\n");
    for (app, color) in items {
        let id = quote(&format!("application {app:?}"));
        writeln!(
            out,
            "{id} [shape=box,label=\"{:?}\",color={color}];",
            app.rule()
        )
        .unwrap();
        let h = node(&mut out, &app.head());
        writeln!(out, "{id} -> {h} [color={color}];").unwrap();
        for p in app.premises() {
            let key = node(&mut out, &p);
            writeln!(out, "{key} -> {id} [color={color}];").unwrap();
        }
        if let Some(g) = app.absent() {
            let key = node(&mut out, &g);
            writeln!(
                out,
                "{key} -> {id} [label=\"absent\",style=dashed,color={color}];"
            )
            .unwrap();
        }
    }
    out.push_str("}\n");
    out
}

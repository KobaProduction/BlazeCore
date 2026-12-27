use super::{GroupKey, PlanError, Program, Selection, Stage};
use std::collections::HashMap;

pub fn dependencies(program: &Program) -> Vec<GroupKey> {
    let mut values = Vec::new();
    extend_dependencies(program, &mut values);
    values
}
pub fn extend_dependencies(program: &Program, values: &mut Vec<GroupKey>) {
    for stage in &program.stages {
        let selections = match stage {
            Stage::Single(selection) => core::slice::from_ref(selection),
            Stage::Pool(selections) => selections.as_slice(),
        };
        for selection in selections {
            collect_dependencies(selection, values);
        }
    }
}
fn collect_dependencies(selection: &Selection, values: &mut Vec<GroupKey>) {
    match selection {
        Selection::Reference(key) => values.push(key.clone()),
        Selection::Leaf(leaf) => {
            if let Some(carrier) = &leaf.carrier {
                extend_dependencies(carrier, values);
            }
        }
    }
}

type Dependencies = HashMap<GroupKey, Vec<GroupKey>>;

struct PendingGroups {
    degree: HashMap<GroupKey, usize>,
    dependents: Dependencies,
}

impl PendingGroups {
    fn new(dependencies: &Dependencies) -> Result<Self, PlanError> {
        let mut pending = Self {
            degree: HashMap::with_capacity(dependencies.len()),
            dependents: HashMap::new(),
        };
        for (group, refs) in dependencies {
            pending.degree.insert(group.clone(), refs.len());
            pending.index_group(group, refs, dependencies)?;
        }
        Ok(pending)
    }

    fn index_group(
        &mut self,
        group: &GroupKey,
        refs: &[GroupKey],
        known: &Dependencies,
    ) -> Result<(), PlanError> {
        for dependency in refs {
            if !known.contains_key(dependency) {
                return Err(PlanError::UnknownDependency {
                    group: group.clone(),
                    dependency: dependency.clone(),
                });
            }
            self.dependents
                .entry(dependency.clone())
                .or_default()
                .push(group.clone());
        }
        Ok(())
    }

    fn release(&mut self, key: &GroupKey, queue: &mut Vec<GroupKey>) {
        for dependent in self.dependents.get(key).into_iter().flatten() {
            let count = self.degree.get_mut(dependent).expect("indexed dependent");
            *count -= 1;
            if *count == 0 {
                queue.push(dependent.clone());
            }
        }
    }

    fn ready(&self) -> Vec<GroupKey> {
        self.degree
            .iter()
            .filter(|(_, count)| **count == 0)
            .map(|(key, _)| key.clone())
            .collect()
    }
}

pub fn topological_order(dependencies: &Dependencies) -> Result<Vec<GroupKey>, PlanError> {
    let mut pending = PendingGroups::new(dependencies)?;
    let mut queue = pending.ready();
    let mut result = Vec::with_capacity(dependencies.len());
    while let Some(key) = queue.pop() {
        pending.release(&key, &mut queue);
        result.push(key);
    }
    if result.len() != dependencies.len() {
        let blocked = dependencies.keys().filter(|key| pending.degree[*key] > 0);
        return Err(PlanError::Cycle(blocked.cloned().collect()));
    }
    Ok(result)
}

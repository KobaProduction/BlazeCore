//! Resolve named groups and discard consumed leaf slots before publishing the catalog.
use super::*;
use crate::config::ClientGroupMember;

type Sources = HashMap<String, (GroupType, OneOrSome<ClientGroupMember>)>;
type GroupPlans = HashMap<GroupKey, Group>;
type Kinds = HashMap<String, GroupType>;
type Leaves = Box<[Option<DraftClient>]>;

pub(in crate::config) fn compile_groups(
    raw: Sources,
    pems: &NamedPems,
    limits: GlobalLimits,
    browser: &Dialer,
) -> io::Result<Groups> {
    let mut catalog = Catalog::default();
    let (source, kinds) = decode_groups(raw, &mut catalog);
    let compiler = Compiler {
        catalog,
        kinds: &kinds,
        pems,
        limits,
        browser,
    };
    let (plans, leaves) = lower_groups(source, compiler)?;
    Ok(Groups {
        plans,
        leaves,
        kinds,
        browser: browser.clone(),
        profiled_direct: Default::default(),
        anti_dpi_profiles: Default::default(),
    })
}

fn lower_groups(
    source: GroupPlans,
    mut compiler: Compiler<'_>,
) -> io::Result<(ExpandedGroups, Leaves)> {
    if compiler.catalog.local.len() > MAX_NAMED_GROUP_NODES {
        return Err(plan_error(PlanError::NamedGroupNodeLimit));
    }
    let expanded = compile_plan::expand_groups(source, &mut compiler).map_err(compile_error)?;
    let plans = compile_plan::lower_groups(expanded, &mut compiler).map_err(compile_error)?;
    compact_catalog(plans, compiler.catalog.local)
}

fn compact_catalog(
    plans: ExpandedGroups,
    mut slots: Vec<Option<DraftClient>>,
) -> io::Result<(ExpandedGroups, Leaves)> {
    let remap = compact_slots(&mut slots);
    let mut plans = plans.into_plans();
    for node in plans.values_mut() {
        remap_keys(node, &remap);
    }
    Ok((
        ExpandedGroups::validate(plans).map_err(plan_error)?,
        slots.into_boxed_slice(),
    ))
}

fn compact_slots(slots: &mut Vec<Option<DraftClient>>) -> Vec<usize> {
    let mut remap = vec![usize::MAX; slots.len()];
    let mut next = 0usize;
    for index in 0..slots.len() {
        if let Some(client) = slots[index].take() {
            debug_assert!(matches!(&client, DraftClient::Ready(_)));
            assert!(
                slots[next].is_none(),
                "compaction only writes consumed slots"
            );
            slots[next] = Some(client);
            remap[index] = next;
            next += 1;
        }
    }
    slots.truncate(next);
    remap
}
fn remap_keys(node: &mut Node<SourceLeafId>, remap: &[usize]) {
    match node {
        Node::Leaf(leaf) => {
            let index = remap[leaf.value.0];
            assert_ne!(
                index,
                usize::MAX,
                "every published key retains a ready binding"
            );
            leaf.value = SourceLeafId(index);
        }
        Node::Choice(choice) => {
            for chain in &mut choice.members {
                for node in &mut chain.stages {
                    remap_keys(node, remap);
                }
            }
        }
    }
}

fn decode_groups(raw: Sources, catalog: &mut Catalog<'_>) -> (GroupPlans, Kinds) {
    let mut kinds = HashMap::new();
    let groups = raw
        .into_iter()
        .map(|(name, (kind, values))| {
            let group = decode_group(name, &kind, values, catalog);
            kinds.insert(group.key.0.clone(), kind);
            (group.key.clone(), group)
        })
        .collect();
    (groups, kinds)
}
fn decode_group(
    name: String,
    kind: &GroupType,
    values: OneOrSome<ClientGroupMember>,
    catalog: &mut Catalog<'_>,
) -> Group {
    let mut labels = Vec::new();
    let mut members = Vec::new();
    for (index, member) in values.into_vec().into_iter().enumerate() {
        labels.push(
            crate::control::catalog::group_member_name(&member)
                .unwrap_or_else(|| format!("{name}-chain-{}", index + 1)),
        );
        members.push(decode_chain(member.into_chain().hops, catalog));
    }
    Group {
        annotate_origin: name != "direct",
        key: GroupKey(name),
        kind: choice_kind(kind),
        labels,
        members,
    }
}

fn choice_kind(kind: &GroupType) -> ChoiceKind {
    match kind {
        GroupType::RoundRobin => ChoiceKind::RoundRobin,
        GroupType::Selector => ChoiceKind::Manual,
        GroupType::UrlTest(_) => ChoiceKind::Automatic,
    }
}

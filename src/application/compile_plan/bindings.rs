use super::*;

pub fn lower<C: LeafCompiler>(
    plan: ExpandedPlan<SourceLeafId>,
    compiler: &mut C,
) -> Result<Chain<C::Binding>, C::Error> {
    lower_chain(plan.into_chain(), compiler)
}
fn lower_chain<C: LeafCompiler>(
    chain: Chain<SourceLeafId>,
    compiler: &mut C,
) -> Result<Chain<C::Binding>, C::Error> {
    let stages = chain
        .stages
        .into_iter()
        .map(|node| lower_node(node, compiler))
        .collect::<Result<_, _>>()?;
    Ok(Chain {
        stages,
        is_list: chain.is_list,
    })
}
fn lower_node<C: LeafCompiler>(
    node: Node<SourceLeafId>,
    compiler: &mut C,
) -> Result<Node<C::Binding>, C::Error> {
    match node {
        Node::Leaf(leaf) => lower_leaf(leaf, compiler),
        Node::Choice(choice) => {
            let members = choice
                .members
                .into_iter()
                .map(|chain| lower_chain(chain, compiler))
                .collect::<Result<_, _>>()?;
            Ok(Node::Choice(Box::new(Choice {
                name: choice.name,
                kind: choice.kind,
                labels: choice.labels,
                members,
            })))
        }
    }
}

pub(super) fn compile_pending<C: LeafCompiler>(
    value: &mut Pending,
    compiler: &mut C,
) -> Result<(), C::Error> {
    let Pending::Leaf(Node::Leaf(leaf)) = value else {
        return Ok(());
    };
    let metrics = leaf.metrics();
    let prepared = compiler.prepare(leaf.value)?;
    let carrier = leaf
        .carrier
        .take()
        .map(|chain| lower_chain(chain, compiler))
        .transpose()?;
    let binding = compiler.finish(prepared, carrier)?;
    *leaf = Leaf::ready(compiler.ready(binding), metrics);
    Ok(())
}
pub(super) fn fork_node<C: LeafCompiler>(
    node: &Node<SourceLeafId>,
    compiler: &mut C,
) -> Result<Node<SourceLeafId>, C::Error> {
    Ok(match node {
        Node::Leaf(leaf) => Node::Leaf(fork_leaf(leaf, compiler)?),
        Node::Choice(choice) => Node::Choice(Box::new(Choice {
            name: choice.name.clone(),
            kind: choice.kind,
            labels: choice.labels.clone(),
            members: choice
                .members
                .iter()
                .map(|chain| fork_chain(chain, compiler))
                .collect::<Result<_, _>>()?,
        })),
    })
}
fn fork_chain<C: LeafCompiler>(
    chain: &Chain<SourceLeafId>,
    compiler: &mut C,
) -> Result<Chain<SourceLeafId>, C::Error> {
    Ok(Chain {
        stages: chain
            .stages
            .iter()
            .map(|node| fork_node(node, compiler))
            .collect::<Result<_, _>>()?,
        is_list: chain.is_list,
    })
}

pub fn lower_groups<C: LeafCompiler>(
    groups: ExpandedGroups,
    compiler: &mut C,
) -> Result<ExpandedGroups, CompileError<C::Error>> {
    let mut ready = HashMap::new();
    // Every named group was expanded before any leaf settings are lowered.
    for (key, node) in groups.into_plans() {
        let binding = lower_node(node, compiler).map_err(CompileError::Leaf)?;
        ready.insert(key, cache_node(binding, compiler));
    }
    Ok(ExpandedGroups::validate(ready)?)
}
fn cache_node<C: LeafCompiler>(node: Node<C::Binding>, compiler: &mut C) -> Node<SourceLeafId> {
    match node {
        Node::Leaf(leaf) => {
            let metrics = leaf.metrics();
            Node::Leaf(Leaf::ready(compiler.ready(leaf.value), metrics))
        }
        Node::Choice(choice) => Node::Choice(Box::new(Choice {
            name: choice.name,
            kind: choice.kind,
            labels: choice.labels,
            members: choice
                .members
                .into_iter()
                .map(|chain| cache_chain(chain, compiler))
                .collect(),
        })),
    }
}

fn lower_leaf<C: LeafCompiler>(
    leaf: Leaf<SourceLeafId>,
    compiler: &mut C,
) -> Result<Node<C::Binding>, C::Error> {
    let metrics = leaf.metrics();
    let prepared = compiler.prepare(leaf.value)?;
    let carrier = leaf
        .carrier
        .map(|chain| lower_chain(chain, compiler))
        .transpose()?;
    Ok(Node::Leaf(Leaf::ready(
        compiler.finish(prepared, carrier)?,
        metrics,
    )))
}
fn fork_leaf<C: LeafCompiler>(
    leaf: &Leaf<SourceLeafId>,
    compiler: &mut C,
) -> Result<Leaf<SourceLeafId>, C::Error> {
    let mut copy = Leaf::ready(compiler.fork(leaf.value)?, leaf.embedded_metrics());
    copy.carrier = leaf
        .carrier
        .as_ref()
        .map(|chain| fork_chain(chain, compiler))
        .transpose()?;
    Ok(copy)
}
fn cache_chain<C: LeafCompiler>(chain: Chain<C::Binding>, compiler: &mut C) -> Chain<SourceLeafId> {
    Chain {
        stages: chain
            .stages
            .into_iter()
            .map(|node| cache_node(node, compiler))
            .collect(),
        is_list: chain.is_list,
    }
}

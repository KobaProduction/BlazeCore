//! Translate source hops and compiled plans without flattening named choices.
use super::*;

pub(super) fn decode_chain(hops: OneOrSome<ClientChainHop>, catalog: &mut Catalog<'_>) -> Program {
    let is_list = matches!(hops, OneOrSome::Some(_));
    let stages = hops
        .into_vec()
        .into_iter()
        .map(|hop| match hop {
            ClientChainHop::Single(value) => Stage::Single(decode_selection(value, catalog)),
            ClientChainHop::Pool(values) => Stage::Pool(
                values
                    .into_vec()
                    .into_iter()
                    .map(|value| decode_selection(value, catalog))
                    .collect(),
            ),
        })
        .collect();
    Program { stages, is_list }
}
fn decode_selection(value: ConfigSelection<ClientConfig>, catalog: &mut Catalog<'_>) -> Selection {
    match value {
        ConfigSelection::GroupName(name) => Selection::Reference(GroupKey(name)),
        ConfigSelection::Config(mut source) => {
            let carrier = match &mut source.protocol {
                ClientProxyConfig::Wireguard(config) => config
                    .peer_client_chain
                    .take()
                    .map(|chain| decode_chain(chain.hops, catalog)),
                _ => None,
            };
            let id = catalog.insert(DraftClient::Pending(source, carrier.is_some()));
            Selection::Leaf(SourceLeaf { id, carrier })
        }
    }
}
pub(super) fn encode_chain(
    chain: Chain<ClientBinding>,
    kinds: &HashMap<String, GroupType>,
    pem_bytes: &mut usize,
) -> ResolvedClientChain {
    let hops = chain
        .stages
        .into_iter()
        .map(|node| encode_node(node, kinds, pem_bytes))
        .collect();
    ChainPlan {
        hops: encode_sequence(hops, chain.is_list),
    }
}
fn encode_node(
    node: Node<ClientBinding>,
    kinds: &HashMap<String, GroupType>,
    pem_bytes: &mut usize,
) -> HopPlan<ResolvedClientConfig> {
    match node {
        Node::Leaf(leaf) => {
            *pem_bytes += leaf.value.pem_bytes;
            HopPlan::Single(leaf.value.client)
        }
        Node::Choice(choice) => HopPlan::Choice(Box::new(ChoicePlan {
            group_type: if choice.name.is_empty() {
                GroupType::RoundRobin
            } else {
                kinds[&choice.name].clone()
            },
            name: choice.name,
            labels: choice.labels,
            members: choice
                .members
                .into_iter()
                .map(|chain| encode_chain(chain, kinds, pem_bytes))
                .collect(),
        })),
    }
}
fn encode_sequence<T>(mut values: Vec<T>, is_list: bool) -> OneOrSome<T> {
    if is_list || values.len() != 1 {
        OneOrSome::Some(values)
    } else {
        OneOrSome::One(values.pop().expect("single sequence has a stage"))
    }
}

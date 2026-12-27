use super::*;
use crate::option_util::OneOrSome;
type Path = Vec<(String, String)>;
struct Expansion<'a> {
    catalog: &'a Catalog,
    count: usize,
}
impl Catalog {
    pub(crate) fn route(&self, name: &str) -> io::Result<ResolvedClientChain> {
        Expansion {
            catalog: self,
            count: 0,
        }
        .route(name, Vec::new(), 0)
    }
    fn alias(&self, name: &str, path: &mut Path) -> Option<String> {
        match self.nodes.get(name) {
            Some(CatalogNode::Group {
                members,
                group_type: GroupType::RoundRobin,
            }) if members.len() == 1
                && !matches!(self.nodes.get(&members[0]), Some(CatalogNode::Chain(chain)) if chain.hops.iter().count() != 1) =>
            {
                path.push((name.to_owned(), members[0].clone()));
                Some(members[0].clone())
            }
            Some(CatalogNode::Chain(chain)) if chain.hops.iter().count() == 1 => {
                let ClientChainHop::Single(selection) = chain.hops.iter().next().unwrap() else {
                    return None;
                };
                Some(member_name(selection))
            }
            _ => None,
        }
    }
    fn skip_aliases(&self, name: &str, path: &mut Path) -> io::Result<String> {
        // Fixed one-hop aliases do not consume composition nodes or recursion depth.
        let mut name = name.to_owned();
        let mut aliases = 0;
        while let Some(next) = self.alias(&name, path) {
            name = next;
            aliases += 1;
            if aliases > self.nodes.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cyclic probe route",
                ));
            }
        }
        Ok(name)
    }
}
impl Expansion<'_> {
    fn charge(&mut self, nodes: usize) -> io::Result<()> {
        self.count = self.count.saturating_add(nodes);
        if self.count > crate::config::composition::MAX_NODES {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, RouteCapacity));
        }
        Ok(())
    }
    fn route(
        &mut self,
        name: &str,
        mut path: Path,
        depth: usize,
    ) -> io::Result<ResolvedClientChain> {
        if depth > 2 * crate::config::composition::MAX_DEPTH {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, RouteCapacity));
        }
        let name = self.catalog.skip_aliases(name, &mut path)?;
        let catalog = self.catalog;
        let hop = match catalog.nodes.get(&name) {
            Some(CatalogNode::Leaf(client)) => self.leaf(name, path, client)?,
            Some(CatalogNode::Group {
                members,
                group_type,
            }) => self.group(name, path, depth, members, group_type)?,
            Some(CatalogNode::Chain(chain)) => return self.chain(chain, path, depth),
            Some(CatalogNode::Reject) => return Err(rejected()),
            None => return Err(missing()),
        };
        Ok(ResolvedClientChain {
            hops: OneOrSome::One(hop),
        })
    }
    fn leaf(
        &mut self,
        name: String,
        path: Path,
        client: &ResolvedClientConfig,
    ) -> io::Result<ResolvedClientHop> {
        self.charge(crate::config::composition::client_nodes(client, 0)?)?;
        let mut client = client.clone();
        client.control = Some(MemberOrigin {
            name: Arc::from(name.as_str()),
            path,
            selection: self.catalog.selection.clone(),
        });
        Ok(ResolvedClientHop::Single(client))
    }
    fn group(
        &mut self,
        name: String,
        path: Path,
        depth: usize,
        members: &[String],
        group_type: &GroupType,
    ) -> io::Result<ResolvedClientHop> {
        let mut branches = Vec::new();
        for member in members {
            let mut path = path.clone();
            path.push((name.to_owned(), member.clone()));
            branches.push(self.route(member, path, depth + 1)?);
        }
        self.charge(1)?;
        Ok(ResolvedClientHop::Choice(Box::new(ResolvedClientChoice {
            name,
            group_type: group_type.clone(),
            labels: members.to_vec(),
            members: branches,
        })))
    }
    fn chain(
        &mut self,
        chain: &ClientChain,
        path: Path,
        depth: usize,
    ) -> io::Result<ResolvedClientChain> {
        let mut hops = Vec::new();
        for hop in chain.hops.iter() {
            self.hop(hop, &path, depth, &mut hops)?;
        }
        Ok(ResolvedClientChain {
            hops: OneOrSome::Some(hops),
        })
    }
    fn hop(
        &mut self,
        hop: &ClientChainHop,
        path: &Path,
        depth: usize,
        hops: &mut Vec<ResolvedClientHop>,
    ) -> io::Result<()> {
        let mut expand = |selection: &ConfigSelection<ClientConfig>| {
            self.route(&member_name(selection), path.clone(), depth + 1)
        };
        match hop {
            ClientChainHop::Single(selection) => {
                hops.extend(expand(selection)?.hops.into_vec());
            }
            ClientChainHop::Pool(pool) => {
                let members = pool
                    .iter()
                    .map(&mut expand)
                    .collect::<io::Result<Vec<_>>>()?;
                self.charge(1)?;
                hops.push(pool_choice(pool.iter().map(member_name).collect(), members));
            }
        }
        Ok(())
    }
}

fn pool_choice(labels: Vec<String>, members: Vec<ResolvedClientChain>) -> ResolvedClientHop {
    ResolvedClientHop::Choice(Box::new(ResolvedClientChoice {
        name: String::new(),
        group_type: GroupType::RoundRobin,
        labels,
        members,
    }))
}
fn rejected() -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, "REJECT cannot carry a probe")
}
fn missing() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotFound,
        "proxy does not exist or cannot carry a probe",
    )
}

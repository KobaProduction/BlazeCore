use std::collections::BTreeSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use futures::TryStreamExt;
use parking_lot::Mutex;
use rtnetlink::packet_route::{
    RouteNetlinkMessage,
    address::{AddressAttribute, AddressFlags, AddressHeaderFlags, AddressMessage},
    link::{LinkAttribute, LinkFlags, LinkMessage},
    route::{RouteAddress, RouteAttribute, RouteFlags, RouteMessage, RouteVia},
};
use rtnetlink::{Handle, RouteMessageBuilder};

use super::routes;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Path {
    index: u32,
    name: String,
    gateway: Option<IpAddr>,
    source: Option<IpAddr>,
    preferred_source: Option<IpAddr>,
    nexthop: Option<u32>,
    metric: u32,
    addresses: BTreeSet<IpAddr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Snapshot([Option<Path>; 2]);

impl Snapshot {
    pub fn available(&self) -> bool {
        self.0.iter().any(Option::is_some)
    }

    fn changed_from(&self, previous: &Self) -> bool {
        self.0
            .iter()
            .zip(&previous.0)
            .any(|(new, old)| match (new, old) {
                (Some(new), Some(old)) => {
                    new.index != old.index
                        || new.name != old.name
                        || new.gateway != old.gateway
                        || new.preferred_source != old.preferred_source
                        // A new privacy address can become preferred while the old source is valid.
                        || old
                            .source
                            .is_some_and(|source| !new.addresses.contains(&source))
                }
                (None, None) => false,
                _ => true,
            })
    }
}

#[derive(Default)]
struct State {
    snapshot: Snapshot,
    disrupted: bool,
}

#[derive(Default)]
pub(super) struct Monitor(Mutex<State>);

impl Monitor {
    pub fn initialize(&self, snapshot: Snapshot) {
        *self.0.lock() = State {
            snapshot,
            disrupted: false,
        };
    }

    pub fn update(&self, snapshot: Snapshot) -> bool {
        let mut state = self.0.lock();
        let changed = snapshot.changed_from(&state.snapshot) || state.disrupted;
        state.snapshot = snapshot;
        state.disrupted = false;
        changed
    }

    pub fn available(&self) -> bool {
        self.0.lock().snapshot.available()
    }

    // Retains losses even when a down/up burst finishes before the next dump.
    pub fn event(&self, message: &RouteNetlinkMessage) {
        let mut state = self.0.lock();
        let lost = state
            .snapshot
            .0
            .iter()
            .flatten()
            .any(|path| lost_path(path, message));
        state.disrupted |= lost;
    }
}

fn lost_path(path: &Path, message: &RouteNetlinkMessage) -> bool {
    match message {
        RouteNetlinkMessage::DelLink(link) => link.header.index == path.index,
        RouteNetlinkMessage::NewLink(link) => {
            link.header.index == path.index
                && !link
                    .header
                    .flags
                    .contains(LinkFlags::Up | LinkFlags::LowerUp)
        }
        RouteNetlinkMessage::DelAddress(address) => lost_address(path, address),
        RouteNetlinkMessage::DelRoute(route) => {
            routes::native_default(route)
                && matches_path(route, path.index, path.gateway, path.nexthop)
                && metric(route) == path.metric
        }
        _ => false,
    }
}
fn lost_address(path: &Path, address: &AddressMessage) -> bool {
    address.header.index == path.index
        && address.attributes.iter().any(|attribute| {
            matches!(attribute, AddressAttribute::Local(ip) | AddressAttribute::Address(ip)
                            if Some(*ip) == path.source)
        })
}

fn metric(route: &RouteMessage) -> u32 {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Priority(priority) => Some(*priority),
            _ => None,
        })
        .unwrap_or(0)
}

fn preferred_source(route: &RouteMessage) -> Option<IpAddr> {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::PrefSource(RouteAddress::Inet(ip)) => Some(IpAddr::V4(*ip)),
            RouteAttribute::PrefSource(RouteAddress::Inet6(ip)) => Some(IpAddr::V6(*ip)),
            _ => None,
        })
}

fn route_gateway(attributes: &[RouteAttribute]) -> Option<IpAddr> {
    attributes.iter().find_map(|attribute| match attribute {
        RouteAttribute::Gateway(RouteAddress::Inet(ip))
        | RouteAttribute::Via(RouteVia::Inet(ip)) => Some(IpAddr::V4(*ip)),
        RouteAttribute::Gateway(RouteAddress::Inet6(ip))
        | RouteAttribute::Via(RouteVia::Inet6(ip)) => Some(IpAddr::V6(*ip)),
        _ => None,
    })
}

fn nexthop(route: &RouteMessage) -> Option<u32> {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::NhId(id) => Some(*id),
            _ => None,
        })
}

fn matches_path(
    route: &RouteMessage,
    index: u32,
    gateway: Option<IpAddr>,
    nh: Option<u32>,
) -> bool {
    (route.attributes.contains(&RouteAttribute::Oif(index))
        && route_gateway(&route.attributes) == gateway)
        || nh.is_some_and(|id| nexthop(route) == Some(id))
        || route.attributes.iter().any(|attribute| match attribute {
            RouteAttribute::MultiPath(hops) => hops.iter().any(|hop| {
                hop.interface_index == index && route_gateway(&hop.attributes) == gateway
            }),
            _ => false,
        })
}

fn usable_addresses(addresses: &[AddressMessage], index: u32, ipv6: bool) -> BTreeSet<IpAddr> {
    let mut usable = BTreeSet::new();
    for address in addresses {
        if !is_usable(address, index) {
            continue;
        }
        let ip = local_address(address);
        if let Some(ip) = ip
            && ip.is_ipv6() == ipv6
            && !ip.is_loopback()
            && !ip.is_unspecified()
        {
            usable.insert(ip);
        }
    }
    usable
}
fn is_usable(address: &AddressMessage, index: u32) -> bool {
    if address.header.index != index
        || address
            .header
            .flags
            .intersects(AddressHeaderFlags::Tentative | AddressHeaderFlags::Dadfailed)
    {
        return false;
    }
    if address.attributes.iter().any(|attribute| {
        matches!(attribute, AddressAttribute::Flags(flags)
                if flags.intersects(AddressFlags::Tentative | AddressFlags::Dadfailed))
    }) {
        return false;
    }
    true
}
fn local_address(address: &AddressMessage) -> Option<IpAddr> {
    let local = address
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            AddressAttribute::Local(ip) => Some(*ip),
            _ => None,
        });
    local.or_else(|| {
        address
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                AddressAttribute::Address(ip) => Some(*ip),
                _ => None,
            })
    })
}

pub(super) async fn snapshot(handle: &Handle, owned_index: u32, mark: u32) -> io::Result<Snapshot> {
    let links = routes::request(handle.link().get().execute().try_collect::<Vec<_>>()).await?;
    let addresses =
        routes::request(handle.address().get().execute().try_collect::<Vec<_>>()).await?;
    let mut snapshot = Snapshot::default();
    let interfaces = Interfaces {
        links: &links,
        addresses: &addresses,
        owned_index,
    };
    for ipv6 in [false, true] {
        let defaults = routes::dump(handle, ipv6).await?;
        if defaults.iter().any(routes::native_default)
            && let Some(route) = lookup_default(handle, mark, ipv6).await?
        {
            snapshot.0[usize::from(ipv6)] = interfaces.select_path(&route, &defaults, ipv6);
        }
    }
    Ok(snapshot)
}

async fn lookup_default(
    handle: &Handle,
    mark: u32,
    ipv6: bool,
) -> io::Result<Option<RouteMessage>> {
    let query = default_query(mark, ipv6);
    let mut response = handle.route().get(query).execute();
    routes::request(async {
        match response.try_next().await {
            Err(rtnetlink::Error::NetlinkError(err))
                if matches!(
                    -err.raw_code(),
                    libc::ENETUNREACH | libc::EHOSTUNREACH | libc::ENODEV
                ) =>
            {
                Ok(None)
            }
            result => result,
        }
    })
    .await
}

fn default_query(mark: u32, ipv6: bool) -> RouteMessage {
    // This is a read-only FIB lookup. It never sends a packet to the address.
    let mut query = if ipv6 {
        RouteMessageBuilder::<Ipv6Addr>::new()
            .destination_prefix(
                Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111),
                128,
            )
            .mark(mark)
            .build()
    } else {
        RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::new(1, 1, 1, 1), 32)
            .mark(mark)
            .build()
    };
    query.header.flags.insert(RouteFlags::LookupTable);
    query
}
struct Interfaces<'a> {
    links: &'a [LinkMessage],
    addresses: &'a [AddressMessage],
    owned_index: u32,
}
fn output_index(route: &RouteMessage) -> Option<u32> {
    route
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RouteAttribute::Oif(index) => Some(*index),
            _ => None,
        })
}
impl Interfaces<'_> {
    fn active_name(&self, index: u32) -> Option<String> {
        let link = self.links.iter().find(|link| link.header.index == index)?;
        if !link
            .header
            .flags
            .contains(LinkFlags::Up | LinkFlags::LowerUp)
        {
            return None;
        }
        link.attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::IfName(name) => Some(name.clone()),
                _ => None,
            })
    }
    fn usable_addresses(&self, index: u32, ipv6: bool) -> Option<BTreeSet<IpAddr>> {
        let addresses = usable_addresses(self.addresses, index, ipv6);
        (!addresses.is_empty()).then_some(addresses)
    }
    fn select_path(
        &self,
        route: &RouteMessage,
        defaults: &[RouteMessage],
        ipv6: bool,
    ) -> Option<Path> {
        let index = output_index(route)?;
        if index == self.owned_index || routes::table(route) != 254 {
            return None;
        }
        let gateway = route_gateway(&route.attributes);
        let nexthop = nexthop(route);
        let default = matching_default(defaults, index, gateway, nexthop)?;
        let name = self.active_name(index)?;
        let addresses = self.usable_addresses(index, ipv6)?;
        Some(Path {
            index,
            name,
            gateway,
            source: preferred_source(route),
            preferred_source: preferred_source(default),
            nexthop,
            metric: metric(default),
            addresses,
        })
    }
}
fn matching_default(
    defaults: &[RouteMessage],
    index: u32,
    gateway: Option<IpAddr>,
    nexthop: Option<u32>,
) -> Option<&RouteMessage> {
    defaults
        .iter()
        .filter(|route| {
            routes::native_default(route) && matches_path(route, index, gateway, nexthop)
        })
        .min_by_key(|route| metric(route))
}

#[cfg(test)]
mod tests;

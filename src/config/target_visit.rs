//! Shared traversal order for source rules, source clients and resolved clients.

use std::{collections::HashMap, io};

use super::types::server::{
    RealityServerRecord, ShadowTlsServerRecord, TlsServerRecord, WebsocketServerRecord,
};
use crate::option_util::{NoneOrSome, OneOrSome};

type Tls<P, R> = HashMap<String, TlsServerRecord<P, R>>;
type WebsocketTargets<P, R> = OneOrSome<WebsocketServerRecord<P, R>>;
type DefaultTls<'a, P, R> = Option<&'a mut TlsServerRecord<P, R>>;
type Shadow<V> = HashMap<
    String,
    ShadowTlsServerRecord<
        <V as VisitTargets>::Protocol,
        <V as VisitTargets>::Rule,
        <V as VisitTargets>::Handshake,
    >,
>;
type Reality<V> = HashMap<
    String,
    RealityServerRecord<
        <V as VisitTargets>::Protocol,
        <V as VisitTargets>::Rule,
        <V as VisitTargets>::Hop,
    >,
>;

// Generated client identities and projected rule order depend on lexical target order.
pub(crate) fn sorted_targets<T>(targets: &mut HashMap<String, T>) -> Vec<(&String, &mut T)> {
    let mut targets: Vec<_> = targets.iter_mut().collect();
    targets.sort_unstable_by_key(|(key, _)| *key);
    targets
}

pub(super) trait VisitTargets {
    type Protocol: Send;
    type Rule: Send;
    type Handshake;
    type Hop;

    fn target(
        &mut self,
        rules: &mut NoneOrSome<Self::Rule>,
        protocol: &mut Self::Protocol,
    ) -> io::Result<()>;

    fn handshake(&mut self, handshake: &mut Self::Handshake) -> io::Result<()>;

    fn destination(&mut self, chain: &mut NoneOrSome<Self::Hop>) -> io::Result<()>;

    fn websocket(
        &mut self,
        targets: &mut WebsocketTargets<Self::Protocol, Self::Rule>,
    ) -> io::Result<()> {
        for target in targets.iter_mut() {
            self.target(&mut target.override_rules, &mut target.protocol)?;
        }
        Ok(())
    }

    fn tls(
        &mut self,
        tls: &mut Tls<Self::Protocol, Self::Rule>,
        default: DefaultTls<'_, Self::Protocol, Self::Rule>,
        shadow: &mut Shadow<Self>,
        reality: &mut Reality<Self>,
    ) -> io::Result<()> {
        let named = sorted_targets(tls).into_iter().map(|(_, target)| target);
        for target in named.chain(default) {
            self.target(&mut target.override_rules, &mut target.protocol)?;
        }
        for (_, target) in sorted_targets(shadow) {
            self.target(&mut target.override_rules, &mut target.protocol)?;
            self.handshake(&mut target.handshake)?;
        }
        for (_, target) in sorted_targets(reality) {
            self.target(&mut target.override_rules, &mut target.protocol)?;
            self.destination(&mut target.dest_client_chain)?;
        }
        Ok(())
    }
}

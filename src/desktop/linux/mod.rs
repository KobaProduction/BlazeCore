mod command;
mod events;
#[cfg(feature = "flow-stack")]
mod ingress;
mod journal;
mod nft;
mod resolved;
mod routes;
pub(crate) mod spec;
#[cfg(all(test, feature = "flow-stack"))]
mod tests;
#[cfg(feature = "flow-stack")]
mod underlay;
pub(super) mod wireguard;

use std::io;
use std::os::fd::BorrowedFd;
#[cfg(feature = "flow-stack")]
use std::{sync::Arc, time::Duration};

#[cfg(feature = "flow-stack")]
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use rtnetlink::Handle;
#[cfg(feature = "flow-stack")]
use rtnetlink::LinkUnspec;
use tokio_util::task::AbortOnDropHandle;

pub(crate) use events::NetworkEvents;
#[cfg(feature = "flow-stack")]
pub(crate) use ingress::Ingress;
use journal::{Journal, Record};
#[cfg(feature = "flow-stack")]
pub(crate) use spec::Spec;

#[cfg(feature = "flow-stack")]
pub(crate) struct Session {
    journal: Journal,
    record: Record,
    handle: Handle,
    nft: String,
    resolved: Option<resolved::Resolved>,
    ingress: Option<Arc<Ingress>>,
    redirect_ports: [Option<u16>; 2],
    on_link: Vec<ipnetwork::IpNetwork>,
    active: bool,
    started: bool,
    egress: crate::socket_util::EgressSockets,
    _bootstrap: Arc<dyn crate::resolver::Resolver>,
    events: NetworkEvents,
    underlay: Arc<underlay::Monitor>,
    reconnect: tokio::sync::watch::Sender<(bool, u64)>,
    reconcile_after: tokio::time::Instant,
}

#[cfg(feature = "flow-stack")]
mod prepare;
#[cfg(feature = "flow-stack")]
impl Session {
    pub(crate) async fn prepare_network(&mut self) -> io::Result<()> {
        self.journal.save(&self.record)?;
        self.started = true;
        let spec = &self.record.spec;
        let device = crate::tun::RetainedDevice::create(&spec.name, spec.offload)?;
        let index = self.claim_link().await?;
        let ingress = Ingress::new(&self.record.spec, device, &self.handle, &self.egress).await?;
        let ingress = self.ingress.insert(Arc::new(ingress));
        self.redirect_ports = ingress.ports()?;
        self.on_link = routes::on_link(&self.handle, index).await?;
        let bytes = command::encode_nft(self.firewall_policy(false))?;
        self.validate_firewall(&bytes).await?;
        self.record.firewall_pending = true;
        self.journal.save(&self.record)?;
        command::run(self.journal.lease(), &self.nft, &["-j", "-f", "-"], &bytes).await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        routes::configure(&self.handle, &self.record.spec, index, &self.record.alias()).await?;
        Ok(())
    }
    async fn claim_link(&mut self) -> io::Result<u32> {
        let index = routes::link(&self.handle, &self.record.spec.name)
            .await?
            .ok_or_else(|| io::Error::other("new TUN not found"))?
            .header
            .index;
        let link = LinkUnspec::new_with_index(index)
            .alias(self.record.alias())
            .build();
        routes::request(self.handle.link().set(link).execute()).await?;
        self.record.ifindex = Some(index);
        self.journal.save(&self.record)?;
        Ok(index)
    }
    async fn validate_firewall(&self, bytes: &[u8]) -> io::Result<()> {
        command::run(
            self.journal.lease(),
            &self.nft,
            &["--check", "-j", "-f", "-"],
            bytes,
        )
        .await
        .map(|_| ())
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "managed TUN could not validate its nftables policy (requires inet FIB and conntrack): {error}"
                ),
            )
        })
    }

    fn retire_policy(&self) {
        if let crate::socket_util::EgressSockets::ManagedLinux(policy) = &self.egress {
            policy.retire();
        }
    }

    pub(crate) fn egress(&self) -> &crate::socket_util::EgressSockets {
        &self.egress
    }

    pub(crate) fn ingress(&self) -> Option<Arc<Ingress>> {
        self.ingress.clone()
    }

    fn firewall_policy(&self, active: bool) -> serde_json::Value {
        nft::install(
            &self.record.spec,
            nft::Table {
                name: &self.record.table(),
                owner: &self.record.token,
            },
            &self.on_link,
            self.redirect_ports,
            active,
        )
    }

    pub(crate) fn validate(&self, configs: &[crate::config::ResolvedConfig]) -> io::Result<()> {
        let proposed = Spec::from_resolved_configs(configs)?;
        super::validate_topology(Some(&self.record.spec), proposed.as_ref())
    }

    pub(crate) async fn activate(&mut self) -> io::Result<()> {
        self.check_capture().await?;
        command::nft(
            self.journal.lease(),
            &self.nft,
            nft::replace(&self.record.table(), self.firewall_policy(true)),
        )
        .await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        self.activate_dns().await?;
        self.underlay.initialize(self.underlay_snapshot().await?);
        self.reconnect.send_replace((self.underlay.available(), 0));
        self.active = true;
        Ok(())
    }
    async fn check_capture(&self) -> io::Result<()> {
        routes::check(
            &self.handle,
            &self.record.spec,
            self.record.ifindex.unwrap(),
            &self.record.alias(),
        )
        .await?;
        self.ingress
            .as_ref()
            .unwrap()
            .check_redirects(&self.handle)
            .await?;
        check_firewall(self.journal.lease(), &self.nft, &self.record).await?;
        Ok(())
    }
    async fn activate_dns(&mut self) -> io::Result<()> {
        if let Some(resolved) = &self.resolved {
            self.record.dns_pending = true;
            self.journal.save(&self.record)?;
            if let Err(error) = resolved.activate(&self.handle, &self.record).await {
                log::warn!(
                    "Automatic DNS setup failed; continuing without guaranteed system DNS routing: {error}"
                );
            }
        }
        Ok(())
    }

    pub(super) fn reconnect_events(&self) -> tokio::sync::watch::Receiver<(bool, u64)> {
        self.reconnect.subscribe()
    }

    async fn underlay_snapshot(&self) -> io::Result<underlay::Snapshot> {
        underlay::snapshot(
            &self.handle,
            self.record.ifindex.expect("prepared managed interface"),
            self.record.spec.linux.bypass_mark,
        )
        .await
    }

    pub(crate) async fn changed(&mut self) {
        tokio::time::sleep_until(self.reconcile_after).await;
        tokio::select! {
            _ = self.events.changed() => {},
            _ = tokio::time::sleep(Duration::from_secs(10)) => {},
        }
    }

    pub(crate) async fn reconcile(&mut self) -> io::Result<()> {
        if !self.active {
            return Ok(());
        }
        self.events.drain();
        let index = self.record.ifindex.unwrap();
        for endpoint in &self.record.spec.bootstrap_dns {
            self.egress.check_dns_endpoint(endpoint.ip())?;
        }
        self.check_capture().await?;
        self.update_on_link(index).await?;
        if self.underlay.update(self.underlay_snapshot().await?) {
            self.reconnect.send_modify(|(online, epoch)| {
                *online = self.underlay.available();
                *epoch = epoch.wrapping_add(1);
            });
        }
        self.reconcile_after = tokio::time::Instant::now() + Duration::from_secs(1);
        Ok(())
    }
    async fn update_on_link(&mut self, index: u32) -> io::Result<()> {
        let networks = routes::on_link(&self.handle, index).await?;
        if networks != self.on_link {
            command::nft(
                self.journal.lease(),
                &self.nft,
                nft::update_onlink(&self.record.table(), &networks),
            )
            .await?;
            self.on_link = networks;
        }
        Ok(())
    }

    pub(crate) async fn deactivate(&mut self) -> io::Result<()> {
        if !self.started {
            return Ok(());
        }
        let mut errors = Vec::new();
        self.quiesce(&mut errors).await;
        self.revert_dns().await;
        self.active = false;
        self.journal.save(&self.record)?;
        failures(errors)
    }
    async fn quiesce(&self, errors: &mut Vec<String>) {
        if self.record.firewall_pending
            && let Err(error) = quiesce_firewall(
                self.journal.lease(),
                &self.nft,
                &self.record,
                self.redirect_ports,
            )
            .await
        {
            errors.push(error.to_string());
        }
    }
    async fn revert_dns(&mut self) {
        if self.record.dns_pending
            && let Some(resolved) = &self.resolved
        {
            match resolved.revert(&self.handle, &self.record).await {
                Ok(()) => self.record.dns_pending = false,
                Err(error) => log::warn!("Automatic DNS cleanup failed: {error}"),
            }
        }
    }

    pub(crate) async fn close(&mut self) -> io::Result<()> {
        self.retire_policy();
        if !self.started {
            return Ok(());
        }
        let mut errors = Vec::new();
        if let Err(error) = self.deactivate().await {
            errors.push(error.to_string());
        }
        remove_routing(&self.handle, &self.record, &mut errors).await;
        self.ingress = None;
        self.release_firewall(&mut errors).await;
        if errors.is_empty() {
            self.journal.clear()?;
            self.started = false;
        }
        failures(errors)
    }
    async fn release_firewall(&mut self, errors: &mut Vec<String>) {
        if self.record.firewall_pending {
            match remove_detached_firewall(
                &self.handle,
                self.journal.lease(),
                &self.nft,
                &self.record,
            )
            .await
            {
                Ok(()) => self.record.firewall_pending = false,
                Err(error) => errors.push(error.to_string()),
            }
        }
    }
}

#[cfg(feature = "flow-stack")]
impl Drop for Session {
    fn drop(&mut self) {
        self.retire_policy();
    }
}

fn failures(errors: Vec<String>) -> io::Result<()> {
    if errors.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(errors.join("; ")))
    }
}

mod recovery;
use recovery::recover;
#[cfg(feature = "flow-stack")]
use recovery::{check_firewall, quiesce_firewall, remove_detached_firewall, remove_routing};

pub(crate) async fn cleanup() -> io::Result<()> {
    let journal = Journal::lock()?;
    let Some(record) = journal.load()? else {
        return Ok(());
    };
    let (connection, handle, _) = rtnetlink::new_connection().map_err(io::Error::other)?;
    let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
    recover(&handle, &command::executable("nft")?, &journal, &record).await
}

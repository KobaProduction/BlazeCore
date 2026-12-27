use super::*;
async fn firewall_exists(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<bool> {
    let tables = command::run(lease, executable, &["-j", "list", "tables"], &[]).await?;
    let tables: serde_json::Value = serde_json::from_slice(&tables).map_err(io::Error::other)?;
    let entries = tables
        .get("nftables")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| io::Error::other("invalid nft table listing"))?;
    let name = record.table();
    Ok(entries.iter().any(|entry| {
        entry
            .get("table")
            .is_some_and(|table| table["family"] == "inet" && table["name"] == name)
    }))
}

#[cfg(feature = "flow-stack")]
pub(super) async fn check_firewall(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<()> {
    if firewall_exists(lease, executable, record).await? {
        Ok(())
    } else {
        Err(io::Error::other("managed nft table disappeared"))
    }
}

async fn remove_firewall(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<()> {
    if firewall_exists(lease, executable, record).await? {
        command::nft(lease, executable, nft::remove(&record.table())).await?;
    }
    Ok(())
}

pub(super) async fn quiesce_firewall(
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
    redirect_ports: [Option<u16>; 2],
) -> io::Result<()> {
    let mut policy = nft::install(
        &record.spec,
        nft::Table {
            name: &record.table(),
            owner: &record.token,
        },
        &[],
        redirect_ports,
        false,
    );
    if firewall_exists(lease, executable, record).await? {
        policy = nft::replace(&record.table(), policy);
    }
    command::nft(lease, executable, policy).await
}

pub(super) async fn remove_detached_firewall(
    handle: &Handle,
    lease: BorrowedFd<'_>,
    executable: &str,
    record: &Record,
) -> io::Result<()> {
    // An alias change does not prove the original interface stopped receiving traffic.
    if routes::link(handle, &record.spec.name)
        .await?
        .is_some_and(|link| record.ifindex == Some(link.header.index))
    {
        return Err(io::Error::other(
            "managed TUN still exists; retaining its egress guard",
        ));
    }
    remove_firewall(lease, executable, record).await
}

async fn remove_link(handle: &Handle, record: &Record) -> io::Result<()> {
    let Some(link) = routes::link(handle, &record.spec.name).await? else {
        return Ok(());
    };
    if !record
        .ifindex
        .is_some_and(|index| routes::owned_link(&link, index, &record.spec.name, &record.alias()))
    {
        return Err(io::Error::other(
            "refusing to remove a replacement TUN interface",
        ));
    }
    routes::request(handle.link().del(link.header.index).execute()).await
}

pub(super) async fn remove_routing(handle: &Handle, record: &Record, errors: &mut Vec<String>) {
    if let Err(error) = routes::check_cleanup_routes(handle, &record.spec, record.ifindex).await {
        errors.push(error.to_string());
    }
    if let Err(error) = routes::remove_rules(handle, &record.spec).await {
        errors.push(error.to_string());
    }
    if let Err(error) = remove_link(handle, record).await {
        errors.push(error.to_string());
    }
}

pub(super) async fn recover(
    handle: &Handle,
    nft: &str,
    journal: &Journal,
    record: &Record,
) -> io::Result<()> {
    let mut errors = Vec::new();
    if record.firewall_pending
        && let Err(error) = quiesce_firewall(journal.lease(), nft, record, [None, None]).await
    {
        errors.push(error.to_string());
    }
    recover_dns(handle, journal, record).await;
    remove_routing(handle, record, &mut errors).await;
    if record.firewall_pending
        && let Err(error) = remove_detached_firewall(handle, journal.lease(), nft, record).await
    {
        errors.push(error.to_string());
    }
    failures(errors)?;
    journal.clear()
}
async fn recover_dns(handle: &Handle, journal: &Journal, record: &Record) {
    if record.dns_pending {
        match resolved::Resolved::preflight(journal.lease()).await {
            Ok(resolved) => {
                if let Err(error) = resolved.revert(handle, record).await {
                    log::warn!("Automatic DNS recovery failed: {error}");
                }
            }
            Err(error) => log::warn!("Automatic DNS recovery unavailable: {error}"),
        }
    }
}

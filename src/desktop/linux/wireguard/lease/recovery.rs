use super::*;
pub(super) async fn recover(
    handle: &Handle,
    journal: &Journal,
    boot: &str,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<()> {
    validate_owner(record, plan, journal, boot)?;
    if let Some(probe) = &record.socket_probe {
        validate_probe(record, plan)?;
        super::super::probe::restore(handle, plan, &record.interface, probe).await?;
        return journal.clear();
    }
    match (record.version, record.up_preset_fingerprint) {
        (1, None) => recover_down(handle, journal, record, plan).await,
        (2, Some(expected)) => recover_up(handle, journal, record, plan, expected).await,
        _ => Err(invalid("unsupported native WireGuard journal version")),
    }
}

fn validate_owner(
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
    journal: &Journal,
    boot: &str,
) -> io::Result<()> {
    if record.namespace != journal.namespace || record.boot != boot {
        return Err(invalid(
            "native WireGuard journal identity does not match this boot and network namespace",
        ));
    }
    if record.interface.name != plan.scope.device_name
        || record.interface.alias != plan.scope.device_alias
        || record.interface.protocol != plan.scope.protocol
        || record.listen_port != plan.scope.listen_port
        || record.mark != plan.scope.underlay_mark
        || record.local_fingerprint != fingerprint(&plan.public_key.0)
        || record.peer_fingerprint != peer_set_fingerprint(plan)?
    {
        return Err(invalid(
            "native interface journal differs from its canonical plan",
        ));
    }
    Ok(())
}
fn validate_probe(record: &Record, plan: &LinuxWireguardInterfacePlan) -> io::Result<()> {
    if record.version != 3
        || record.up_preset_fingerprint
            != (plan.scope.initial_state == InitialState::UpKeyless)
                .then(|| preset_fingerprint(plan))
                .transpose()?
    {
        return Err(invalid("invalid native socket probe journal"));
    }
    Ok(())
}
async fn recover_down(
    handle: &Handle,
    journal: &Journal,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
) -> io::Result<()> {
    let interface = observe_interface(handle, &record.interface).await?;
    let (mut socket, family, state) = observe_device(&record.interface, expectation(plan)).await?;
    if !recoverable(record, &state, plan) || (interface.up && clean(&state)) {
        return Err(invalid(
            "operator WireGuard state differs from the journal owner",
        ));
    }
    if interface.up {
        scope::set_link_up(handle, record.interface.index, false).await?;
    }
    if !clean(&state) {
        socket
            .set_device(family, record.interface.index, DeviceChanges::Clear)
            .await?;
    }
    verify_down(handle, plan, &record.interface).await?;
    journal.clear()
}
async fn verify_down(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    identity: &Identity,
) -> io::Result<()> {
    let interface = observe_interface(handle, identity).await?;
    let (_, _, state) = observe_device(identity, expectation(plan)).await?;
    if interface.up || !clean(&state) {
        return Err(invalid(
            "native WireGuard cleanup could not verify an empty down interface",
        ));
    }
    scope::validate(handle, plan, &interface).await
}
fn recoverable(
    record: &Record,
    state: &DeviceSnapshot,
    plan: &LinuxWireguardInterfacePlan,
) -> bool {
    owned_identity(record, state, plan)
        && (state.listen_port == 0 || state.listen_port == record.listen_port)
        && (state.fwmark == 0 || state.fwmark == record.mark)
}

fn owned_identity(
    record: &Record,
    state: &DeviceSnapshot,
    plan: &LinuxWireguardInterfacePlan,
) -> bool {
    let local = state.public_key.as_ref().map(fingerprint);
    state.has_private_key == local.is_some()
        && local.is_none_or(|key| key == record.local_fingerprint)
        && peer_set_fingerprint(plan).is_ok_and(|hash| hash == record.peer_fingerprint)
        && state
            .peers
            .iter()
            .all(|peer| verify_peer(plan, peer, true).is_ok())
}

async fn recover_up(
    handle: &Handle,
    journal: &Journal,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
    expected: [u8; 32],
) -> io::Result<()> {
    observe_interface(handle, &record.interface).await?;
    let (mut socket, family, state) = observe_device(&record.interface, expectation(plan)).await?;
    if !recoverable_up(record, &state, plan) {
        return Err(invalid(
            "operator WireGuard up preset or identity differs from the journal owner",
        ));
    }
    // Route or shaping drift must not keep an identity we still own live.
    // Verify the full operator preset before releasing the journal instead.
    if !keyless(&state) {
        clear_identity(&mut socket, family, record, &state).await?;
    }
    let interface = observe_interface(handle, &record.interface).await?;
    verify_restored(&mut socket, family, record, plan, expected).await?;
    validate_restored(handle, plan, &interface).await?;
    journal.clear()
}

async fn validate_restored(
    handle: &Handle,
    plan: &LinuxWireguardInterfacePlan,
    interface: &Interface,
) -> io::Result<()> {
    scope::validate(handle, plan, interface).await?;
    if !interface.up {
        return Err(invalid(
            "native WireGuard cleanup could not verify the operator's keyless up preset",
        ));
    }
    Ok(())
}
async fn clear_identity(
    socket: &mut GenericNetlink,
    family: WireguardFamily,
    record: &Record,
    state: &DeviceSnapshot,
) -> io::Result<()> {
    let changes = DeviceChanges::ClearIdentity {
        private_key: state.has_private_key,
        peers: &state
            .peers
            .iter()
            .map(|peer| peer.public_key)
            .collect::<Vec<_>>(),
    };
    socket
        .set_device(family, record.interface.index, changes)
        .await
}
async fn verify_restored(
    socket: &mut GenericNetlink,
    family: WireguardFamily,
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
    expected: [u8; 32],
) -> io::Result<()> {
    let preset = verify_recorded_preset(record, plan, expected);
    let readback_expectation = if preset.is_ok() {
        expectation(plan)
    } else {
        DeviceExpectation::default()
    };
    let state = readback(socket, family, &record.interface, readback_expectation).await?;
    if !recoverable_up(record, &state, plan) || !keyless(&state) {
        return Err(invalid(
            "native WireGuard cleanup could not verify an unchanged socket and empty identity",
        ));
    }
    preset
}
pub(super) fn recoverable_up(
    record: &Record,
    state: &DeviceSnapshot,
    plan: &LinuxWireguardInterfacePlan,
) -> bool {
    owned_identity(record, state, plan)
        && state.listen_port == record.listen_port
        && state.fwmark == record.mark
}

fn verify_recorded_preset(
    record: &Record,
    plan: &LinuxWireguardInterfacePlan,
    expected: [u8; 32],
) -> io::Result<()> {
    let scope = &plan.scope;
    if scope.initial_state != InitialState::UpKeyless
        || record.interface.name != scope.device_name
        || record.interface.alias != scope.device_alias
        || record.interface.protocol != scope.protocol
        || record.listen_port != scope.listen_port
        || record.mark != scope.underlay_mark
        || preset_fingerprint(plan)? != expected
    {
        return Err(invalid(
            "native WireGuard up journal requires the original operator preset",
        ));
    }
    Ok(())
}

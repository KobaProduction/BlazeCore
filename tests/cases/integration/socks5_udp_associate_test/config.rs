use super::*;

pub(super) fn blazecore_settings((blazecore_ip, blazecore_port): &RelayAddress) -> String {
    format!(
        include_str!("udp_associate_blazecore.json.in"),
        blazecore_ip, blazecore_port
    )
}

pub(super) fn with_auth_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("udp_associate_with_auth_blazecore.json.in"),
        blazecore_ip, blazecore_port
    )
}

pub(super) fn disabled_blazecore_settings((blazecore_ip, blazecore_port): &RelayAddress) -> String {
    format!(
        include_str!("udp_associate_disabled_blazecore.json.in"),
        blazecore_ip, blazecore_port
    )
}

pub(super) fn wrong_auth_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("udp_associate_wrong_auth_blazecore.json.in"),
        blazecore_ip, blazecore_port
    )
}

pub(super) fn mixed_server_udp_associate_blazecore_settings(
    (blazecore_ip, blazecore_port): &RelayAddress,
) -> String {
    format!(
        include_str!("mixed_server_udp_associate_blazecore.json.in"),
        blazecore_ip, blazecore_port
    )
}

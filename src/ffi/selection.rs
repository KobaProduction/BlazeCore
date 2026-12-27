//! Session-scoped, in-memory selector control for embedded hosts.

use std::{
    collections::HashSet,
    ffi::{c_char, c_long},
    sync::Arc,
};

use parking_lot::Mutex;

use crate::control::{catalog::Catalog, selection::SelectionOwner};

pub const BLAZECORE_CAP_SELECTOR_CONTROL: u64 = 1;
pub const BLAZECORE_CAP_NETWORK_CHANGE: u64 = 1 << 1;
pub const BLAZECORE_CAP_RUNTIME_CONFIG: u64 = 1 << 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i32)]
pub enum SelectorStatus {
    Applied = 0,
    InvalidArgument = -1,
    NotRunning = -2,
    Starting = -3,
    UnknownGroup = -4,
    UnknownMember = -5,
    NotSelector = -6,
    Busy = -7,
    Internal = -8,
}

pub(super) struct Observer {
    pub(super) catalog: Catalog,
    pub(super) probes: crate::control::probes::ProbeState,
}

enum State {
    Starting,
    Ready {
        owner: SelectionOwner,
        groups: HashSet<String>,
        selectors: HashSet<String>,
        observer: Option<Arc<Observer>>,
    },
    Closed,
}

pub(super) struct SessionSelection {
    state: Mutex<State>,
    pub(super) updates:
        std::sync::OnceLock<tokio::sync::mpsc::Sender<super::common::live::Request>>,
}
struct Publication {
    view: Arc<crate::control::selection::SelectionView>,
    groups: HashSet<String>,
    selectors: HashSet<String>,
    observer: Option<Arc<Observer>>,
}
impl Publication {
    fn new(catalog: Option<Catalog>, probes: Option<crate::control::probes::ProbeState>) -> Self {
        let view = catalog
            .as_ref()
            .map(|catalog| catalog.selection.clone())
            .unwrap_or_default();
        let groups = catalog
            .as_ref()
            .map(|catalog| catalog.nodes.keys().cloned().collect())
            .unwrap_or_default();
        let selectors = view.definitions().keys().cloned().collect();
        let observer = catalog
            .zip(probes)
            .map(|(catalog, probes)| Arc::new(Observer { catalog, probes }));
        Self {
            view,
            groups,
            selectors,
            observer,
        }
    }
    fn activate(self, state: &mut State) -> std::io::Result<()> {
        match state {
            State::Closed => return Err(Self::closed()),
            State::Starting => *state = self.initial()?,
            State::Ready {
                owner,
                groups,
                selectors,
                observer,
            } => {
                owner.activate(self.view)?;
                *groups = self.groups;
                *selectors = self.selectors;
                *observer = self.observer;
            }
        }
        Ok(())
    }

    fn closed() -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::Interrupted, "embedded session stopped")
    }
    fn initial(self) -> std::io::Result<State> {
        let mut owner = SelectionOwner::new(None)?;
        owner.activate(self.view)?;
        Ok(State::Ready {
            owner,
            groups: self.groups,
            selectors: self.selectors,
            observer: self.observer,
        })
    }
}
impl SessionSelection {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State::Starting),
            updates: Default::default(),
        })
    }

    pub(super) fn observer(&self) -> Option<Arc<Observer>> {
        match &*self.state.lock() {
            State::Ready { observer, .. } => observer.clone(),
            _ => None,
        }
    }

    #[cfg(test)]
    pub(super) fn publish(&self, catalog: Option<Catalog>) -> std::io::Result<()> {
        self.publish_with(catalog, None, || ())
    }

    pub(super) fn publish_with<T>(
        &self,
        catalog: Option<Catalog>,
        probes: Option<crate::control::probes::ProbeState>,
        commit: impl FnOnce() -> T,
    ) -> std::io::Result<T> {
        let publication = Publication::new(catalog, probes);
        let mut state = self.state.lock();
        publication.activate(&mut state)?;
        Ok(commit())
    }

    pub(super) fn close(&self) {
        *self.state.lock() = State::Closed;
    }

    fn select(&self, group: &str, member: &str) -> SelectorStatus {
        let Some(mut state) = self.state.try_lock() else {
            return SelectorStatus::Busy;
        };
        match &mut *state {
            State::Starting => SelectorStatus::Starting,
            State::Closed => SelectorStatus::NotRunning,
            State::Ready {
                owner,
                groups,
                selectors,
                ..
            } => select(owner, groups, selectors, group, member),
        }
    }
}

fn select(
    owner: &mut SelectionOwner,
    groups: &HashSet<String>,
    selectors: &HashSet<String>,
    group: &str,
    member: &str,
) -> SelectorStatus {
    if !groups.contains(group) {
        return SelectorStatus::UnknownGroup;
    }
    if !selectors.contains(group) {
        return SelectorStatus::NotSelector;
    }
    match owner.select_with_policy(group, member, true) {
        Ok(()) => SelectorStatus::Applied,
        Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
            SelectorStatus::UnknownMember
        }
        Err(_) => SelectorStatus::Internal,
    }
}

pub(super) fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 127 && !name.chars().any(char::is_control)
}

pub(super) fn select_outbound(handle: c_long, group: &str, member: &str) -> SelectorStatus {
    if !valid_name(group) || !valid_name(member) {
        return SelectorStatus::InvalidArgument;
    }
    if super::common::in_callback() {
        return SelectorStatus::Busy;
    }
    let control = match active_selection(handle) {
        Ok(control) => control,
        Err(status) => return status,
    };
    control.select(group, member)
}
fn active_selection(handle: c_long) -> Result<Arc<SessionSelection>, SelectorStatus> {
    let Some(service) = super::common::TUN_SERVICE.get() else {
        return Err(SelectorStatus::NotRunning);
    };
    let Some(slot) = service.try_lock() else {
        return Err(SelectorStatus::Busy);
    };
    let Some(active) = slot.as_ref().filter(|active| {
        active.id == handle && active.running.load(std::sync::atomic::Ordering::Acquire)
    }) else {
        return Err(SelectorStatus::NotRunning);
    };
    Ok(active.selection.clone())
}
/// Return supported embedded capabilities without starting a session.
///
/// Bit 0 enables selector control, bit 1 enables underlay notifications,
/// bit 2 enables the authenticated ICMP probe on embedded WireGuard TUN,
/// and bit 4 enables runtime configuration commands.
#[unsafe(no_mangle)]
pub extern "C" fn blazecore_get_capabilities() -> u64 {
    let icmp_probe = cfg!(all(
        any(feature = "flow-stack", not(target_os = "linux")),
        any(feature = "wireguard", feature = "amneziawg")
    ));
    BLAZECORE_CAP_SELECTOR_CONTROL
        | BLAZECORE_CAP_NETWORK_CHANGE
        | BLAZECORE_CAP_RUNTIME_CONFIG
        | ((icmp_probe as u64) << 2)
}

/// Select a named member for new connections in the matching live session.
/// Names contain 1-127 UTF-8 bytes and no control characters.
/// Returns 0 on publication, or a SelectorStatus negative error code.
/// Calls from protected callbacks return -7. Busy calls are never queued.
///
/// # Safety
/// group and member must point to readable NUL-terminated strings for this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn blazecore_select_outbound(
    handle: c_long,
    group: *const c_char,
    member: *const c_char,
) -> i32 {
    let names = unsafe { read_name(group).zip(read_name(member)) };
    let Some((group, member)) = names else {
        return SelectorStatus::InvalidArgument as i32;
    };
    select_outbound(handle, group, member) as i32
}

unsafe fn read_name<'a>(ptr: *const c_char) -> Option<&'a str> {
    if ptr.is_null() {
        return None;
    }
    for length in 0..=127 {
        if unsafe { *ptr.add(length) } == 0 {
            let bytes = unsafe { std::slice::from_raw_parts(ptr.cast::<u8>(), length) };
            return std::str::from_utf8(bytes)
                .ok()
                .filter(|name| valid_name(name));
        }
    }
    None
}

#[cfg(test)]
mod tests;

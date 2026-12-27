//! Persistent WFP objects. Drop closes the management handle and never deletes protection.
use super::{
    identity::Identity,
    policy::{Condition, Field, Layer, Policy, Rule, Value},
};
use serde::{Deserialize, Serialize};
use std::{io, ptr};
use uuid::Uuid;
use windows_sys::{
    Win32::{
        Foundation::{
            FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
        },
        NetworkManagement::WindowsFilteringPlatform::*,
        System::Rpc::RPC_C_AUTHN_WINNT,
    },
    core::GUID,
};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Objects {
    pub provider: Uuid,
    pub traffic: Uuid,
    pub sources: Uuid,
    pub filters: Vec<Uuid>,
    pub quiesce: Vec<Uuid>,
}
pub(super) struct Guard {
    engine: HANDLE,
    objects: Objects,
    policy: Policy,
    identity: Identity,
}
unsafe impl Send for Guard {}
unsafe impl Sync for Guard {}
fn guid(id: Uuid) -> GUID {
    GUID::from_u128(id.as_u128())
}
fn same(a: GUID, b: GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}
fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code as i32))
    }
}
fn invalid() -> io::Error {
    io::Error::other("native WFP object ownership or specification changed; guards retained")
}
fn blob(bytes: &[u8]) -> FWP_BYTE_BLOB {
    FWP_BYTE_BLOB {
        size: bytes.len() as u32,
        data: bytes.as_ptr().cast_mut(),
    }
}
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain([0]).collect()
}
impl Objects {
    pub(super) fn for_generation(generation: [u8; 32], filters: usize, quiesce: usize) -> Self {
        let id = |index: u32| {
            let mut input = generation.to_vec();
            input.extend_from_slice(&index.to_le_bytes());
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &input);
            Uuid::from_bytes(digest.as_ref()[..16].try_into().unwrap())
        };
        Self {
            provider: id(0),
            traffic: id(1),
            sources: id(2),
            filters: (0..filters).map(|i| id(i as u32 + 3)).collect(),
            quiesce: (0..quiesce).map(|i| id((filters + i) as u32 + 3)).collect(),
        }
    }
    fn sublayer(&self, rule: &Rule) -> Uuid {
        if rule.sources {
            self.sources
        } else {
            self.traffic
        }
    }
}
impl Guard {
    pub(super) fn open(objects: Objects, policy: Policy, identity: Identity) -> io::Result<Self> {
        if objects.filters.len() != policy.rules.len()
            || objects.quiesce.len() != policy.quiesce.len()
        {
            return Err(invalid());
        }
        let engine = Self::open_engine()?;
        Ok(Self {
            engine,
            objects,
            policy,
            identity,
        })
    }

    fn open_engine() -> io::Result<HANDLE> {
        let mut engine = ptr::null_mut();
        // Flags=0: this is intentionally NOT a dynamic session.
        let session = FWPM_SESSION0 {
            txnWaitTimeoutInMSec: 5000,
            ..Default::default()
        };
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_WINNT,
                ptr::null(),
                &session,
                &mut engine,
            )
        })?;
        Ok(engine)
    }
    pub(super) fn present(&self) -> io::Result<bool> {
        let mut raw = ptr::null_mut();
        let status =
            unsafe { FwpmProviderGetByKey0(self.engine, &guid(self.objects.provider), &mut raw) };
        if status == FWP_E_PROVIDER_NOT_FOUND as u32 {
            return Ok(false);
        }
        check(status)?;
        let _memory = Memory(raw.cast());
        Ok(true)
    }
    pub(super) fn presence(&self) -> io::Result<super::state::Presence> {
        if self.present()? {
            let quiesced = self.quiesce_present()?;
            self.verify_mode(quiesced)?;
            return Ok(if quiesced {
                super::state::Presence::Quiesced
            } else {
                super::state::Presence::Active
            });
        }
        self.verify_absent()?;
        Ok(super::state::Presence::Absent)
    }

    fn verify_absent(&self) -> io::Result<()> {
        for id in [self.objects.traffic, self.objects.sources] {
            if !absent(FWP_E_SUBLAYER_NOT_FOUND as u32, |raw| unsafe {
                FwpmSubLayerGetByKey0(self.engine, &guid(id), raw)
            })? {
                return Err(invalid());
            }
        }
        for id in self.objects.filters.iter().chain(&self.objects.quiesce) {
            if !absent(FWP_E_FILTER_NOT_FOUND as u32, |raw| unsafe {
                FwpmFilterGetByKey0(self.engine, &guid(*id), raw)
            })? {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(super) fn install(&self) -> io::Result<()> {
        self.transaction(|| {
            let mut name = wide(super::service::NAME);
            let tag = self.identity.stamp()?;
            self.install_provider(&mut name, &tag)?;
            self.install_sublayers(&mut name, &tag)?;
            self.add_rules(&self.policy.rules, &self.objects.filters)?;
            self.add_rules(&self.policy.quiesce, &self.objects.quiesce)?;
            // Read back the installed specification before the transaction can
            // leave a persistent generation behind.
            self.verify_mode(true)
        })
    }
    fn install_provider(&self, name: &mut [u16], tag: &[u8]) -> io::Result<()> {
        let provider = FWPM_PROVIDER0 {
            providerKey: guid(self.objects.provider),
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            serviceName: name.as_mut_ptr(),
            providerData: blob(tag),
        };
        check(unsafe { FwpmProviderAdd0(self.engine, &provider, ptr::null_mut()) })
    }
    fn install_sublayers(&self, name: &mut [u16], tag: &[u8]) -> io::Result<()> {
        let mut provider_key = guid(self.objects.provider);
        for id in [self.objects.traffic, self.objects.sources] {
            let layer = FWPM_SUBLAYER0 {
                subLayerKey: guid(id),
                flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
                displayData: FWPM_DISPLAY_DATA0 {
                    name: name.as_mut_ptr(),
                    description: ptr::null_mut(),
                },
                providerKey: &mut provider_key,
                providerData: blob(tag),
                weight: u16::MAX,
            };
            check(unsafe { FwpmSubLayerAdd0(self.engine, &layer, ptr::null_mut()) })?;
        }
        Ok(())
    }
    pub(super) fn verify(&self) -> io::Result<()> {
        self.verify_mode(false)
    }
    fn verify_mode(&self, quiesced: bool) -> io::Result<()> {
        self.identity.verify_current()?;
        self.verify_provider()?;
        let lowest_owned_weight = self.verify_sublayers()?;
        self.reject_foreign_sublayers(lowest_owned_weight)?;
        self.verify_membership(quiesced)?;
        self.verify_rules(&self.policy.rules, &self.objects.filters)?;
        if quiesced {
            self.verify_rules(&self.policy.quiesce, &self.objects.quiesce)?;
        }
        Ok(())
    }
    fn verify_rules(&self, rules: &[Rule], keys: &[Uuid]) -> io::Result<()> {
        for (index, rule) in rules.iter().enumerate() {
            let expected = Filter::new(rule, keys[index], &self.objects, &self.identity)?;
            let mut raw = ptr::null_mut();
            check(unsafe { FwpmFilterGetByKey0(self.engine, &expected.raw.filterKey, &mut raw) })?;
            if raw.is_null() {
                return Err(invalid());
            }
            let _memory = Memory(raw.cast());
            if !expected.matches(unsafe { &*raw }) {
                return Err(invalid());
            }
        }
        Ok(())
    }
    pub(super) fn remove(&self) -> io::Result<()> {
        self.transaction(|| {
            self.verify_mode(true)?;
            for id in self.objects.filters.iter().chain(&self.objects.quiesce) {
                check(unsafe { FwpmFilterDeleteByKey0(self.engine, &guid(*id)) })?;
            }
            for id in [self.objects.sources, self.objects.traffic] {
                check(unsafe { FwpmSubLayerDeleteByKey0(self.engine, &guid(id)) })?;
            }
            check(unsafe { FwpmProviderDeleteByKey0(self.engine, &guid(self.objects.provider)) })
        })
    }
    fn add_rules(&self, rules: &[Rule], keys: &[Uuid]) -> io::Result<()> {
        for (rule, key) in rules.iter().zip(keys) {
            let filter = Filter::new(rule, *key, &self.objects, &self.identity)?;
            check(unsafe {
                FwpmFilterAdd0(self.engine, &filter.raw, ptr::null_mut(), ptr::null_mut())
            })?;
        }
        Ok(())
    }
    fn quiesce_present(&self) -> io::Result<bool> {
        let mut count = 0;
        for id in &self.objects.quiesce {
            if !absent(FWP_E_FILTER_NOT_FOUND as u32, |raw| unsafe {
                FwpmFilterGetByKey0(self.engine, &guid(*id), raw)
            })? {
                count += 1;
            }
        }
        if count != 0 && count != self.objects.quiesce.len() {
            return Err(invalid());
        }
        Ok(count != 0)
    }
    pub(super) fn quiesce(&self) -> io::Result<()> {
        if self.quiesce_present()? {
            return self.verify_mode(true);
        }
        self.transaction(|| {
            self.verify_mode(false)?;
            self.add_rules(&self.policy.quiesce, &self.objects.quiesce)
        })?;
        self.verify_mode(true)
    }
    pub(super) fn resume(&self) -> io::Result<()> {
        self.transaction(|| {
            self.verify_rules(&self.policy.quiesce, &self.objects.quiesce)?;
            for key in &self.objects.quiesce {
                check(unsafe { FwpmFilterDeleteByKey0(self.engine, &guid(*key)) })?;
            }
            // Validate the active state before committing the removal of the
            // quiesce rules. A failed verification rolls that removal back.
            self.verify_mode(false)
        })
    }
    fn transaction(&self, action: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        check(unsafe { FwpmTransactionBegin0(self.engine, 0) })?;
        let result = action().and_then(|_| check(unsafe { FwpmTransactionCommit0(self.engine) }));
        if result.is_err() {
            unsafe { FwpmTransactionAbort0(self.engine) };
        }
        result
    }
    fn verify_provider(&self) -> io::Result<()> {
        let mut raw = ptr::null_mut();
        check(unsafe {
            FwpmProviderGetByKey0(self.engine, &guid(self.objects.provider), &mut raw)
        })?;
        if raw.is_null() {
            return Err(invalid());
        }
        let _memory = Memory(raw.cast());
        let p = unsafe { &*raw };
        let expected = wide(super::service::NAME);
        if p.flags != FWPM_PROVIDER_FLAG_PERSISTENT
            || !equal_blob(p.providerData, &self.identity.stamp()?)
            || !equal_wide(p.serviceName, &expected)
        {
            return Err(invalid());
        }
        Ok(())
    }
    fn verify_sublayers(&self) -> io::Result<u16> {
        let mut lowest_owned_weight = u16::MAX;
        for id in [self.objects.traffic, self.objects.sources] {
            let weight = self.sublayer_weight(id)?;
            // BFE may assign distinct effective weights for sublayers requested
            // at maximum priority. Compare foreign policy against that readback.
            lowest_owned_weight = lowest_owned_weight.min(weight);
        }
        Ok(lowest_owned_weight)
    }

    fn sublayer_weight(&self, id: Uuid) -> io::Result<u16> {
        let mut raw = ptr::null_mut();
        check(unsafe { FwpmSubLayerGetByKey0(self.engine, &guid(id), &mut raw) })?;
        if raw.is_null() {
            return Err(invalid());
        }
        let _memory = Memory(raw.cast());
        let s = unsafe { &*raw };
        if s.flags != FWPM_SUBLAYER_FLAG_PERSISTENT
            || s.providerKey.is_null()
            || !same(unsafe { *s.providerKey }, guid(self.objects.provider))
            || !equal_blob(s.providerData, &self.identity.stamp()?)
        {
            return Err(invalid());
        }
        Ok(s.weight)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.engine) };
    }
}
struct Memory(*mut core::ffi::c_void);
impl Drop for Memory {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0(&mut self.0) };
    }
}
fn equal_blob(blob: FWP_BYTE_BLOB, expected: &[u8]) -> bool {
    blob.size as usize == expected.len()
        && (expected.is_empty()
            || (!blob.data.is_null()
                && unsafe { std::slice::from_raw_parts(blob.data, expected.len()) } == expected))
}
mod conditions;
mod filter;
mod membership;
use filter::Filter;
#[cfg(test)]
use membership::FilterMembership;
fn layer(l: Layer) -> GUID {
    match l {
        Layer::Bind4 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V4,
        Layer::Bind6 => FWPM_LAYER_ALE_RESOURCE_ASSIGNMENT_V6,
        Layer::Connect4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::Connect6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::Receive4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::Receive6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::Forward4 => FWPM_LAYER_IPFORWARD_V4,
        Layer::Forward6 => FWPM_LAYER_IPFORWARD_V6,
    }
}

fn equal_wide(actual: *const u16, expected: &[u16]) -> bool {
    if actual.is_null() {
        return false;
    }
    for (index, value) in expected.iter().enumerate() {
        let actual = unsafe { *actual.add(index) };
        if actual != *value {
            return false;
        }
        if actual == 0 {
            return index + 1 == expected.len();
        }
    }
    false
}

fn absent<T>(not_found: u32, read: impl FnOnce(*mut *mut T) -> u32) -> io::Result<bool> {
    let mut raw = ptr::null_mut();
    let status = read(&mut raw);
    if status == not_found {
        return Ok(true);
    }
    check(status)?;
    let _memory = Memory(raw.cast());
    Ok(false)
}

#[cfg(test)]
mod membership_tests {
    use super::*;
    fn fixture() -> (Objects, Policy) {
        (
            Objects {
                provider: Uuid::from_u128(1),
                traffic: Uuid::from_u128(2),
                sources: Uuid::from_u128(3),
                filters: vec![Uuid::from_u128(4)],
                quiesce: vec![],
            },
            Policy {
                ports: vec![],
                quiesce: vec![],
                rules: vec![Rule {
                    layer: Layer::Connect4,
                    sources: false,
                    permit: false,
                    weight: 1,
                    conditions: vec![],
                }],
            },
        )
    }
    #[test]
    fn extra_filter_inside_owned_sublayer_is_rejected_even_with_foreign_provider() {
        let (objects, policy) = fixture();
        let mut membership = FilterMembership::new(&objects, &policy, false);
        membership
            .observe(objects.filters[0], Some(objects.provider), objects.traffic)
            .unwrap();
        assert!(membership.finish().is_ok());
        assert!(
            membership
                .observe(
                    Uuid::from_u128(9),
                    Some(Uuid::from_u128(8)),
                    objects.traffic
                )
                .is_err()
        );
    }
    #[test]
    fn provider_membership_missing_filter_and_wrong_sublayer_are_rejected() {
        let (objects, policy) = fixture();
        let mut membership = FilterMembership::new(&objects, &policy, false);
        assert!(membership.finish().is_err());
        assert!(
            membership
                .observe(objects.filters[0], Some(objects.provider), objects.sources)
                .is_err()
        );
        assert!(
            membership
                .observe(
                    Uuid::from_u128(9),
                    Some(objects.provider),
                    Uuid::from_u128(10)
                )
                .is_err()
        );
    }
}

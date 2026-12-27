use super::*;
impl Guard {
    pub(super) fn verify_membership(&self, quiesced: bool) -> io::Result<()> {
        let mut enumeration = ptr::null_mut();
        check(unsafe { FwpmFilterCreateEnumHandle0(self.engine, ptr::null(), &mut enumeration) })?;
        let result = self.inspect_membership(enumeration, quiesced);
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, enumeration) };
        result
    }
    fn inspect_membership(&self, enumeration: HANDLE, quiesced: bool) -> io::Result<()> {
        let mut membership = FilterMembership::new(&self.objects, &self.policy, quiesced);
        for _ in 0..256 {
            let more = self.filters(enumeration, |filter| {
                let provider = if filter.providerKey.is_null() {
                    None
                } else {
                    Some(uuid(unsafe { *filter.providerKey }))
                };
                membership.observe(uuid(filter.filterKey), provider, uuid(filter.subLayerKey))
            })?;
            if !more {
                return membership.finish();
            }
        }
        Err(io::Error::other(
            "WFP owned membership enumeration exceeds limit",
        ))
    }
    pub(super) fn reject_foreign_sublayers(&self, lowest_owned_weight: u16) -> io::Result<()> {
        let mut enumeration = ptr::null_mut();
        check(unsafe {
            FwpmSubLayerCreateEnumHandle0(self.engine, ptr::null(), &mut enumeration)
        })?;
        let result = self.competing_sublayers(enumeration, lowest_owned_weight);
        unsafe { FwpmSubLayerDestroyEnumHandle0(self.engine, enumeration) };
        let foreign = result?;
        if foreign.is_empty() {
            return Ok(());
        }
        check(unsafe { FwpmFilterCreateEnumHandle0(self.engine, ptr::null(), &mut enumeration) })?;
        let result = self.inspect_overrides(enumeration, &foreign);
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine, enumeration) };
        result
    }
    fn competing_sublayers(
        &self,
        enumeration: HANDLE,
        lowest_owned_weight: u16,
    ) -> io::Result<Vec<GUID>> {
        let mut foreign = Vec::new();
        for _ in 0..128 {
            if !self.sublayers(enumeration, |layer| {
                self.inspect_layer(layer, lowest_owned_weight, &mut foreign)
            })? {
                return Ok(foreign);
            }
        }
        Err(io::Error::other("WFP sublayer enumeration exceeds limit"))
    }
    fn inspect_overrides(&self, enumeration: HANDLE, foreign: &[GUID]) -> io::Result<()> {
        for _ in 0..256 {
            let more=self.filters(enumeration,|filter|{
                if self.conflicting_override(filter, foreign) {
                    return Err(io::Error::other(
                        "foreign WFP hard permit or callout at equal or higher priority conflicts with native protection",
                    ));
                }
Ok(())
})?;
            if !more {
                return Ok(());
            }
        }
        Err(io::Error::other("WFP filter enumeration exceeds limit"))
    }
    fn conflicting_override(&self, filter: &FWPM_FILTER0, foreign: &[GUID]) -> bool {
        let priority = foreign.iter().any(|id| same(*id, filter.subLayerKey));
        let relevant = self
            .policy
            .rules
            .iter()
            .any(|r| same(layer(r.layer), filter.layerKey));
        let hard_permit = filter.action.r#type == FWP_ACTION_PERMIT
            && filter.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT != 0;
        let callout = filter.action.r#type & FWP_ACTION_FLAG_CALLOUT != 0;
        priority && relevant && (hard_permit || callout)
    }
    fn inspect_layer(
        &self,
        layer: &FWPM_SUBLAYER0,
        lowest_owned_weight: u16,
        foreign: &mut Vec<GUID>,
    ) -> io::Result<()> {
        let own = [self.objects.traffic, self.objects.sources]
            .iter()
            .any(|id| same(guid(*id), layer.subLayerKey));
        if !own
            && !layer.providerKey.is_null()
            && same(unsafe { *layer.providerKey }, guid(self.objects.provider))
        {
            return Err(invalid());
        }
        if layer.weight >= lowest_owned_weight && !own {
            foreign.push(layer.subLayerKey);
        }
        Ok(())
    }
    fn filters(
        &self,
        enumeration: HANDLE,
        observe: impl FnMut(&FWPM_FILTER0) -> io::Result<()>,
    ) -> io::Result<bool> {
        let mut entries = ptr::null_mut();
        let mut count = 0;
        check(unsafe { FwpmFilterEnum0(self.engine, enumeration, 256, &mut entries, &mut count) })?;
        // WFP owns all entries until the enumeration page is released.
        unsafe { visit_page(entries, count, observe) }
    }
    fn sublayers(
        &self,
        enumeration: HANDLE,
        observe: impl FnMut(&FWPM_SUBLAYER0) -> io::Result<()>,
    ) -> io::Result<bool> {
        let mut entries = ptr::null_mut();
        let mut count = 0;
        check(unsafe {
            FwpmSubLayerEnum0(self.engine, enumeration, 256, &mut entries, &mut count)
        })?;
        unsafe { visit_page(entries, count, observe) }
    }
}
/// Entries must be returned by a successful WFP enumeration and remain owned by this page.
unsafe fn visit_page<T>(
    entries: *mut *mut T,
    count: u32,
    mut observe: impl FnMut(&T) -> io::Result<()>,
) -> io::Result<bool> {
    let _memory = Memory(entries.cast());
    if count > 256 || (count != 0 && entries.is_null()) {
        return Err(invalid());
    }
    if count == 0 {
        return Ok(false);
    }
    for raw in unsafe { std::slice::from_raw_parts(entries, count as usize) } {
        if raw.is_null() {
            return Err(invalid());
        }
        observe(unsafe { &**raw })?;
    }
    Ok(true)
}
fn uuid(g: GUID) -> Uuid {
    Uuid::from_fields(g.data1, g.data2, g.data3, &g.data4)
}
pub(super) struct FilterMembership {
    provider: Uuid,
    sublayers: [Uuid; 2],
    expected: std::collections::BTreeMap<Uuid, Uuid>,
    seen: std::collections::BTreeSet<Uuid>,
}
impl FilterMembership {
    pub(super) fn new(objects: &Objects, policy: &Policy, quiesced: bool) -> Self {
        let mut expected = std::collections::BTreeMap::new();
        let mut register = |keys: &[Uuid], rules: &[Rule]| {
            expected.extend(
                keys.iter()
                    .zip(rules)
                    .map(|(key, rule)| (*key, objects.sublayer(rule))),
            );
        };
        register(&objects.filters, &policy.rules);
        if quiesced {
            register(&objects.quiesce, &policy.quiesce);
        }
        Self {
            provider: objects.provider,
            sublayers: [objects.traffic, objects.sources],
            expected,
            seen: std::collections::BTreeSet::new(),
        }
    }
    pub(super) fn observe(
        &mut self,
        key: Uuid,
        provider: Option<Uuid>,
        sublayer: Uuid,
    ) -> io::Result<()> {
        if provider != Some(self.provider) && !self.sublayers.contains(&sublayer) {
            return Ok(());
        }
        if provider != Some(self.provider)
            || self.expected.get(&key) != Some(&sublayer)
            || !self.seen.insert(key)
        {
            return Err(invalid());
        }
        Ok(())
    }
    pub(super) fn finish(&self) -> io::Result<()> {
        if self.seen.len() != self.expected.len() {
            return Err(invalid());
        }
        Ok(())
    }
}

use super::conditions::{Storage, condition_equal};
use super::*;

pub(super) struct Filter {
    pub(super) raw: FWPM_FILTER0,
    backing: Backing,
}
struct Backing {
    conditions: Vec<FWPM_FILTER_CONDITION0>,
    display_name: Vec<u16>,
    _values: Vec<Storage>,
    provider: Box<GUID>,
    weight: Box<u64>,
    tag: Vec<u8>,
}
impl Backing {
    fn new(rule: &Rule, objects: &Objects, identity: &Identity) -> io::Result<Self> {
        let mut values = Vec::new();
        let mut conditions = Vec::new();
        for c in &rule.conditions {
            let storage = Storage::new(c, identity)?;
            conditions.push(storage.condition(c));
            values.push(storage);
        }
        let mut tag = serde_json::to_vec(rule).map_err(io::Error::other)?;
        tag.shrink_to_fit();
        Ok(Self {
            conditions,
            _values: values,
            display_name: wide(super::super::service::NAME),
            provider: Box::new(guid(objects.provider)),
            weight: Box::new(rule.weight),
            tag,
        })
    }
    fn weight_value(&mut self) -> FWP_VALUE0 {
        FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut *self.weight,
            },
        }
    }
    fn raw(&mut self, rule: &Rule, id: Uuid, sublayer: Uuid) -> FWPM_FILTER0 {
        FWPM_FILTER0 {
            filterKey: guid(id),
            displayData: FWPM_DISPLAY_DATA0 {
                name: self.display_name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            providerKey: &mut *self.provider,
            providerData: blob(&self.tag),
            flags: FWPM_FILTER_FLAG_PERSISTENT,
            layerKey: layer(rule.layer),
            subLayerKey: guid(sublayer),
            weight: self.weight_value(),
            numFilterConditions: self.conditions.len() as u32,
            filterCondition: self.conditions.as_mut_ptr(),
            action: action(rule.permit),
            ..Default::default()
        }
    }
}
fn action(permit: bool) -> FWPM_ACTION0 {
    // Default flags keep permits soft and blocks hard; never CLEAR_ACTION_RIGHT on a permit.
    FWPM_ACTION0 {
        r#type: if permit {
            FWP_ACTION_PERMIT
        } else {
            FWP_ACTION_BLOCK
        },
        ..Default::default()
    }
}
impl Filter {
    pub(super) fn new(
        rule: &Rule,
        id: Uuid,
        objects: &Objects,
        identity: &Identity,
    ) -> io::Result<Self> {
        rule.validate()?;
        let mut backing = Backing::new(rule, objects, identity)?;
        let raw = backing.raw(rule, id, objects.sublayer(rule));
        Ok(Self { raw, backing })
    }
    pub(super) fn matches(&self, actual: &FWPM_FILTER0) -> bool {
        let expected = &self.raw;
        // BFE may index persistent filters on readback. The remaining flags
        // still have to match, including flags that alter enforcement.
        if actual.flags & !FWPM_FILTER_FLAG_INDEXED != expected.flags
            || !same(actual.layerKey, expected.layerKey)
            || !same(actual.subLayerKey, expected.subLayerKey)
            || actual.providerKey.is_null()
            || !same(unsafe { *actual.providerKey }, *self.backing.provider)
            || !equal_blob(actual.providerData, &self.backing.tag)
            || actual.action.r#type != expected.action.r#type
            || !self.matches_weight(actual)
        {
            return false;
        }
        self.matches_conditions(actual)
    }
    fn matches_weight(&self, actual: &FWPM_FILTER0) -> bool {
        actual.weight.r#type == FWP_UINT64
            && !unsafe { actual.weight.Anonymous.uint64 }.is_null()
            && unsafe { *actual.weight.Anonymous.uint64 } == *self.backing.weight
    }
    fn matches_conditions(&self, actual: &FWPM_FILTER0) -> bool {
        if actual.numFilterConditions != self.raw.numFilterConditions
            || actual.filterCondition.is_null()
        {
            return false;
        }
        let actual = unsafe {
            std::slice::from_raw_parts(actual.filterCondition, actual.numFilterConditions as usize)
        };
        self.backing
            .conditions
            .iter()
            .all(|e| actual.iter().any(|a| condition_equal(a, e)))
    }
}

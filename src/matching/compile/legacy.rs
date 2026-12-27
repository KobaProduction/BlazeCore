use super::{
    Charge, CompileBudget, CompileError, DomainKind, Effects, IpRanges, Kind, LegacyAddress,
    LegacyIpNotice, LegacyMask, Predicate, Project,
};
use std::collections::BTreeMap;
use std::sync::Arc;

impl CompileBudget {
    pub fn legacy<E: Project, T: Effects<E>>(
        &mut self,
        masks: impl IntoIterator<Item = E::Mask>,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let mut buckets: BTreeMap<u16, LegacyBucket> = BTreeMap::new();
        for mask in masks {
            let LegacyMask { port, address } = mask.into();
            self.charge(128, 0).map_err(CompileError::from)?;
            if let Some(notice) = buckets.entry(port).or_default().add(address)? {
                effects.notice(notice);
            }
        }
        self.compile_buckets(buckets).map_err(Into::into)
    }

    fn compile_buckets(
        &mut self,
        buckets: BTreeMap<u16, LegacyBucket>,
    ) -> Result<Arc<Predicate>, CompileError> {
        let mut cases = Vec::with_capacity(buckets.len());
        for (port, bucket) in buckets {
            cases.push((port, self.compile_legacy_bucket(bucket)?));
        }
        if cases.len() == 1 && cases[0].0 == 0 {
            return Ok(cases.pop().unwrap().1);
        }
        Ok(Predicate::new(Kind::ByPort(cases.into())))
    }

    fn compile_legacy_bucket(
        &mut self,
        bucket: LegacyBucket,
    ) -> Result<Arc<Predicate>, CompileError> {
        // Validate every entry even when another alternative is universal.
        let names = self.compile_names(bucket.names, DomainKind::Suffix)?;
        let has_ip = !bucket.ips.is_empty();
        self.charge(128, 0)?;
        let ips = Predicate::new(self.compile_ranges(bucket.ips, false)?);
        Ok(if bucket.any {
            universal_bucket(names, ips, has_ip)
        } else if has_ip {
            Predicate::new(Kind::Any(vec![names, ips].into()))
        } else {
            names
        })
    }
}

#[derive(Default)]
struct LegacyBucket {
    names: Vec<String>,
    ips: IpRanges,
    any: bool,
}

impl LegacyBucket {
    fn add(&mut self, address: LegacyAddress) -> Result<Option<LegacyIpNotice>, CompileError> {
        match address {
            LegacyAddress::Any => self.any = true,
            LegacyAddress::Name(name) => {
                if name.starts_with('.') || name.contains('*') {
                    return Err(CompileError::LegacyWildcard(name));
                }
                self.names.push(name);
            }
            LegacyAddress::Ip(ip, mask) => return Ok(self.ips.add_legacy(ip, mask)),
        }
        Ok(None)
    }
}

fn universal_bucket(names: Arc<Predicate>, ips: Arc<Predicate>, has_ip: bool) -> Arc<Predicate> {
    // Sniff eligibility is observable before matching.
    let mut children = vec![Predicate::any_destination()];
    if names.dependencies.hostname {
        children.push(names);
    }
    if has_ip {
        children.push(ips);
    }
    Predicate::any(children)
}

use super::{Form, IpRanges, LegacyMasks, Project};

#[derive(Default)]
struct Names {
    exact: Vec<String>,
    suffixes: Vec<String>,
    subdomains: Vec<String>,
    patterns: Vec<String>,
    keywords: Vec<String>,
    regexes: Vec<String>,
    cidrs: Vec<String>,
}

impl Names {
    fn collect<E: Project>(&mut self, form: Form<E>, result: &mut Vec<Form<E>>) {
        match form {
            Form::Domain(mut values) => self.exact.append(&mut values),
            Form::DomainSuffix(mut values) => self.suffixes.append(&mut values),
            Form::Subdomains(mut values) => self.subdomains.append(&mut values),
            Form::DomainPattern(mut values) => self.patterns.append(&mut values),
            Form::DomainKeyword(mut values) => self.keywords.append(&mut values),
            Form::DomainRegex(mut values) => self.regexes.append(&mut values),
            other => result.push(other),
        }
    }

    fn finish<E: Project>(self, result: &mut Vec<Form<E>>) {
        let mut push = |values: Vec<String>, form: fn(Vec<String>) -> Form<E>| {
            if !values.is_empty() {
                result.push(form(values));
            }
        };
        push(self.exact, Form::Domain);
        push(self.suffixes, Form::DomainSuffix);
        push(self.subdomains, Form::Subdomains);
        push(self.patterns, Form::DomainPattern);
        push(self.keywords, Form::DomainKeyword);
        push(self.regexes, Form::DomainRegex);
        push(self.cidrs, Form::IpCidr);
    }
}

pub(super) struct LiteralGroups<M> {
    masks: Vec<M>,
    resolving: IpRanges,
    no_resolve: IpRanges,
    ports: Vec<(u16, u16)>,
    names: Names,
}

impl<M> Default for LiteralGroups<M> {
    fn default() -> Self {
        Self {
            masks: Vec::new(),
            resolving: IpRanges::default(),
            no_resolve: IpRanges::default(),
            ports: Vec::new(),
            names: Names::default(),
        }
    }
}

impl<M> LiteralGroups<M> {
    pub(super) fn collect<E: Project<Mask = M>>(
        &mut self,
        form: Form<E>,
        result: &mut Vec<Form<E>>,
    ) {
        match form {
            Form::Legacy(values) => self.masks.extend(values.into_iter()),
            Form::Ranges(ranges, true) => self.no_resolve.append(ranges),
            Form::Ranges(ranges, false) => self.resolving.append(ranges),
            Form::PortRanges(mut ports) => self.ports.append(&mut ports),
            Form::IpCidr(mut values) => self.names.cidrs.append(&mut values),
            other => self.names.collect(other, result),
        }
    }

    pub(super) fn finish<E: Project<Mask = M>>(self, result: &mut Vec<Form<E>>) {
        if !self.resolving.is_empty() {
            result.push(Form::Ranges(self.resolving, false));
        }
        if !self.no_resolve.is_empty() {
            result.push(Form::Ranges(self.no_resolve, true));
        }
        if !self.ports.is_empty() {
            result.push(Form::PortRanges(self.ports));
        }
        if !self.masks.is_empty() {
            result.push(Form::Legacy(LegacyMasks::Many(self.masks)));
        }
        self.names.finish(result);
    }
}

mod literals;
use core::net::IpAddr;
use literals::LiteralGroups;
use std::sync::Arc;

use crate::budget::{BudgetError, Charge, CompileBudget, MAX_DEPTH, MAX_STRING_BYTES};
use crate::ip::{IpRangeError, IpRanges, LegacyIpNotice};
use crate::names::{self, DomainKind, NameError, Names};
use crate::predicate::Kind;
use crate::{Network, Predicate, Protocol};

#[cfg(test)]
mod tests;

mod patterns;

mod error;
pub use error::CompileError;

/// A consuming projection of one node. Child nodes and source descriptions keep
/// their original representations until the compiler reaches them.
pub trait Project: Sized {
    type Source;
    type Mask: Into<LegacyMask>;

    fn project(self) -> Form<Self>;
}

pub enum Form<E: Project> {
    AnyDestination(bool),
    Domain(Vec<String>),
    DomainSuffix(Vec<String>),
    Subdomains(Vec<String>),
    DomainPattern(Vec<String>),
    DomainKeyword(Vec<String>),
    DomainRegex(Vec<String>),
    IpCidr(Vec<String>),
    DestinationPort(Vec<u16>),
    DestinationPortRange(Vec<String>),
    Network(Vec<Network>),
    Protocol(Vec<Protocol>),
    RuleSourceGroup(String),
    All(Vec<E>),
    Any(Vec<E>),
    Not(Box<E>),
    Ranges(IpRanges, bool),
    PortRanges(Vec<(u16, u16)>),
    Never,
    Legacy(LegacyMasks<E::Mask>),
    Source(E::Source),
}

pub enum LegacyMasks<M> {
    One(M),
    Many(Vec<M>),
}

impl<M> LegacyMasks<M> {
    fn into_iter(self) -> impl Iterator<Item = M> {
        let (one, many) = match self {
            Self::One(mask) => (Some(mask), Vec::new()),
            Self::Many(masks) => (None, masks),
        };
        one.into_iter().chain(many)
    }
}

pub struct LegacyMask {
    pub port: u16,
    pub address: LegacyAddress,
}

pub enum LegacyAddress {
    Any,
    Name(String),
    Ip(IpAddr, u128),
}

/// Use-case effects for source/group resolution and operator diagnostics.
/// Decoders invoked by the source use case receive only [`Charge`].
pub trait Effects<E: Project> {
    type Error: From<CompileError>;

    fn source(
        &mut self,
        source: E::Source,
        budget: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error>;

    fn group(
        &mut self,
        name: String,
        depth: usize,
        budget: &mut CompileBudget,
    ) -> Result<Arc<Predicate>, Self::Error>;

    fn notice(&mut self, notice: LegacyIpNotice);
}

fn compile_any_destination(value: bool) -> Result<Kind, CompileError> {
    if value {
        Ok(Kind::Constant(true))
    } else {
        Err(CompileError::FalseAnyDestination)
    }
}

impl CompileBudget {
    pub fn compile<E: Project, T: Effects<E>>(
        &mut self,
        expression: E,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let predicate = self.visit_at_depth(expression, 0, effects)?;
        self.charge_evaluation(predicate.evaluation_work)
            .map_err(CompileError::from)?;
        Ok(predicate)
    }

    pub fn visit_at_depth<E: Project, T: Effects<E>>(
        &mut self,
        expression: E,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        self.visit(expression.project(), depth, effects)
    }

    fn strings(&mut self, values: &[String]) -> Result<(), CompileError> {
        for value in values {
            if value.len() > MAX_STRING_BYTES || !value.is_ascii() {
                return Err(CompileError::InvalidString);
            }
            self.charge(value.capacity().saturating_mul(4).saturating_add(96), 1)?;
        }
        Ok(())
    }

    fn visit<E: Project, T: Effects<E>>(
        &mut self,
        form: Form<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        if depth > MAX_DEPTH {
            return Err(CompileError::NestingLimit.into());
        }
        self.charge(128, 0).map_err(CompileError::from)?;
        match form {
            Form::Legacy(masks) => self.legacy::<E, T>(masks.into_iter(), effects),
            Form::Source(source) => effects.source(source, self),
            Form::RuleSourceGroup(name) => effects.group(name, depth, self),
            other => self.expression(other, depth, effects),
        }
    }

    fn expression<E: Project, T: Effects<E>>(
        &mut self,
        form: Form<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let kind = match form {
            Form::All(values) => self.compile_all(values, depth, effects)?,
            Form::Any(values) => self.compile_any(values, depth, effects)?,
            Form::Not(child) => Kind::Not(self.visit_child(child.project(), depth + 1, effects)?),
            Form::DomainPattern(patterns) => return self.wildcards(patterns, depth, effects),
            other => return Ok(self.leaf(other)?),
        };
        Ok(Predicate::new(kind))
    }

    fn wildcards<E: Project, T: Effects<E>>(
        &mut self,
        patterns: Vec<String>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        self.strings(&patterns)?;
        let regexes = patterns
            .iter()
            .map(|pattern| names::wildcard(pattern))
            .collect::<Result<Vec<_>, _>>()
            .map_err(CompileError::from)?;
        self.visit(Form::<E>::DomainRegex(regexes), depth + 1, effects)
    }

    fn leaf<E: Project>(&mut self, form: Form<E>) -> Result<Arc<Predicate>, CompileError> {
        match form {
            Form::Domain(names) => self.compile_names(names, DomainKind::Exact),
            Form::DomainSuffix(names) => self.compile_names(names, DomainKind::Suffix),
            Form::Subdomains(names) => self.compile_names(names, DomainKind::Subdomains),
            other => self.compile_matcher(other).map(Predicate::new),
        }
    }

    fn compile_matcher<E: Project>(&mut self, form: Form<E>) -> Result<Kind, CompileError> {
        match form {
            Form::DomainKeyword(patterns) => self.compile_keywords(patterns),
            Form::DomainRegex(patterns) => self.compile_regex(patterns),
            Form::IpCidr(values) => self.compile_cidrs(values),
            Form::Ranges(ranges, no_resolve) => self.compile_ranges(ranges, no_resolve),
            Form::DestinationPort(values) => self.compile_ports(values),
            Form::PortRanges(values) => self.compile_numeric_port_ranges(values),
            other => self.compile_scalar(other),
        }
    }

    fn compile_scalar<E: Project>(&mut self, form: Form<E>) -> Result<Kind, CompileError> {
        match form {
            Form::AnyDestination(value) => compile_any_destination(value),
            Form::Never => Ok(Kind::Constant(false)),
            Form::Network(values) => self.mask(values, |n| n as u8).map(Kind::Networks),
            Form::Protocol(values) => self.mask(values, |p| p as u8).map(Kind::Protocols),
            Form::DestinationPortRange(values) => self.compile_port_ranges(values),
            _ => unreachable!("non-scalar expression entered scalar compiler"),
        }
    }

    fn mask<T>(&mut self, values: Vec<T>, bit: fn(T) -> u8) -> Result<u8, CompileError> {
        self.charge(values.len(), values.len())?;
        Ok(values
            .into_iter()
            .fold(0, |mask, value| mask | (1 << bit(value))))
    }

    fn compile_ports(&mut self, values: Vec<u16>) -> Result<Kind, CompileError> {
        if values.contains(&0) {
            return Err(CompileError::InvalidPort);
        }
        self.charge(values.len() * 8, values.len())?;
        Ok(Kind::Ports(
            merge_ports(values.into_iter().map(|port| (port, port)).collect()).into(),
        ))
    }

    fn compile_numeric_port_ranges(
        &mut self,
        values: Vec<(u16, u16)>,
    ) -> Result<Kind, CompileError> {
        self.charge(values.capacity() * 8, values.len())?;
        if values.iter().any(|(start, end)| start > end) {
            return Err(CompileError::DescendingPortRange);
        }
        Ok(Kind::Ports(merge_ports(values).into()))
    }

    fn compile_cidrs(&mut self, values: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&values)?;
        let mut ranges = IpRanges::default();
        for cidr in values {
            ranges.add_cidr(&cidr)?;
        }
        Ok(if ranges.is_empty() {
            Kind::Constant(false)
        } else {
            Kind::Ips(ranges.finish(), false)
        })
    }

    fn compile_ranges(&mut self, ranges: IpRanges, no_resolve: bool) -> Result<Kind, CompileError> {
        self.charge(
            ranges.v4.capacity() * 16 + ranges.v6.capacity() * 64,
            ranges.v4.len() + ranges.v6.len(),
        )?;
        Ok(if ranges.is_empty() {
            Kind::Constant(false)
        } else {
            Kind::Ips(ranges.finish(), no_resolve)
        })
    }

    fn compile_port_ranges(&mut self, values: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&values)?;
        let ranges = values
            .into_iter()
            .map(parse_port_range)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Kind::Ports(merge_ports(ranges).into()))
    }

    fn compile_all<E: Project, T: Effects<E>>(
        &mut self,
        values: Vec<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Kind, T::Error> {
        if values.is_empty() {
            return Err(CompileError::EmptyAll.into());
        }
        let children = values
            .into_iter()
            .map(|value| self.visit_child(value.project(), depth + 1, effects))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Kind::All(children.into()))
    }

    fn compile_any<E: Project, T: Effects<E>>(
        &mut self,
        values: Vec<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Kind, T::Error> {
        if values.is_empty() {
            return Err(CompileError::EmptyAny.into());
        }
        let children = group_literals(values)
            .into_iter()
            .map(|value| self.visit_child(value, depth + 1, effects))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Kind::Any(children.into()))
    }

    // Domain leaves share their parent's node charge.
    fn visit_child<E: Project, T: Effects<E>>(
        &mut self,
        form: Form<E>,
        depth: usize,
        effects: &mut T,
    ) -> Result<Arc<Predicate>, T::Error> {
        let (names, kind) = match form {
            Form::Domain(names) => (names, DomainKind::Exact),
            Form::DomainSuffix(names) => (names, DomainKind::Suffix),
            Form::Subdomains(names) => (names, DomainKind::Subdomains),
            other => return self.visit(other, depth, effects),
        };
        if depth > MAX_DEPTH {
            return Err(CompileError::NestingLimit.into());
        }
        Ok(self.compile_names(names, kind)?)
    }

    fn compile_names(
        &mut self,
        names: Vec<String>,
        kind: DomainKind,
    ) -> Result<Arc<Predicate>, CompileError> {
        self.strings(&names)?;
        let kind = if names.is_empty() {
            Kind::Constant(false)
        } else {
            Kind::Domains(Names::new(names)?, kind)
        };
        Ok(Predicate::new(kind))
    }
}

mod legacy;

fn parse_port_range(text: String) -> Result<(u16, u16), CompileError> {
    let (start, end) = text
        .split_once(':')
        .ok_or(CompileError::MissingPortRangeSeparator)?;
    let start = start
        .parse::<u16>()
        .map_err(|_| CompileError::InvalidPortStart)?;
    let end = end
        .parse::<u16>()
        .map_err(|_| CompileError::InvalidPortEnd)?;
    if start == 0 || start > end {
        return Err(CompileError::InvalidPortRange);
    }
    Ok((start, end))
}

fn merge_ports(mut ranges: Vec<(u16, u16)>) -> Vec<(u16, u16)> {
    ranges.sort_unstable();
    let mut result: Vec<(u16, u16)> = Vec::new();
    for (a, b) in ranges {
        if let Some(last) = result.last_mut()
            && a <= last.1.saturating_add(1)
        {
            last.1 = last.1.max(b);
        } else {
            result.push((a, b));
        }
    }
    result
}

fn group_literals<E: Project>(expressions: Vec<E>) -> Vec<Form<E>> {
    let mut groups = LiteralGroups::default();
    let mut result = Vec::new();
    for expression in expressions {
        groups.collect(expression.project(), &mut result);
    }
    groups.finish(&mut result);
    if result.is_empty() {
        result.push(Form::Never);
    }
    result
}

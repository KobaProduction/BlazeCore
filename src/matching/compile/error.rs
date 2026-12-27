use super::{BudgetError, IpRangeError, NameError};
use core::fmt;

#[derive(Debug)]
pub enum CompileError {
    Budget(BudgetError),
    Name(NameError),
    IpRange(IpRangeError),
    Keywords(aho_corasick::BuildError),
    Regex(Box<regex_automata::meta::BuildError>),
    LegacyWildcard(String),
    FalseAnyDestination,
    InvalidString,
    InvalidPort,
    DescendingPortRange,
    MissingPortRangeSeparator,
    InvalidPortStart,
    InvalidPortEnd,
    InvalidPortRange,
    EmptyKeyword,
    KeywordPatternLimit,
    RegexPatternLimit,
    CompiledRegexLimit,
    NestingLimit,
    EmptyAll,
    EmptyAny,
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Budget(error) => fmt::Display::fmt(error, f),
            Self::Name(error) => fmt::Display::fmt(error, f),
            Self::IpRange(error) => fmt::Display::fmt(error, f),
            Self::Keywords(error) => write!(f, "keywords: {error}"),
            Self::Regex(error) => write!(f, "unsupported or oversized regex: {error}"),
            Self::LegacyWildcard(name) => write!(
                f,
                "legacy wildcard mask {name:?} is unsupported; use subdomains or domain_pattern"
            ),
            _ => f.write_str(self.message()),
        }
    }
}

impl CompileError {
    fn message(&self) -> &'static str {
        match self {
            Self::FalseAnyDestination => "any_destination must be true",
            Self::InvalidString => "rule strings must be ASCII and at most 64 KiB",
            Self::EmptyKeyword => "empty domain keyword",
            Self::KeywordPatternLimit => "keyword pattern budget exceeded",
            Self::RegexPatternLimit => "regex pattern budget exceeded",
            Self::CompiledRegexLimit => "compiled regex exceeds 16 MiB",
            _ => self.expression_error(),
        }
    }

    fn expression_error(&self) -> &'static str {
        match self {
            Self::NestingLimit => "rule nesting exceeds 100 levels",
            Self::EmptyAll => "empty all expression",
            Self::EmptyAny => "empty any expression",
            _ => self.port_error(),
        }
    }

    fn port_error(&self) -> &'static str {
        match self {
            Self::InvalidPort => "typed destination ports must be 1-65535",
            Self::DescendingPortRange => "descending port range",
            Self::MissingPortRangeSeparator => "port range requires start:end",
            Self::InvalidPortStart => "invalid port range start",
            Self::InvalidPortEnd => "invalid port range end",
            Self::InvalidPortRange => "port range must be within 1-65535 and ascending",
            _ => unreachable!("only port validation errors reach this formatter"),
        }
    }
}

impl core::error::Error for CompileError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Budget(error) => Some(error),
            Self::Name(error) => Some(error),
            Self::IpRange(error) => Some(error),
            Self::Keywords(error) => Some(error),
            Self::Regex(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<BudgetError> for CompileError {
    fn from(value: BudgetError) -> Self {
        Self::Budget(value)
    }
}

impl From<NameError> for CompileError {
    fn from(value: NameError) -> Self {
        Self::Name(value)
    }
}

impl From<IpRangeError> for CompileError {
    fn from(value: IpRangeError) -> Self {
        Self::IpRange(value)
    }
}

use super::{Charge, CompileBudget, CompileError, Kind};
use regex_automata::meta::Regex;

const MAX_REGEX_MATCHER_BYTES: usize = 16 * 1024 * 1024;

impl CompileBudget {
    pub(super) fn compile_keywords(&mut self, patterns: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&patterns)?;
        if patterns.is_empty() {
            return Ok(Kind::Constant(false));
        }
        let pattern_bytes = keyword_size(&patterns)?;
        let before = self.bytes;
        self.charge(pattern_bytes.saturating_mul(256).saturating_add(4096), 0)?;
        let matcher = keyword_matcher(patterns)?;
        self.bytes = before;
        self.charge(matcher.memory_usage(), 0)?;
        Ok(Kind::Keywords(matcher))
    }

    pub(super) fn compile_regex(&mut self, patterns: Vec<String>) -> Result<Kind, CompileError> {
        self.strings(&patterns)?;
        if patterns.is_empty() {
            return Ok(Kind::Constant(false));
        }
        let pattern_bytes = regex_size(&patterns)?;
        let before = self.bytes;
        // AST/HIR construction precedes the NFA size limit. ASCII
        // case-folded classes can cost hundreds of bytes per character.
        self.charge(pattern_bytes * 512 + 64 * 1024 * 1024, 0)?;
        let matcher = regex_matcher(&patterns)?;
        self.bytes = before;
        if matcher.memory_usage() > MAX_REGEX_MATCHER_BYTES {
            return Err(CompileError::CompiledRegexLimit);
        }
        self.charge(matcher.memory_usage(), 0)?;
        Ok(Kind::Regex(matcher))
    }
}

fn regex_size(patterns: &[String]) -> Result<usize, CompileError> {
    let pattern_bytes = patterns.iter().map(String::len).sum::<usize>();
    if pattern_bytes > 512 * 1024 {
        return Err(CompileError::RegexPatternLimit);
    }
    Ok(pattern_bytes)
}

fn keyword_size(patterns: &[String]) -> Result<usize, CompileError> {
    if patterns.iter().any(String::is_empty) {
        return Err(CompileError::EmptyKeyword);
    }
    let pattern_bytes = patterns.iter().map(String::len).sum::<usize>();
    if pattern_bytes > 4 * 1024 * 1024 {
        return Err(CompileError::KeywordPatternLimit);
    }
    Ok(pattern_bytes)
}

fn keyword_matcher(patterns: Vec<String>) -> Result<aho_corasick::AhoCorasick, CompileError> {
    let patterns: Vec<_> = patterns
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    aho_corasick::AhoCorasick::builder()
        .kind(Some(aho_corasick::AhoCorasickKind::ContiguousNFA))
        .build(&patterns)
        .map_err(CompileError::Keywords)
}

fn regex_matcher(patterns: &[String]) -> Result<Regex, CompileError> {
    Regex::builder()
        .configure(
            Regex::config()
                .which_captures(regex_automata::nfa::thompson::WhichCaptures::None)
                .hybrid_cache_capacity(256 * 1024)
                .nfa_size_limit(Some(MAX_REGEX_MATCHER_BYTES))
                .dfa_size_limit(Some(MAX_REGEX_MATCHER_BYTES))
                .onepass_size_limit(Some(MAX_REGEX_MATCHER_BYTES)),
        )
        .syntax(
            regex_automata::util::syntax::Config::new()
                .unicode(false)
                .utf8(false),
        )
        .build_many(patterns)
        .map_err(|error| CompileError::Regex(Box::new(error)))
}

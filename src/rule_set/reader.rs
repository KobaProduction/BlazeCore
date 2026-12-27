use super::*;
pub fn load_source(source: &RuleSource, compiler: &mut Compiler) -> io::Result<Arc<Predicate>> {
    compiler.with_effects(|budget, effects| compile_source(source, effects, budget))
}

pub(crate) fn compile_source(
    source: &RuleSource,
    effects: &mut CompilerEffects<'_>,
    budget: &mut CompileBudget,
) -> Result<Arc<Predicate>, RuleCompileError> {
    let mut reader = SourceReader::new(source, None);
    rule_source::load(effects, budget, &mut reader)
        .map(|(_, predicate)| predicate)
        .map_err(|error| reader.context(error.0))
}
#[cfg(any(unix, test))]
pub(crate) fn load_memory<C>(
    source: &RuleSource<C>,
    bytes: &[u8],
    _digest: blake3::Hash,
    retained_bytes: usize,
) -> io::Result<MemorySource> {
    let mut compiler = Compiler::default();
    compiler.charge(retained_bytes, 0)?;
    let mut reader = SourceReader::new(source, Some(bytes));
    let (format, predicate) =
        compiler.with_effects(|budget, effects| rule_source::load(effects, budget, &mut reader))?;
    Ok(MemorySource {
        #[cfg(unix)]
        identity: source.content_identity()?,
        format,
        retained_bytes: predicate.retained_bytes(),
        predicate,
        #[cfg(unix)]
        digest: _digest,
        #[cfg(unix)]
        updated: std::time::Instant::now(),
    })
}

enum SourceInput<'a> {
    File(std::fs::File),
    Memory(&'a [u8]),
}

impl SourceInput<'_> {
    fn size(&mut self) -> io::Result<usize> {
        let size = match self {
            Self::File(file) => {
                file.rewind()?;
                let metadata = file.metadata()?;
                if !metadata.is_file() {
                    return Err(invalid("rule source must be a regular file"));
                }
                metadata.len()
            }
            Self::Memory(bytes) => bytes.len() as u64,
        };
        if size > MAX_INPUT as u64 {
            return Err(invalid("rule source input exceeds 64 MiB"));
        }
        Ok(size as usize)
    }

    fn read_prefix(&mut self, prefix: &mut [u8]) -> io::Result<()> {
        match self {
            Self::File(file) => {
                file.read_exact(prefix)?;
                file.rewind()?;
            }
            Self::Memory(bytes) => prefix.copy_from_slice(&bytes[..prefix.len()]),
        }
        Ok(())
    }
}

impl<'a> SourceInput<'a> {
    fn read_all(self, size: usize) -> io::Result<std::borrow::Cow<'a, [u8]>> {
        match self {
            Self::Memory(bytes) => Ok(std::borrow::Cow::Borrowed(bytes)),
            Self::File(file) => {
                let mut bytes = Vec::with_capacity(size + 1);
                file.take(size as u64 + 1).read_to_end(&mut bytes)?;
                if bytes.len() != size {
                    return Err(invalid(
                        "rule source changed while reading; retry with an atomic file replacement",
                    ));
                }
                Ok(std::borrow::Cow::Owned(bytes))
            }
        }
    }
}

struct SourceReader<'a, C> {
    source: &'a RuleSource<C>,
    bytes: Option<&'a [u8]>,
    started: Option<std::time::Instant>,
    #[cfg(unix)]
    remote_cache_opened: bool,
}

impl<'a, C> SourceReader<'a, C> {
    fn new(source: &'a RuleSource<C>, bytes: Option<&'a [u8]>) -> Self {
        Self {
            source,
            bytes,
            started: None,
            #[cfg(unix)]
            remote_cache_opened: false,
        }
    }

    fn context(&self, error: io::Error) -> RuleCompileError {
        #[cfg(unix)]
        let error = if self.remote_cache_opened {
            io::Error::new(
                error.kind(),
                format!(
                    "{error}; offline checks never download; daemon startup can refetch invalid caches"
                ),
            )
        } else {
            error
        };
        io::Error::new(
            error.kind(),
            format!("rule source {}: {error}", self.source.path.display()),
        )
        .into()
    }
    fn open(
        &mut self,
        #[cfg(unix)] owner: &CompilerEffects<'_>,
    ) -> io::Result<(PathBuf, SourceInput<'a>)> {
        let source = self.source;
        if let Some(bytes) = self.bytes {
            return Ok((source.path.clone(), SourceInput::Memory(bytes)));
        }
        if !source.path.is_absolute() {
            return Err(invalid(
                "rule source path must be absolute for string configs; file configs anchor paths to their declaring file",
            ));
        }
        #[cfg(unix)]
        if source.url.is_some() || owner.remote_files.contains_key(&source.path) {
            return self.open_cached();
        }
        self.open_local()
    }
    #[cfg(unix)]
    fn open_cached(&mut self) -> io::Result<(PathBuf, SourceInput<'a>)> {
        let source = self.source;
        let file = crate::rule_updater::cache_file(&source.path, None).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "remote cache unavailable; offline checks never download; daemon startup can fetch missing caches: {error}"
                    ),
                )
            })?;
        self.remote_cache_opened = true;
        Ok((source.path.clone(), SourceInput::File(file)))
    }
    fn open_local(&self) -> io::Result<(PathBuf, SourceInput<'a>)> {
        let source = self.source;
        let path = std::fs::canonicalize(&source.path)?;
        if !std::fs::metadata(&path)?.is_file() {
            return Err(invalid("rule source must be a regular file"));
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // A concurrent replacement with a FIFO must not strand the compiler worker.
            options.custom_flags(libc::O_NONBLOCK);
        }
        let file = options.open(&path)?;
        Ok((path, SourceInput::File(file)))
    }

    fn validate_format_options(&self, format: Format) -> io::Result<()> {
        if !matches!(
            format,
            Format::MihomoYaml | Format::MihomoText | Format::Mrs
        ) && self.source.behavior.is_some()
        {
            return Err(invalid("behavior is only valid for Mihomo formats"));
        }
        if !matches!(format, Format::GeositeDat | Format::GeoipDat)
            && (self.source.code.is_some() || !self.source.attributes.is_empty())
        {
            return Err(invalid(
                "code and attributes are only valid for DAT formats",
            ));
        }
        Ok(())
    }
    fn inspect_input(
        &mut self,
        owner: &CompilerEffects<'_>,
        path: &Path,
        input: &mut SourceInput<'a>,
    ) -> io::Result<(usize, Format)> {
        let source = self.source;
        let url_hint = source.url_format()?;
        self.started = Some(std::time::Instant::now());
        let size = input.size()?;
        let mut prefix = [0; 4];
        let prefix = &mut prefix[..size.min(4)];
        input.read_prefix(prefix)?;
        let remote_hint = owner.remote_files.get(path).copied().flatten();
        let format = source.format_with_hint(prefix, url_hint.or(remote_hint))?;
        self.validate_format_options(format)?;
        Ok((size, format))
    }
    fn mihomo(
        &self,
        bytes: &[u8],
        format: Format,
        charge: &mut dyn Charge,
    ) -> io::Result<Expression> {
        let behavior = self
            .source
            .behavior
            .ok_or_else(|| invalid("Mihomo YAML/text requires behavior"))?;
        mihomo::decode(bytes, format == Format::MihomoYaml, behavior, charge)
    }
    fn geodata(
        &self,
        bytes: &[u8],
        format: Format,
        charge: &mut dyn Charge,
    ) -> io::Result<Expression> {
        let code = self
            .source
            .code
            .as_deref()
            .ok_or_else(|| invalid("DAT sources require an explicit code"))?;
        geodata::decode(
            bytes,
            format == Format::GeoipDat,
            code,
            &self.source.attributes,
            charge,
        )
    }
}

impl<'a, C> ReadSource<Expression, CompilerEffects<'_>> for SourceReader<'a, C> {
    type Format = Format;
    type Input = SourceInput<'a>;

    fn memory(&mut self, owner: &CompilerEffects<'_>) -> MemoryLookup<SourceKey, Format> {
        if self.bytes.is_some() || !owner.remote_files.contains_key(&self.source.path) {
            return MemoryLookup::Fallback;
        }
        let Some(memory) = owner.memory else {
            return MemoryLookup::Fallback;
        };
        let Some(loaded) = memory.get(&self.source.path) else {
            return MemoryLookup::AuthoritativeMiss;
        };
        MemoryLookup::Present {
            key: SourceKey::new(self.source.path.clone(), loaded.format, self.source),
            format: loaded.format,
            predicate: loaded.predicate.clone(),
            retained_bytes: loaded.retained_bytes(),
        }
    }

    fn inspect(
        &mut self,
        owner: &CompilerEffects<'_>,
    ) -> Result<InspectedSource<SourceKey, Format, Self::Input>, RuleCompileError> {
        let (path, mut input) = self.open(
            #[cfg(unix)]
            owner,
        )?;
        let source = self.source;
        let (size, format) = self.inspect_input(owner, &path, &mut input)?;
        let remote = source.url.is_some() || owner.remote_files.contains_key(&path);
        Ok(InspectedSource {
            key: SourceKey::new(path, format, source),
            format,
            input,
            size,
            remote,
            expansion: match format {
                Format::SingboxJson => InputExpansion::Json,
                _ => InputExpansion::Other,
            },
        })
    }

    fn decode(
        &mut self,
        format: Format,
        input: Self::Input,
        size: usize,
        charge: &mut dyn Charge,
    ) -> Result<Expression, RuleCompileError> {
        let bytes = input.read_all(size)?;
        let source = self.source;
        let expression = match format {
            Format::Srs => srs::decode(&bytes, charge),
            Format::SingboxJson => singbox::decode(&bytes, charge),
            Format::MihomoYaml | Format::MihomoText => self.mihomo(&bytes, format, charge),
            Format::Mrs => mrs::decode(&bytes, source.behavior, charge),
            Format::GeositeDat | Format::GeoipDat => self.geodata(&bytes, format, charge),
        }?;
        Ok(expression)
    }

    fn redact_remote(&self, error: RuleCompileError) -> RuleCompileError {
        io::Error::new(
            error.0.kind(),
            "remote rule data failed validation (details redacted)",
        )
        .into()
    }

    fn loaded(&self, format: Format, size: usize) {
        log::info!(
            "Loaded rule source {} ({format:?}, {size} bytes) in {:?}",
            self.source.path.display(),
            self.started.expect("inspected rule source").elapsed()
        );
    }
}

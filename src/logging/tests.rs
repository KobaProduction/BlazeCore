use super::*;
use log::Level;

fn check_file_records(writer: &dyn LogWriter, path: &std::path::Path) {
    let record = Record::builder().args(format_args!("unused")).build();
    writer.write_log(
            &record,
            "peer\r\nforged\t\u{1b}[31m\u{0}\u{7}\u{7f}\u{85}\u{2028}\u{2029}\u{202e}\u{2066} caf\u{e9} \u{65e5}\u{672c}",
        );
    writer.write_log(&record, "next record");
    writer.flush();
    let contents = std::fs::read_to_string(path).unwrap();
    assert_eq!(
        contents,
        "peer\\r\\nforged\\t\\u{1b}[31m\\u{0}\\u{7}\\u{7f}\\u{85}\\u{2028}\\u{2029}\\u{202e}\\u{2066} caf\u{e9} \u{65e5}\u{672c}\nnext record\n"
    );
    assert_eq!(contents.lines().count(), 2);
    assert!(contents.chars().all(|c| !c.is_control() || c == '\n'));
}

#[test]
fn file_writer_escapes_controls_and_preserves_unicode() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("log");
    let writer = FileLogWriter::new(path.to_str().unwrap()).unwrap();
    check_file_records(&writer, &path);
}

#[test]
fn dynamic_file_writer_escapes_records_after_installation() {
    static FILE: std::sync::OnceLock<parking_lot::Mutex<Option<Arc<FileLogWriter>>>> =
        std::sync::OnceLock::new();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("log");
    let writer = DynamicFileLogWriter::new(&FILE);
    let record = Record::builder().args(format_args!("unused")).build();
    writer.write_log(&record, "before initialization");
    writer.flush();
    let file = FILE.get_or_init(|| parking_lot::Mutex::new(None));
    writer.write_log(&record, "before installation");
    writer.flush();
    *file.lock() = Some(Arc::new(
        FileLogWriter::new(path.to_str().unwrap()).unwrap(),
    ));
    check_file_records(&writer, &path);
    *file.lock() = None;
    writer.write_log(&record, "after removal");
    writer.flush();
    assert_eq!(std::fs::read_to_string(path).unwrap().lines().count(), 2);
}

#[test]
fn repeated_logger_init_returns_error_and_drains_rejected_writer() {
    let _capture = test_capture::Capture::new();
    let original_default = default_level();
    let original_max = log::max_level();
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("rejected.log");
    reject_writer(&path);
    assert_eq!(default_level(), original_default);
    assert_eq!(log::max_level(), original_max);
    assert_eq!(
        std::fs::read_to_string(path).unwrap(),
        "before rejected init\n"
    );
}
fn reject_writer(path: &std::path::Path) {
    let writer = FileLogWriter::new(path.to_str().unwrap()).unwrap();
    writer.write_log(&Record::builder().build(), "before rejected init");
    assert!(
        init_multi_logger(
            vec![Box::new(writer)],
            vec![Directive {
                name: None,
                level: LevelFilter::Off
            }],
        )
        .is_err()
    );
}
/// Builds a MultiLogger (no writers) from directives for testing matches().
fn logger_from(mut directives: Vec<Directive>) -> MultiLogger {
    directives.sort_by_key(|d| d.name.as_ref().map_or(0, |n| n.len()));
    MultiLogger {
        writers: vec![],
        directives,
    }
}

#[test]
fn parse_log_level_valid() {
    assert_eq!(parse_log_level("info"), Some(LevelFilter::Info));
    assert_eq!(parse_log_level("ERROR"), Some(LevelFilter::Error));
    assert_eq!(parse_log_level("Debug"), Some(LevelFilter::Debug));
    assert_eq!(parse_log_level("off"), Some(LevelFilter::Off));
}

#[test]
fn parse_log_level_invalid() {
    assert_eq!(parse_log_level(""), None);
    assert_eq!(parse_log_level("verbose"), None);
    assert_eq!(parse_log_level("inf"), None);
}

#[test]
fn parse_directives_blanket_level() {
    let dirs = parse_directives("info");
    assert_eq!(dirs.len(), 1);
    assert!(dirs[0].name.is_none());
    assert_eq!(dirs[0].level, LevelFilter::Info);
}

#[test]
fn parse_directives_single_target() {
    let dirs = parse_directives("blazecore=debug");
    assert_eq!(dirs.len(), 1);
    assert_eq!(dirs[0].name.as_deref(), Some("blazecore"));
    assert_eq!(dirs[0].level, LevelFilter::Debug);
}

#[test]
fn parse_directives_mixed() {
    let dirs = parse_directives("warn,blazecore=info,quinn=error");
    assert_eq!(dirs.len(), 3);
    // Should contain a blanket warn and two targeted directives
    let blanket = dirs.iter().find(|d| d.name.is_none()).unwrap();
    assert_eq!(blanket.level, LevelFilter::Warn);
    let blazecore = dirs
        .iter()
        .find(|d| d.name.as_deref() == Some("blazecore"))
        .unwrap();
    assert_eq!(blazecore.level, LevelFilter::Info);
    let quinn = dirs
        .iter()
        .find(|d| d.name.as_deref() == Some("quinn"))
        .unwrap();
    assert_eq!(quinn.level, LevelFilter::Error);
}

#[test]
fn parse_directives_empty_falls_back_to_error() {
    let dirs = parse_directives("");
    assert_eq!(dirs.len(), 1);
    assert!(dirs[0].name.is_none());
    assert_eq!(dirs[0].level, LevelFilter::Error);
}

#[test]
fn parse_directives_invalid_level_skipped() {
    let dirs = parse_directives("blazecore=bogus,info");
    // "blazecore=bogus" is skipped, "info" is kept
    assert_eq!(dirs.len(), 1);
    assert!(dirs[0].name.is_none());
    assert_eq!(dirs[0].level, LevelFilter::Info);
}

#[test]
fn matches_blanket_error_default() {
    let logger = logger_from(vec![Directive {
        name: None,
        level: LevelFilter::Error,
    }]);
    assert!(logger.matches(Level::Error, "blazecore::tcp"));
    assert!(!logger.matches(Level::Warn, "blazecore::tcp"));
    assert!(!logger.matches(Level::Info, "blazecore::tcp"));
    assert!(logger.matches(Level::Error, "quinn::connection"));
}

#[test]
fn matches_blanket_info() {
    let logger = logger_from(vec![Directive {
        name: None,
        level: LevelFilter::Info,
    }]);
    assert!(logger.matches(Level::Error, "blazecore"));
    assert!(logger.matches(Level::Warn, "quinn"));
    assert!(logger.matches(Level::Info, "blazecore::tcp"));
    assert!(!logger.matches(Level::Debug, "blazecore::tcp"));
}

#[test]
fn matches_targeted_only() {
    // blazecore=info with no blanket → only blazecore passes, others filtered out
    let logger = logger_from(vec![Directive {
        name: Some("blazecore".into()),
        level: LevelFilter::Info,
    }]);
    assert!(logger.matches(Level::Info, "blazecore::tcp"));
    assert!(logger.matches(Level::Error, "blazecore"));
    assert!(!logger.matches(Level::Info, "quinn::connection"));
    assert!(!logger.matches(Level::Error, "rustls"));
}

#[test]
fn matches_blanket_plus_override() {
    // warn,blazecore=debug → blazecore gets debug, everything else gets warn
    let logger = logger_from(parse_directives("warn,blazecore=debug"));
    assert!(logger.matches(Level::Debug, "blazecore::tcp"));
    assert!(logger.matches(Level::Info, "blazecore"));
    assert!(logger.matches(Level::Warn, "quinn"));
    assert!(!logger.matches(Level::Info, "quinn"));
    assert!(!logger.matches(Level::Debug, "rustls"));
    assert!(logger.matches(Level::Error, "rustls"));
}

#[test]
fn matches_longest_prefix_wins() {
    // blazecore=warn,blazecore::tcp=debug → blazecore::tcp gets debug, blazecore gets warn
    let logger = logger_from(parse_directives("blazecore=warn,blazecore::tcp=debug"));
    assert!(logger.matches(Level::Debug, "blazecore::tcp"));
    assert!(logger.matches(Level::Debug, "blazecore::tcp::handler"));
    assert!(!logger.matches(Level::Debug, "blazecore::config"));
    assert!(logger.matches(Level::Warn, "blazecore::config"));
    assert!(!logger.matches(Level::Info, "blazecore::config"));
}

#[test]
fn matches_off_suppresses() {
    let logger = logger_from(vec![Directive {
        name: None,
        level: LevelFilter::Off,
    }]);
    assert!(!logger.matches(Level::Error, "blazecore"));
    assert!(!logger.matches(Level::Error, "anything"));
}

#[test]
fn matches_no_directives() {
    let logger = logger_from(vec![]);
    assert!(!logger.matches(Level::Error, "blazecore"));
}

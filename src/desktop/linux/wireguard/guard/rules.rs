use super::*;

pub(super) fn check_rules(rules: &[RuleMessage], mark: u32, table: u32) -> io::Result<()> {
    let mut matching: Vec<_> = rules
        .iter()
        .filter(|rule| may_match_mark(rule, mark))
        .collect();
    matching.sort_by_key(|rule| priority(rule));
    let [first, remaining @ ..] = matching.as_slice() else {
        return Err(unsupported(
            "operator WireGuard requires an exact first marked underlay rule",
        ));
    };
    if !guard_rule(first, mark, table)
        || remaining
            .first()
            .is_some_and(|rule| priority(rule) == priority(first))
    {
        return Err(unsupported(
            "operator WireGuard requires an exact first marked underlay rule",
        ));
    }
    Ok(())
}

pub(super) fn check_unmarked_rules(rules: &[RuleMessage], table: u32) -> io::Result<()> {
    let mut matching: Vec<_> = rules
        .iter()
        .filter(|rule| may_match_mark(rule, 0))
        .collect();
    matching.sort_by_key(|rule| priority(rule));
    if let [local, protected, main, later @ ..] = matching.as_slice()
        && plain_unmarked_lookup(local, LOCAL_TABLE)
        && plain_unmarked_lookup(protected, table)
        && plain_unmarked_lookup(main, MAIN_TABLE)
        && priority(local) < priority(protected)
        && priority(protected) < priority(main)
        && later
            .first()
            .is_none_or(|rule| priority(rule) > priority(main))
    {
        return Ok(());
    }
    Err(unsupported(
        "operator WireGuard requires unmarked traffic to look up local then protected then main",
    ))
}

fn plain_unmarked_lookup(rule: &RuleMessage, table: u32) -> bool {
    plain_header(rule)
        && !rule.header.flags.intersects(!RuleFlags::Permanent)
        && matches_table(rule, table)
        && single_priority(rule)
        && rule.attributes.iter().all(|attribute| match attribute {
            RuleAttribute::Table(actual) => *actual == table,
            RuleAttribute::Priority(_)
            | RuleAttribute::Protocol(_)
            | RuleAttribute::SuppressPrefixLen(u32::MAX)
            | RuleAttribute::SuppressIfGroup(u32::MAX) => true,
            _ => false,
        })
}

fn matches_table(rule: &RuleMessage, table: u32) -> bool {
    u32::from(rule.header.table) == table
        || (rule.header.table == 0 && rule.attributes.contains(&RuleAttribute::Table(table)))
}
fn single_priority(rule: &RuleMessage) -> bool {
    rule.attributes
        .iter()
        .filter(|attribute| matches!(attribute, RuleAttribute::Priority(_)))
        .count()
        <= 1
}
fn plain_header(rule: &RuleMessage) -> bool {
    rule.header.action == RuleAction::ToTable
        && rule.header.src_len == 0
        && rule.header.dst_len == 0
        && rule.header.tos == 0
}

fn priority(rule: &RuleMessage) -> u32 {
    rule.attributes
        .iter()
        .filter_map(|attribute| match attribute {
            RuleAttribute::Priority(priority) => Some(*priority),
            _ => None,
        })
        .min()
        .unwrap_or(0)
}

pub(super) fn may_match_mark(rule: &RuleMessage, mark: u32) -> bool {
    if rule.header.flags.intersects(!RuleFlags::Permanent) {
        return true;
    }
    let mut marks = rule.attributes.iter().filter_map(mark_value);
    let mut masks = rule.attributes.iter().filter_map(mask_value);
    match (marks.next(), marks.next(), masks.next(), masks.next()) {
        (Some(selected), None, mask, None) => {
            let mask = mask.unwrap_or(if selected == 0 { 0 } else { u32::MAX });
            selected & mask == mark & mask
        }
        _ => true,
    }
}

fn mark_value(attribute: &RuleAttribute) -> Option<u32> {
    match attribute {
        RuleAttribute::FwMark(mark) => Some(*mark),
        _ => None,
    }
}
fn mask_value(attribute: &RuleAttribute) -> Option<u32> {
    match attribute {
        RuleAttribute::FwMask(mask) => Some(*mask),
        _ => None,
    }
}

fn guard_rule(rule: &RuleMessage, mark: u32, table: u32) -> bool {
    let table_id = rule
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            RuleAttribute::Table(table) => Some(*table),
            _ => None,
        })
        .unwrap_or(u32::from(rule.header.table));
    plain_header(rule)
        && rule.header.flags.is_empty()
        && table_id == table
        && rule.attributes.contains(&RuleAttribute::FwMark(mark))
        && rule.attributes.contains(&RuleAttribute::FwMask(u32::MAX))
        && rule.attributes.iter().all(marked_attribute)
}
fn marked_attribute(attribute: &RuleAttribute) -> bool {
    matches!(
        attribute,
        RuleAttribute::FwMark(_)
                    | RuleAttribute::FwMask(_)
                    | RuleAttribute::Priority(_)
                    | RuleAttribute::Table(_)
                    | RuleAttribute::Protocol(_)
                    // The kernel dumps the unset suppression threshold as -1.
                    | RuleAttribute::SuppressPrefixLen(u32::MAX)
    )
}

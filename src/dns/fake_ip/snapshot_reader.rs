use super::{Entry, Snapshot, invalid_json};
use serde::Deserialize;
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::io::{self, Read};
use std::marker::PhantomData;
use std::net::IpAddr;
#[derive(Deserialize)]
#[serde(field_identifier, rename_all = "snake_case")]
enum SnapshotField {
    Version,
    Owner,
    Ipv4Range,
    Ipv6Range,
    MaxEntries,
    CursorV4,
    CursorV6,
    Entries,
}

#[derive(Default)]
struct Fields {
    version: Option<u32>,
    owner: Option<String>,
    ipv4_range: Option<Option<String>>,
    ipv6_range: Option<Option<String>>,
    max_entries: Option<usize>,
    cursor_v4: Option<Option<IpAddr>>,
    cursor_v6: Option<Option<IpAddr>>,
    entries: Option<Vec<(String, Entry)>>,
}
impl Fields {
    fn read<'de, A: MapAccess<'de>>(
        &mut self,
        field: SnapshotField,
        map: &mut A,
        limit: usize,
    ) -> Result<(), A::Error> {
        use SnapshotField::*;
        match field {
            Version => read_field(map, "version", &mut self.version, PhantomData),
            Owner => read_field(map, "owner", &mut self.owner, PhantomData),
            Ipv4Range => read_field(map, "ipv4_range", &mut self.ipv4_range, PhantomData),
            Ipv6Range => read_field(map, "ipv6_range", &mut self.ipv6_range, PhantomData),
            MaxEntries => read_field(map, "max_entries", &mut self.max_entries, PhantomData),
            CursorV4 => read_field(map, "cursor_v4", &mut self.cursor_v4, PhantomData),
            CursorV6 => read_field(map, "cursor_v6", &mut self.cursor_v6, PhantomData),
            Entries => read_field(map, "entries", &mut self.entries, EntryLimit(limit)),
        }
    }
    fn finish<E: de::Error>(self) -> Result<Snapshot, E> {
        Ok(Snapshot {
            version: self
                .version
                .ok_or_else(|| de::Error::missing_field("version"))?,
            owner: self
                .owner
                .ok_or_else(|| de::Error::missing_field("owner"))?,
            ipv4_range: self.ipv4_range.unwrap_or_default(),
            ipv6_range: self.ipv6_range.unwrap_or_default(),
            max_entries: self
                .max_entries
                .ok_or_else(|| de::Error::missing_field("max_entries"))?,
            cursor_v4: self.cursor_v4.unwrap_or_default(),
            cursor_v6: self.cursor_v6.unwrap_or_default(),
            entries: self
                .entries
                .ok_or_else(|| de::Error::missing_field("entries"))?,
        })
    }
}
struct SnapshotSeed(usize);

impl<'de> DeserializeSeed<'de> for SnapshotSeed {
    type Value = Snapshot;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Snapshot, D::Error> {
        decoder.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for SnapshotSeed {
    type Value = Snapshot;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a fake DNS snapshot")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Snapshot, A::Error> {
        let mut fields = Fields::default();
        while let Some(field) = map.next_key()? {
            fields.read(field, &mut map, self.0)?;
        }
        fields.finish()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Snapshot, A::Error> {
        Ok(Snapshot {
            version: read_position(&mut seq, 0, PhantomData)?,
            owner: read_position(&mut seq, 1, PhantomData)?,
            ipv4_range: read_position(&mut seq, 2, PhantomData)?,
            ipv6_range: read_position(&mut seq, 3, PhantomData)?,
            max_entries: read_position(&mut seq, 4, PhantomData)?,
            cursor_v4: read_position(&mut seq, 5, PhantomData)?,
            cursor_v6: read_position(&mut seq, 6, PhantomData)?,
            entries: read_position(&mut seq, 7, EntryLimit(self.0))?,
        })
    }
}

fn read_field<'de, A: MapAccess<'de>, D: DeserializeSeed<'de>>(
    map: &mut A,
    name: &'static str,
    field: &mut Option<D::Value>,
    seed: D,
) -> Result<(), A::Error> {
    if field.is_some() {
        return Err(de::Error::duplicate_field(name));
    }
    *field = Some(map.next_value_seed(seed)?);
    Ok(())
}

fn read_position<'de, A: SeqAccess<'de>, D: DeserializeSeed<'de>>(
    seq: &mut A,
    index: usize,
    seed: D,
) -> Result<D::Value, A::Error> {
    seq.next_element_seed(seed)?
        .ok_or_else(|| de::Error::invalid_length(index, &"eight snapshot fields"))
}

struct EntryLimit(usize);

impl<'de> DeserializeSeed<'de> for EntryLimit {
    type Value = Vec<(String, Entry)>;

    fn deserialize<D: de::Deserializer<'de>>(self, decoder: D) -> Result<Self::Value, D::Error> {
        decoder.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for EntryLimit {
    type Value = Vec<(String, Entry)>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("an array of fake DNS entries")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut entries = Vec::new();
        while entries.len() < self.0 {
            let Some(entry) = seq.next_element()? else {
                return Ok(entries);
            };
            entries.push(entry);
        }
        seq.next_element_seed(RejectExtraEntry)?;
        Ok(entries)
    }
}

struct RejectExtraEntry;

impl<'de> DeserializeSeed<'de> for RejectExtraEntry {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, _: D) -> Result<(), D::Error> {
        Err(de::Error::custom(
            "fake DNS snapshot exceeds configured entry count",
        ))
    }
}

pub(super) fn read_snapshot(reader: impl Read, max_entries: usize) -> io::Result<Snapshot> {
    let mut decoder = serde_json::Deserializer::from_reader(reader);
    let snapshot = SnapshotSeed(max_entries)
        .deserialize(&mut decoder)
        .map_err(invalid_json)?;
    decoder.end().map_err(invalid_json)?;
    Ok(snapshot)
}

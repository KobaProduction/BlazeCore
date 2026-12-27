use super::*;
use serde::de::{Error, MapAccess, Visitor};
use std::fmt;

impl<'de> Deserialize<'de> for NamedPem {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_map(NamedPemVisitor)
    }
}

struct NamedPemVisitor;

impl<'de> Visitor<'de> for NamedPemVisitor {
    type Value = NamedPem;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a NamedPem with 'pem' and either 'path' or 'data' fields")
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut fields = PemFields::default();
        while let Some(key) = map.next_key::<String>()? {
            let (field, name) = fields.select::<A::Error>(&key)?;
            if field.is_some() {
                return Err(Error::duplicate_field(name));
            }
            *field = Some(map.next_value()?);
        }
        fields.finish()
    }
}

#[derive(Default)]
struct PemFields {
    name: Option<String>,
    path: Option<String>,
    data: Option<String>,
}

type PemSlot<'a> = (&'a mut Option<String>, &'static str);

impl PemFields {
    fn select<E: Error>(&mut self, key: &str) -> Result<PemSlot<'_>, E> {
        match key {
            "pem" => Ok((&mut self.name, "pem")),
            "path" => Ok((&mut self.path, "path")),
            "data" => Ok((&mut self.data, "data")),
            _ => Err(Error::unknown_field(key, &["pem", "path", "data"])),
        }
    }
    fn finish<E: Error>(self) -> Result<NamedPem, E> {
        let pem = self.name.ok_or_else(|| E::missing_field("pem"))?;
        let source = match (self.path, self.data) {
            (Some(path), None) => PemSource::Path(path),
            (None, Some(data)) => PemSource::Data(data),
            (Some(_), Some(_)) => {
                return Err(E::custom(
                    "NamedPem cannot have both 'path' and 'data' fields",
                ));
            }
            (None, None) => {
                return Err(E::custom(
                    "NamedPem must have either 'path' or 'data' field",
                ));
            }
        };
        Ok(NamedPem { pem, source })
    }
}

impl Serialize for NamedPem {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::ser::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("pem", &self.pem)?;

        match &self.source {
            PemSource::Path(path) => {
                map.serialize_entry("path", path)?;
            }
            PemSource::Data(data) => {
                map.serialize_entry("data", data)?;
            }
        }

        map.end()
    }
}

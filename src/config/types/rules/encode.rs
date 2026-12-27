use super::*;
use serde::ser::SerializeMap;
impl<C: Serialize, A: Serialize> Serialize for RuleRecord<C, A> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        if self.criteria.compiled.is_some() {
            return Err(serde::ser::Error::custom(
                "compiled runtime rules cannot be serialized",
            ));
        }

        let count = self.action.field_count() + self.criteria.field_count();
        let mut map = serializer.serialize_map(Some(count))?;
        self.criteria.write_fields(&mut map)?;
        self.action.write_fields(&mut map)?;
        map.end()
    }
}
impl<A: Serialize> RuleCriteria<A> {
    fn field_count(&self) -> usize {
        1 + usize::from(self.no_resolve)
            + usize::from(self.anti_dpi.is_some())
            + usize::from(self.anti_dpi.as_ref().is_some_and(|p| p.required))
            + usize::from(self.anti_dpi_auto.is_some())
    }
    fn write_fields<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
        self.write_expression(map)?;
        if self.no_resolve {
            map.serialize_entry("no_resolve", &true)?;
        }
        if let Some(profile) = &self.anti_dpi {
            map.serialize_entry("anti_dpi", profile)?;
            if profile.required {
                map.serialize_entry("require_anti_dpi", &true)?;
            }
        }
        if let Some(auto) = &self.anti_dpi_auto {
            map.serialize_entry("anti_dpi_auto", auto)?;
        }
        Ok(())
    }
    fn write_expression<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
        match &self.expression {
            Expression::Legacy(masks) => map.serialize_entry("masks", masks)?,
            expression => {
                // Rule expressions are serialized as predicate objects.
                map.serialize_entry(
                    "conditions",
                    &serde_json::to_value(expression).map_err(serde::ser::Error::custom)?,
                )?;
            }
        }
        Ok(())
    }
}

impl<C: Serialize> Serialize for RuleActionRecord<C> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut map = serializer.serialize_map(Some(self.field_count()))?;
        self.write_fields(&mut map)?;
        map.end()
    }
}

impl<C: Serialize> RuleActionRecord<C> {
    fn field_count(&self) -> usize {
        match self {
            Self::Block => 1,
            Self::Allow {
                override_address,
                client_chains,
            } => {
                1 + usize::from(override_address.is_some()) + usize::from(!client_chains.is_empty())
            }
        }
    }
    fn write_fields<M: SerializeMap>(&self, map: &mut M) -> Result<(), M::Error> {
        match self {
            RuleActionRecord::Block => {
                map.serialize_entry("action", "block")?;
            }
            RuleActionRecord::Allow {
                override_address,
                client_chains,
            } => {
                map.serialize_entry("action", "allow")?;
                if let Some(addr) = override_address {
                    map.serialize_entry("override_address", &addr.to_string())?;
                }
                if !client_chains.is_empty() {
                    map.serialize_entry("client_chains", client_chains)?;
                }
            }
        }
        Ok(())
    }
}

use super::*;
impl Rule {
    pub(in super::super) fn validate(&self) -> io::Result<()> {
        if self.conditions.len() > 16 {
            return Err(io::Error::other("too many WFP filter conditions"));
        }
        for (index, c) in self.conditions.iter().enumerate() {
            if self.conditions[..index].iter().any(|v| v.field == c.field)
                || !field_allowed(self.layer, c.field)
                || !value_allowed(c)
            {
                return Err(io::Error::other("invalid WFP layer/condition contract"));
            }
        }
        self.validate_compartment()
    }
    fn validate_compartment(&self) -> io::Result<()> {
        if !self
            .conditions
            .iter()
            .any(|c| c.field == Field::Compartment && c.value == Value::U32(1))
        {
            return Err(io::Error::other(
                "WFP guard requires the primary compartment",
            ));
        }
        Ok(())
    }
}
fn field_allowed(layer: Layer, field: Field) -> bool {
    match layer {
        Layer::Bind4 | Layer::Bind6 => matches!(
            field,
            Field::App | Field::Service | Field::Protocol | Field::LocalPort | Field::Compartment
        ),
        Layer::Connect4 | Layer::Connect6 => socket_field(field) || field == Field::NextHop,
        Layer::Receive4 | Layer::Receive6 => socket_field(field) || field == Field::Arrival,
        Layer::Forward4 | Layer::Forward6 => matches!(
            field,
            Field::Source
                | Field::Destination
                | Field::Egress
                | Field::Ingress
                | Field::Compartment
        ),
    }
}
fn socket_field(field: Field) -> bool {
    matches!(
        field,
        Field::App
            | Field::Service
            | Field::Protocol
            | Field::LocalPort
            | Field::RemotePort
            | Field::Remote
            | Field::Compartment
            | Field::Flags
    )
}
fn value_allowed(c: &Condition) -> bool {
    match c.field {
        Field::App => c.value == Value::App,
        Field::Service => c.value == Value::Service,
        Field::Protocol => matches!(c.value, Value::U8(_)),
        Field::LocalPort | Field::RemotePort => matches!(c.value, Value::U16(_)),
        Field::Compartment | Field::Flags | Field::Ingress => matches!(c.value, Value::U32(_)),
        Field::NextHop | Field::Arrival | Field::Egress => matches!(c.value, Value::U64(_)),
        Field::Source | Field::Destination | Field::Remote => matches!(c.value, Value::Prefix(_)),
    }
}

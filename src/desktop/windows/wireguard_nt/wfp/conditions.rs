use super::*;
pub(super) enum Storage {
    Small(FWP_CONDITION_VALUE0),
    U64(Box<u64>),
    V4(Box<FWP_V4_ADDR_AND_MASK>),
    V6(Box<FWP_V6_ADDR_AND_MASK>),
    Bytes(Box<FWP_BYTE_BLOB>, bool),
}
impl Storage {
    pub(super) fn new(c: &Condition, identity: &Identity) -> io::Result<Self> {
        Ok(match c.value {
            Value::U8(v) => Self::Small(FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint8: v },
            }),
            Value::U16(v) => Self::Small(FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT16,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint16: v },
            }),
            Value::U32(v) => Self::Small(FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 { uint32: v },
            }),
            Value::U64(v) => Self::U64(Box::new(v)),
            Value::Prefix(prefix) => Self::prefix(prefix),
            Value::App => Self::Bytes(Box::new(blob(&identity.app)), false),
            Value::Service => Self::Bytes(Box::new(blob(&identity.descriptor)), true),
        })
    }
    fn prefix(network: ipnetwork::IpNetwork) -> Self {
        match network {
            ipnetwork::IpNetwork::V4(p) => Self::V4(Box::new(FWP_V4_ADDR_AND_MASK {
                addr: u32::from(p.network()),
                mask: u32::from(p.mask()),
            })),
            ipnetwork::IpNetwork::V6(p) => Self::V6(Box::new(FWP_V6_ADDR_AND_MASK {
                addr: p.network().octets(),
                prefixLength: p.prefix(),
            })),
        }
    }
    pub(super) fn condition(&self, c: &Condition) -> FWPM_FILTER_CONDITION0 {
        FWPM_FILTER_CONDITION0 {
            fieldKey: field(c.field),
            matchType: matching(c),
            conditionValue: self.value(),
        }
    }
    fn value(&self) -> FWP_CONDITION_VALUE0 {
        match self {
            Self::Small(v) => *v,
            Self::U64(v) => integer(v),
            Self::V4(v) => value(
                FWP_V4_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: ptr::from_ref(&**v).cast_mut(),
                },
            ),
            Self::V6(v) => value(
                FWP_V6_ADDR_MASK,
                FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: ptr::from_ref(&**v).cast_mut(),
                },
            ),
            Self::Bytes(v, sd) => bytes(v, *sd),
        }
    }
}
fn integer(v: &u64) -> FWP_CONDITION_VALUE0 {
    value(
        FWP_UINT64,
        FWP_CONDITION_VALUE0_0 {
            uint64: ptr::from_ref(v).cast_mut(),
        },
    )
}
fn bytes(v: &FWP_BYTE_BLOB, sd: bool) -> FWP_CONDITION_VALUE0 {
    let kind = if sd {
        FWP_SECURITY_DESCRIPTOR_TYPE
    } else {
        FWP_BYTE_BLOB_TYPE
    };
    value(
        kind,
        FWP_CONDITION_VALUE0_0 {
            byteBlob: ptr::from_ref(v).cast_mut(),
        },
    )
}
fn value(kind: FWP_DATA_TYPE, data: FWP_CONDITION_VALUE0_0) -> FWP_CONDITION_VALUE0 {
    FWP_CONDITION_VALUE0 {
        r#type: kind,
        Anonymous: data,
    }
}
fn matching(c: &Condition) -> FWP_MATCH_TYPE {
    if c.field == Field::Flags {
        FWP_MATCH_FLAGS_ALL_SET
    } else if c.not {
        FWP_MATCH_NOT_EQUAL
    } else {
        FWP_MATCH_EQUAL
    }
}
pub(super) fn condition_equal(a: &FWPM_FILTER_CONDITION0, b: &FWPM_FILTER_CONDITION0) -> bool {
    if !same(a.fieldKey, b.fieldKey)
        || a.matchType != b.matchType
        || a.conditionValue.r#type != b.conditionValue.r#type
    {
        return false;
    }
    let (a, b) = (a.conditionValue, b.conditionValue);
    // Both unions are selected by their checked discriminant, and WFP owns all readback storage.
    unsafe {
        match a.r#type {
            FWP_UINT8 => a.Anonymous.uint8 == b.Anonymous.uint8,
            FWP_UINT16 => a.Anonymous.uint16 == b.Anonymous.uint16,
            FWP_UINT32 => a.Anonymous.uint32 == b.Anonymous.uint32,
            FWP_UINT64 => {
                !a.Anonymous.uint64.is_null() && *a.Anonymous.uint64 == *b.Anonymous.uint64
            }
            _ => address_or_blob_equal(a, b),
        }
    }
}
fn address_or_blob_equal(a: FWP_CONDITION_VALUE0, b: FWP_CONDITION_VALUE0) -> bool {
    unsafe {
        match a.r#type {
            FWP_V4_ADDR_MASK => {
                !a.Anonymous.v4AddrMask.is_null()
                    && (*a.Anonymous.v4AddrMask).addr == (*b.Anonymous.v4AddrMask).addr
                    && (*a.Anonymous.v4AddrMask).mask == (*b.Anonymous.v4AddrMask).mask
            }
            FWP_V6_ADDR_MASK => {
                !a.Anonymous.v6AddrMask.is_null()
                    && (*a.Anonymous.v6AddrMask).addr == (*b.Anonymous.v6AddrMask).addr
                    && (*a.Anonymous.v6AddrMask).prefixLength
                        == (*b.Anonymous.v6AddrMask).prefixLength
            }
            FWP_BYTE_BLOB_TYPE | FWP_SECURITY_DESCRIPTOR_TYPE => blob_equal(a, b),
            _ => false,
        }
    }
}
fn blob_equal(a: FWP_CONDITION_VALUE0, b: FWP_CONDITION_VALUE0) -> bool {
    unsafe {
        !a.Anonymous.byteBlob.is_null()
            && equal_blob(
                *a.Anonymous.byteBlob,
                std::slice::from_raw_parts(
                    (*b.Anonymous.byteBlob).data,
                    (*b.Anonymous.byteBlob).size as usize,
                ),
            )
    }
}
fn field(f: Field) -> GUID {
    match f {
        Field::App => FWPM_CONDITION_ALE_APP_ID,
        Field::Service => FWPM_CONDITION_ALE_USER_ID,
        Field::Protocol => FWPM_CONDITION_IP_PROTOCOL,
        Field::LocalPort => FWPM_CONDITION_IP_LOCAL_PORT,
        Field::RemotePort => FWPM_CONDITION_IP_REMOTE_PORT,
        Field::Remote => FWPM_CONDITION_IP_REMOTE_ADDRESS,
        network => network_field(network),
    }
}
fn network_field(f: Field) -> GUID {
    match f {
        Field::NextHop => FWPM_CONDITION_IP_NEXTHOP_INTERFACE,
        Field::Arrival => FWPM_CONDITION_IP_ARRIVAL_INTERFACE,
        Field::Egress => FWPM_CONDITION_IP_FORWARD_INTERFACE,
        Field::Ingress => FWPM_CONDITION_SOURCE_INTERFACE_INDEX,
        Field::Source => FWPM_CONDITION_IP_SOURCE_ADDRESS,
        Field::Destination => FWPM_CONDITION_IP_DESTINATION_ADDRESS,
        Field::Compartment => FWPM_CONDITION_COMPARTMENT_ID,
        Field::Flags => FWPM_CONDITION_FLAGS,
        _ => unreachable!("socket fields already mapped"),
    }
}

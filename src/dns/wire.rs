//! Minimal DNS wire format support for A/AAAA/PTR/SRV lookups.
//!
//! This module deliberately has no IDNA or character-set conversion. Query
//! names are ASCII host names; names inside responses must also be ASCII.

use std::net::{Ipv4Addr, Ipv6Addr};

pub(super) const QTYPE_A: u16 = 1;
pub(super) const QTYPE_PTR: u16 = 12;
pub(super) const QTYPE_AAAA: u16 = 28;
pub(super) const QTYPE_SRV: u16 = 33;
const QTYPE_CNAME: u16 = 5;
const QTYPE_SOA: u16 = 6;
const QCLASS_IN: u16 = 1;

pub(super) const MAX_CNAME_HOPS: u8 = 8;

const HEADER_LEN: usize = 12;
const MAX_NAME_WIRE_LEN: usize = 255;
const MAX_NAME_LABELS: usize = 127;
const MAX_POINTER_JUMPS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) name: String,
    pub(super) ttl: u32,
    pub(super) data: RecordData,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RecordData {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    Cname(String),
    Soa {
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Response {
    pub(super) rcode: u8,
    pub(super) answers: Vec<Record>,
    pub(super) authorities: Vec<Record>,
}

/// Validate and canonicalize an ASCII DNS query name.
///
/// A single trailing dot is accepted. Labels may contain ASCII letters,
/// digits, `-` and `_`; a label may not start or end with `-`. Query names are
/// lowercased so that cache keys and comparisons are case-insensitive.
pub(super) fn normalize_name(input: &str) -> Result<String, &'static str> {
    let name = input.strip_suffix('.').unwrap_or(input);
    if name.is_empty() {
        return Err("DNS name is empty");
    }
    if !name.is_ascii() {
        return Err("DNS name must be ASCII");
    }

    let mut canonical = String::with_capacity(name.len());
    let mut wire_len = 1usize; // terminating root label
    for (index, label) in name.split('.').enumerate() {
        if label.is_empty() {
            return Err("DNS name contains an empty label");
        }
        if label.len() > 63 {
            return Err("DNS label exceeds 63 octets");
        }
        let label_bytes = label.as_bytes();
        if index != 0 {
            canonical.push('.');
        }
        for (position, &byte) in label_bytes.iter().enumerate() {
            if !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') {
                return Err("DNS label contains an invalid character");
            }
            if byte == b'-' && (position == 0 || position + 1 == label_bytes.len()) {
                return Err("DNS label begins or ends with a hyphen");
            }
            canonical.push(char::from(byte.to_ascii_lowercase()));
        }
        wire_len = wire_len
            .checked_add(label.len() + 1)
            .ok_or("DNS name is too long")?;
        if wire_len > MAX_NAME_WIRE_LEN {
            return Err("DNS name exceeds 255 octets");
        }
    }
    Ok(canonical)
}

/// Encode a query for a name already accepted by [`normalize_name`].
pub(super) fn encode_query(name: &str, qtype: u16, id: u16) -> Vec<u8> {
    let mut packet = Vec::with_capacity(HEADER_LEN + name.len() + 6);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0x01, 0x00]); // RD=1
    packet.extend_from_slice(&[0x00, 0x01]); // QDCOUNT=1
    packet.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    packet.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
    for label in name.split('.') {
        debug_assert!(!label.is_empty() && label.len() <= 63);
        packet.push(label.len() as u8);
        packet.extend_from_slice(label.as_bytes());
    }
    packet.push(0);
    packet.extend_from_slice(&qtype.to_be_bytes());
    packet.extend_from_slice(&QCLASS_IN.to_be_bytes());
    packet
}

/// Decode a possibly-compressed DNS name, returning the canonical lowercase
/// name and the offset immediately after its in-place representation.
///
/// Pointers may be chained at most `MAX_POINTER_JUMPS` times. Every target is
/// remembered so that loops are rejected even when they are shorter than the
/// jump limit.
pub(super) fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut offset = start;
    let mut end_offset = None;
    let mut jumps = 0usize;
    let mut visited = [usize::MAX; MAX_POINTER_JUMPS];
    let mut labels: Vec<String> = Vec::new();
    let mut wire_len = 1usize; // terminating root label

    loop {
        let length = *packet.get(offset).ok_or("DNS name extends past packet")?;
        match length & 0xc0 {
            0x00 => {
                if length == 0 {
                    if end_offset.is_none() {
                        end_offset = Some(offset + 1);
                    }
                    break;
                }
                let label_len = usize::from(length);
                let label_start = offset + 1;
                let label_end = label_start
                    .checked_add(label_len)
                    .ok_or("DNS label length overflows")?;
                let label_bytes = packet
                    .get(label_start..label_end)
                    .ok_or("DNS label extends past packet")?;
                if labels.len() >= MAX_NAME_LABELS {
                    return Err("DNS name has too many labels");
                }
                wire_len = wire_len
                    .checked_add(1 + label_len)
                    .ok_or("DNS name is too long")?;
                if wire_len > MAX_NAME_WIRE_LEN {
                    return Err("DNS name exceeds 255 octets");
                }
                if !label_bytes.is_ascii()
                    || label_bytes
                        .iter()
                        .any(|&b| b == b'.' || !(0x21..=0x7e).contains(&b))
                {
                    return Err("DNS label contains an invalid character");
                }
                let label =
                    std::str::from_utf8(label_bytes).map_err(|_| "DNS label is not ASCII")?;
                labels.push(label.to_ascii_lowercase());
                offset = label_end;
            }
            0xc0 => {
                let second = *packet
                    .get(offset + 1)
                    .ok_or("DNS compression pointer is truncated")?;
                let target = (usize::from(length & 0x3f) << 8) | usize::from(second);
                if target < HEADER_LEN || target >= packet.len() {
                    return Err("DNS compression pointer is out of bounds");
                }
                if end_offset.is_none() {
                    end_offset = Some(offset + 2);
                }
                if jumps >= MAX_POINTER_JUMPS {
                    return Err("too many DNS compression pointers");
                }
                if visited[..jumps].contains(&target) {
                    return Err("DNS compression pointer loop");
                }
                visited[jumps] = target;
                jumps += 1;
                offset = target;
            }
            _ => return Err("unsupported DNS label type"),
        }
    }

    Ok((labels.join("."), end_offset.unwrap_or(offset + 1)))
}

/// Parse and validate a response against the question that was sent.
pub(super) fn parse_response(
    packet: &[u8],
    query_id: u16,
    query_name: &str,
    query_type: u16,
) -> Result<Response, &'static str> {
    if packet.len() < HEADER_LEN {
        return Err("DNS header is truncated");
    }
    let id = read_u16(packet, 0)?;
    if id != query_id {
        return Err("DNS transaction ID mismatch");
    }
    let flags = read_u16(packet, 2)?;
    if flags & 0x8000 == 0 {
        return Err("DNS message is not a response");
    }
    if flags & 0x7800 != 0 {
        return Err("unexpected DNS opcode");
    }
    if flags & 0x0200 != 0 {
        return Err("truncated DNS response");
    }

    let qdcount = read_u16(packet, 4)?;
    let ancount = read_u16(packet, 6)?;
    let nscount = read_u16(packet, 8)?;
    let arcount = read_u16(packet, 10)?;
    if qdcount != 1 {
        return Err("DNS response must contain one question");
    }

    let mut offset = HEADER_LEN;
    let (question_name, next) = decode_name(packet, offset)?;
    offset = next;
    let question_type = read_u16(packet, offset)?;
    let question_class = read_u16(packet, offset + 2)?;
    offset += 4;
    if question_name != query_name || question_type != query_type || question_class != QCLASS_IN {
        return Err("DNS question does not match query");
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        if let Some(record) = parse_record(packet, &mut offset)? {
            answers.push(record);
        }
    }
    let mut authorities = Vec::new();
    for _ in 0..nscount {
        if let Some(record) = parse_record(packet, &mut offset)? {
            authorities.push(record);
        }
    }
    for _ in 0..arcount {
        let _ = parse_record(packet, &mut offset)?;
    }

    Ok(Response {
        rcode: (flags & 0x000f) as u8,
        answers,
        authorities,
    })
}

fn parse_record(packet: &[u8], offset: &mut usize) -> Result<Option<Record>, &'static str> {
    let (name, next) = decode_name(packet, *offset)?;
    *offset = next;

    let rtype = read_u16(packet, *offset)?;
    let class = read_u16(packet, *offset + 2)?;
    let ttl = read_u32(packet, *offset + 4)?;
    let rdlength = usize::from(read_u16(packet, *offset + 8)?);
    *offset += 10;
    let rdata_start = *offset;
    let rdata_end = rdata_start
        .checked_add(rdlength)
        .ok_or("DNS record length overflows")?;
    if rdata_end > packet.len() {
        return Err("DNS record data extends past packet");
    }

    let mut data = None;
    if class == QCLASS_IN {
        data = match rtype {
            QTYPE_A => {
                let bytes = packet
                    .get(rdata_start..rdata_end)
                    .filter(|bytes| bytes.len() == 4)
                    .ok_or("A record must contain four octets")?;
                Some(RecordData::A(Ipv4Addr::new(
                    bytes[0], bytes[1], bytes[2], bytes[3],
                )))
            }
            QTYPE_AAAA => {
                let bytes = packet
                    .get(rdata_start..rdata_end)
                    .filter(|bytes| bytes.len() == 16)
                    .ok_or("AAAA record must contain sixteen octets")?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(bytes);
                Some(RecordData::Aaaa(Ipv6Addr::from(octets)))
            }
            QTYPE_PTR => {
                if rdata_start >= rdata_end {
                    return Err("PTR RDATA length mismatch");
                }
                let (target, consumed) = decode_name(packet, rdata_start)?;
                if consumed != rdata_end {
                    return Err("PTR RDATA length mismatch");
                }
                Some(RecordData::Ptr(target))
            }
            QTYPE_CNAME => {
                if rdata_start >= rdata_end {
                    return Err("CNAME RDATA length mismatch");
                }
                let (target, consumed) = decode_name(packet, rdata_start)?;
                if consumed != rdata_end {
                    return Err("CNAME RDATA length mismatch");
                }
                Some(RecordData::Cname(target))
            }
            QTYPE_SOA => {
                if rdata_start >= rdata_end {
                    return Err("SOA RDATA length mismatch");
                }
                let (_, after_mname) = decode_name(packet, rdata_start)?;
                let (_, after_rname) = decode_name(packet, after_mname)?;
                if after_rname
                    .checked_add(20)
                    .is_none_or(|end| end != rdata_end)
                {
                    return Err("SOA RDATA length mismatch");
                }
                Some(RecordData::Soa {
                    minimum: read_u32(packet, after_rname + 16)?,
                })
            }
            QTYPE_SRV => {
                if rdata_end < rdata_start.saturating_add(7) {
                    return Err("SRV RDATA is truncated");
                }
                let priority = read_u16(packet, rdata_start)?;
                let weight = read_u16(packet, rdata_start + 2)?;
                let port = read_u16(packet, rdata_start + 4)?;
                let (target, consumed) = decode_name(packet, rdata_start + 6)?;
                if consumed != rdata_end {
                    return Err("SRV RDATA length mismatch");
                }
                Some(RecordData::Srv {
                    priority,
                    weight,
                    port,
                    target,
                })
            }
            _ => None,
        };
    }

    *offset = rdata_end;
    Ok(data.map(|data| Record { name, ttl, data }))
}

fn read_u16(packet: &[u8], offset: usize) -> Result<u16, &'static str> {
    let bytes = packet
        .get(offset..offset.saturating_add(2))
        .ok_or("DNS message is truncated")?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(packet: &[u8], offset: usize) -> Result<u32, &'static str> {
    let bytes = packet
        .get(offset..offset.saturating_add(4))
        .ok_or("DNS message is truncated")?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

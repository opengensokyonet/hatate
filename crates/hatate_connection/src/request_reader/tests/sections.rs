//! The size of a field section, which the reader limits as the dispatch of
//! the stream used to.
use super::*;

#[test]
fn a_headers_frame_longer_than_the_field_section_limit_is_still_read() {
    let mut rig = Rig::new();
    // 16385 bytes: a field section over the limit may take that much once it
    // is compressed, so the payload is read to be decoded and measured; none
    // of it is sent yet, and the read waits.
    let (mut reader, raw) = rig.reader_on(Role::Server, &[0x01, 0x80, 0x00, 0x40, 0x01]);
    let mut next = Box::pin(read_frame(&mut reader));
    assert!(rig.waits(&mut next));
    assert_eq!(raw.stopped(), None);
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_field_section_within_the_limit_whose_encoding_is_longer_is_accepted() {
    use hatate_qpack::{
        field_line::FieldLine,
        section::{FieldSectionPayload, SectionPrefix},
        string_literal::StringLiteral,
    };
    use nitori_codec::host::EncodeHostExt as _;
    let mut rig = Rig::new();
    // A value of obs-text: each byte is 26 bits when Huffman-coded
    // (RFC 7541 Appendix B), so the payload is longer than the limit of the
    // field sections while the section, 6000 + 5 + 32 octets for the field,
    // is far below it.
    let value = vec![0xff_u8; 6000];
    let line = |name: &'static [u8], value: &'static [u8]| -> FieldLine<&[u8], &[u8]> {
        FieldLine::LiteralWithLiteralName {
            never_index: false,
            name: StringLiteral::raw(name).unwrap(),
            value: StringLiteral::raw(value).unwrap(),
        }
    };
    let mut lines = vec![
        line(b":method", b"GET"),
        line(b":scheme", b"https"),
        line(b":path", b"/"),
        line(b":authority", b"example.com"),
    ];
    lines.push(FieldLine::LiteralWithLiteralName {
        never_index: false,
        name: StringLiteral::raw(&b"x-obs"[..]).unwrap(),
        value: StringLiteral::huffman(&value[..]).unwrap(),
    });
    let mut payload = bytes::BytesMut::new();
    payload
        .sync_encode_unpin(FieldSectionPayload::new(SectionPrefix::default(), lines).unwrap())
        .unwrap();
    let length = u32::try_from(payload.len()).unwrap();
    assert!(
        length > crate::MAXIMUM_FIELD_SECTION_SIZE
            && length <= crate::MAXIMUM_FIELD_SECTION_PAYLOAD,
        "the payload is {length} octets"
    );
    let mut bytes = vec![0x01];
    bytes.extend((length | 0x8000_0000).to_be_bytes());
    bytes.extend(&payload);
    let (mut reader, raw) = rig.reader_on(Role::Server, &bytes);
    assert!(matches!(
        rig.run(read_frame(&mut reader)).unwrap(),
        Seen::Headers(_)
    ));
    assert_eq!(raw.stopped(), None);
}

#[test]
fn a_field_section_that_decodes_to_more_than_the_limit_is_malformed() {
    let mut rig = Rig::new();
    // The payload is within the limit, and the fields it holds are not: a
    // field of the static table is a byte, and its size 41.
    let mut payload = vec![0x00, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x0b];
    payload.extend(b"example.com");
    payload.extend(core::iter::repeat_n(0xdd, 420));
    let (mut reader, raw) = rig.reader_on(Role::Server, &headers_frame(&payload));
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(
            error,
            ReadRequestStreamError::Malformed {
                source: MalformedMessageError::FieldSectionTooLarge
            }
        ),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
}

#[test]
fn a_headers_frame_longer_than_the_payload_limit_is_malformed_unread() {
    let mut rig = Rig::new();
    // 65537 octets, which is more than 4 times the limit of the field
    // sections, in a four-octet Length; none of them is sent.
    let (mut reader, raw) = rig.reader_on(Role::Server, &[0x01, 0x80, 0x01, 0x00, 0x01]);
    let error = rig.run(read_frame(&mut reader)).unwrap_err();
    assert!(
        matches!(
            error,
            ReadRequestStreamError::Malformed {
                source: MalformedMessageError::FieldSectionPayloadTooLong { length: 65537 }
            }
        ),
        "{error:?}"
    );
    assert_eq!(raw.stopped(), Some(ErrorCode::H3_MESSAGE_ERROR));
    assert_eq!(rig.closed_with(), None);
}

//! Origins survive both instructions that evict their own source.
use super::{
    CONTROL_WITH_SETTINGS, ConnectionCore, ConnectionDriver, ConnectionHandle, Full, History,
    Instruction, LIMIT, MarkedLayer, QpackLine, Role, Source, StreamId, StreamIdentity, Tracked,
    built, drive, memory_layers,
};
use hatate_qpack::field_line::TableIndex;
use std::{cell::RefCell, num::NonZeroUsize, rc::Rc};

#[test]
fn post_base_field_and_name_retain_evicted_instruction_sources() {
    // Eight-byte stream type and a padded capacity of 41. The literal
    // occupies 32 + 1 + 8 bytes, so neither it nor its duplicate can stay
    // when the next instruction inserts an entry.
    let instructions = [
        0xc0, 0, 0, 0, 0, 0, 0, 2, // Encoder stream type.
        0x3f, 0x8a, 0, // Capacity.
        0x41, b'x', 0x85, 0, 0, 0, 0, 0, // Literal name and Huffman value.
        0, // Duplicate the newest entry.
        0x80, 1, b'b', // Borrow its name.
    ];
    // Required Insert Count 3, Base 0. Both ordinary lines refer to
    // post-Base index 2. Five zero octets encode eight ASCII zeros.
    let request = [
        1, 16, 4, 0x82, // HEADERS head and field section prefix.
        0xd1, 0xd7, 0xc1, 0x50, 1, b'e', // GET, https, / and authority.
        0x12, // Indexed field.
        0x02, 0x85, 0, 0, 0, 0, 0, // Indexed name and Huffman value.
    ];
    for width in [1, 4] {
        let previous = LIMIT.replace(NonZeroUsize::new(width).unwrap());
        let (peer, server) = memory_layers();
        let shared = Rc::new(RefCell::new(ConnectionCore::<Tracked<History>>::new(
            MarkedLayer(server),
            Role::Server,
        )));
        let driver = ConnectionDriver::new(shared.clone()).unwrap();
        let handle = ConnectionHandle::new(shared).unwrap();
        let control = peer.open_unidirectional();
        control.write(&CONTROL_WITH_SETTINGS);
        let encoder = peer.open_unidirectional();
        encoder.write(&instructions);
        let raw = peer.open_bidirectional();
        raw.send.write(&request);

        drive(driver, async {
            let mut incoming = handle.accept_request().await.unwrap();
            let full = built(
                incoming
                    .receive
                    .part_mut::<hatate_connection::Http>()
                    .next_frame::<Full<Source>>()
                    .await
                    .unwrap(),
            );
            assert_eq!(full.start.prefix.metadata.0, [4, 0x82]);
            let [indexed, named] = full.lines.as_slice() else {
                panic!("expected one indexed field and one referenced name")
            };
            let QpackLine::Indexed {
                index: TableIndex::PostBase { index },
            } = &indexed.wire
            else {
                panic!("expected a post-Base field")
            };
            assert_eq!(index.value().get(), 2);
            let QpackLine::LiteralWithNameReference {
                name: TableIndex::PostBase { index },
                value,
                ..
            } = &named.wire
            else {
                panic!("expected a post-Base name")
            };
            assert_eq!(index.value().get(), 2);
            assert!(value.is_huffman());
            assert_eq!(indexed.line.value.as_bytes(), b"b");
            assert_eq!(named.line.value.as_bytes(), b"00000000");

            let history = expected_history(encoder.stream_id());
            for line in [indexed, named] {
                assert_eq!(line.origin.history, history);
                assert_eq!(line.origin.name, b"x");
                assert_eq!(line.origin.value, line.line.value.as_bytes());
            }

            // The prefix is read separately. At width four the read at
            // 8..12 spans :authority and both ordinary lines.
            let all = full
                .start
                .lines
                .iter()
                .map(|line| &line.origin)
                .chain(full.lines.iter().map(|line| &line.origin));
            assert_eq!(full.start.lines.len(), 4);
            for (source, range) in all.zip([4..5, 5..6, 6..7, 7..10, 10..11, 11..18]) {
                assert_eq!(source.stream, raw.send.stream_id());
                assert_eq!(source.range, range);
                let reads = request[4..]
                    .chunks(width)
                    .enumerate()
                    .map(|(i, bytes)| {
                        let start = (4 + i * width) as u64;
                        let end = start + bytes.len() as u64;
                        (start..end, bytes.to_vec())
                    })
                    .filter(|(read, _)| read.start < range.end && range.start < read.end)
                    .collect::<Vec<_>>();
                assert_eq!(source.reads, reads);
            }
        });
        LIMIT.set(previous);
    }
}

fn expected_history(stream: StreamId) -> [Instruction; 3] {
    [
        Instruction {
            stream,
            index: 2,
            range: 20..23,
            fields: vec![vec![0x80], vec![1, b'b']],
            parent: Some(1),
        },
        Instruction {
            stream,
            index: 1,
            range: 19..20,
            fields: vec![vec![0]],
            parent: Some(0),
        },
        Instruction {
            stream,
            index: 0,
            range: 11..19,
            fields: vec![vec![0x41, b'x'], vec![0x85, 0, 0, 0, 0, 0]],
            parent: None,
        },
    ]
}

#![feature(impl_trait_in_assoc_type)]
//! SETTINGS (RFC 9114 §7.2.4) with the parts of HTTP/3 alone.
mod common;
#[path = "settings/identifiers.rs"]
mod identifiers;

use bytes::Buf;
use common::{Boom, run};
use core::{
    pin::Pin,
    task::{Context, Poll},
};
use hatate_wire::test_support::{BorrowedFrames, PacedSlice, PacedSliceError};
use hatate_wire::{
    Part, Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{
        Frame, FrameWidths, Http3FrameType, SettingsFrameType,
        codec::{EncodePayloadError, EncodeTlvError},
        payload::PayloadError,
    },
    parts::PartsError,
    settings::{
        Http2SettingIdentifier, Http2SettingIdentifierError, Keyed, KeyedSetting,
        MaxFieldSectionSize, Setting, UnknownSetting,
        codec::{
            DecodeSettingParameterError, DuplicateSettingError, EncodeSettingsError,
            InsertSettingError, SettingParameter, SettingsFrame, SettingsPayload,
            SettingsPayloadError,
        },
        set::{SettingList, Settings, SettingsOf},
    },
    stream::kind::ControlStreamKind,
};
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity};
use nitori_call::{ReceiverAccess, call, family_receiver};
use nitori_codec::prelude::*;
use nitori_hetero::{
    List,
    sum::{self, Alternative},
};
use nitori_io::{Read, Write, WriteSegment};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth, stream::ReadVarIntError};

type Parts = List![Part];
type HttpSettings = <Parts as SettingsOf>::Settings;
type Item = Setting<<HttpSettings as SettingList>::Setting>;
type Error = ReadSettingError<
    PayloadError<PacedSliceError, VarInt>,
    <HttpSettings as SettingList>::ValueErrors,
>;

/// The failures of reading a parameter of a SETTINGS frame and of inserting
/// it into the settings.
#[derive(Debug)]
#[allow(dead_code)] // Read through `Debug`.
enum ReadSettingError<E, V> {
    Identifier { source: ReadVarIntError<E> },
    Http2Identifier { source: Http2SettingIdentifierError },
    Value { source: ReadVarIntError<E> },
    Rejected { source: PartsError<V> },
    Duplicate { source: DuplicateSettingError },
}

impl<E, V> From<DecodeSettingParameterError<E>> for ReadSettingError<E, V> {
    fn from(error: DecodeSettingParameterError<E>) -> Self {
        match error {
            DecodeSettingParameterError::Identifier { source } => Self::Identifier { source },
            DecodeSettingParameterError::Http2Identifier { source } => {
                Self::Http2Identifier { source }
            }
            DecodeSettingParameterError::Value { source } => Self::Value { source },
        }
    }
}

impl<E, V> From<InsertSettingError<V>> for ReadSettingError<E, V> {
    fn from(error: InsertSettingError<V>) -> Self {
        match error {
            InsertSettingError::Rejected { source } => Self::Rejected { source },
            InsertSettingError::Duplicate { source } => Self::Duplicate { source },
        }
    }
}

impl<E: ErrorCodeOf<ErrorCode>, V> ErrorCodeOf<ErrorCode>
    for ReadSettingError<PayloadError<E, VarInt>, V>
{
    fn error_code(&self) -> Option<ErrorCode> {
        match self {
            Self::Identifier { source } | Self::Value { source } => source.error_code(),
            Self::Http2Identifier { .. } | Self::Rejected { .. } | Self::Duplicate { .. } => {
                Some(ErrorCode::H3_SETTINGS_ERROR)
            }
        }
    }
}

/// Reads one whole SETTINGS frame into `settings`, and finishes its payload
/// when every setting was read.
#[call(sync)]
async fn read_settings<L: SettingList, F: Read<Metadata = ()>, A: ReceiverAccess<Family = F>>(
    io: &mut A,
    settings: &mut Settings<L>,
) -> Result<
    Vec<Setting<L::Setting>>,
    ReadSettingError<PayloadError<F::Error, VarInt>, L::ValueErrors>,
> {
    let Ok(Some(mut stream)) =
        BorrowedFrames::<Parts, ControlStreamKind>::read(&mut *io, Role::Server).await
    else {
        panic!("no frame head");
    };
    let frame = stream.frame();
    assert_eq!(frame.frame_type().value(), Http3FrameType::Settings.value());
    let mut payload = frame.into_payload();
    let mut read = Vec::new();
    while payload.remaining().get() > 0 {
        let parameter = payload
            .decode::<SettingParameter, _>()
            .await
            .map_err(ReadSettingError::from)?;
        read.push(settings.insert(parameter)?);
    }
    assert_eq!(
        stream.frame().into_payload().remaining().get(),
        0,
        "the payload was read to its end"
    );
    Ok(read)
}

fn frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 64);
    [&[0x04, payload.len() as u8][..], payload].concat()
}

fn read_into(payload: &[u8], settings: &mut Settings<HttpSettings>) -> Result<Vec<Item>, Error> {
    let wire = frame(payload);
    PacedSlice::new(&wire).sync_read_settings_unpin(settings)
}

fn read(payload: &[u8]) -> Result<Vec<Item>, Error> {
    read_into(payload, &mut Settings::new())
}

/// The setting of the type `T` that `setting` holds.
fn known<T: Copy, I>(setting: &Item) -> Keyed<T>
where
    <HttpSettings as SettingList>::Setting: Alternative<Keyed<T>, I>,
{
    match setting {
        Setting::Known(known) => *sum::get::<Keyed<T>, I, _>(known).expect("a setting of the type"),
        Setting::Unknown(other) => panic!("not a known setting: {other:?}"),
    }
}

fn keyed<T: KeyedSetting, I>(setting: T) -> Item
where
    <HttpSettings as SettingList>::Setting: Alternative<Keyed<T>, I>,
{
    Setting::Known(sum::inject::<_, I, _>(Keyed::new(setting)))
}

fn unknown(setting: &Item) -> UnknownSetting {
    match setting {
        Setting::Unknown(setting) => *setting,
        other => panic!("not an unknown setting: {other:?}"),
    }
}

fn value_field(value: u32, width: VarIntWidth) -> VarIntField<VarInt> {
    VarIntField::new(VarInt::from_u32(value), width).unwrap()
}

#[test]
fn settings_of_http3_are_read_with_their_widths() {
    let mut settings = Settings::new();
    let read = read_into(
        &[
            0x01, 0x40, 0x40, // QPACK_MAX_TABLE_CAPACITY = 0x40, two bytes
            0x40, 0x06, 0x80, 0x00, 0x01, 0x00, // MAX_FIELD_SECTION_SIZE (2-byte id) = 256
            0x07, 0x00, // QPACK_BLOCKED_STREAMS = 0
        ],
        &mut settings,
    )
    .unwrap();
    assert_eq!(read.len(), 3);
    let first = known::<QpackMaxTableCapacity, _>(&read[0]);
    assert_eq!(first.identifier(), value_field(0x01, VarIntWidth::One));
    assert_eq!(first.setting().value(), value_field(0x40, VarIntWidth::Two));
    let second = known::<MaxFieldSectionSize, _>(&read[1]);
    assert_eq!(second.identifier_width(), VarIntWidth::Two);
    assert_eq!(second.identifier(), value_field(0x06, VarIntWidth::Two));
    assert_eq!(
        second.setting().value(),
        value_field(256, VarIntWidth::Four)
    );
    let third = known::<QpackBlockedStreams, _>(&read[2]);
    assert_eq!(third.setting().value(), value_field(0, VarIntWidth::One));
    // The slots hold what was read.
    assert_eq!(
        settings.get::<QpackMaxTableCapacity, _>(),
        Some(first.setting())
    );
    assert_eq!(
        settings.get::<MaxFieldSectionSize, _>(),
        Some(second.setting())
    );
    assert_eq!(
        settings.get::<QpackBlockedStreams, _>(),
        Some(third.setting())
    );
}

#[test]
fn an_absent_setting_has_an_empty_slot() {
    let mut settings = Settings::new();
    read_into(&[0x06, 0x10], &mut settings).unwrap();
    assert_eq!(
        settings
            .get::<MaxFieldSectionSize, _>()
            .unwrap()
            .value()
            .get()
            .get(),
        0x10
    );
    assert!(settings.get::<QpackMaxTableCapacity, _>().is_none());
    assert!(settings.get::<QpackBlockedStreams, _>().is_none());
    assert_eq!(Settings::<HttpSettings>::default(), Settings::new());
}

#[test]
fn a_setting_is_found_by_its_type_without_its_position() {
    let mut settings = Settings::new();
    assert_eq!(settings.find::<MaxFieldSectionSize>(), None);
    read_into(&[0x06, 0x10, 0x07, 0x00], &mut settings).unwrap();
    assert_eq!(
        settings.find::<MaxFieldSectionSize>(),
        settings.get::<MaxFieldSectionSize, _>().copied()
    );
    assert_eq!(
        settings.find::<MaxFieldSectionSize>().unwrap().value(),
        value_field(0x10, VarIntWidth::One)
    );
    assert!(settings.find::<QpackBlockedStreams>().is_some());
    assert_eq!(settings.find::<QpackMaxTableCapacity>(), None);
}

#[test]
fn slots_hold_settings_in_the_order_of_the_list_and_answer_by_identifier() {
    let mut slots = HttpSettings::empty();
    assert!(HttpSettings::present(&slots).is_empty());
    assert_eq!(
        HttpSettings::value_of(&slots, QpackBlockedStreams::IDENTIFIER),
        None
    );
    let blocked = QpackBlockedStreams::new(value_field(3, VarIntWidth::One));
    let field_size = MaxFieldSectionSize::new(value_field(9, VarIntWidth::Two));
    for item in [keyed(blocked), keyed(field_size)] {
        let Setting::Known(setting) = item else {
            unreachable!("keyed settings are known")
        };
        HttpSettings::insert(&mut slots, &setting);
    }
    // The list is QPACK_MAX_TABLE_CAPACITY, MAX_FIELD_SECTION_SIZE, then
    // QPACK_BLOCKED_STREAMS, whichever order they were put in.
    let present: Vec<Item> = HttpSettings::present(&slots)
        .into_iter()
        .map(Setting::Known)
        .collect();
    assert_eq!(present, [keyed(field_size), keyed(blocked)]);
    assert_eq!(
        HttpSettings::value_of(&slots, MaxFieldSectionSize::IDENTIFIER),
        Some(field_size.value())
    );
    assert_eq!(
        HttpSettings::value_of(&slots, QpackBlockedStreams::IDENTIFIER),
        Some(blocked.value())
    );
    assert_eq!(
        HttpSettings::value_of(&slots, QpackMaxTableCapacity::IDENTIFIER),
        None
    );
    assert_eq!(
        HttpSettings::value_of(&slots, VarInt::from_u32(0x1234)),
        None
    );
}

#[test]
fn reserved_zero_and_undefined_identifiers_are_unknown_and_not_kept() {
    // 0x21 and 0x40 (two bytes) are of the form 0x1f * N + 0x21; 0x00 is
    // reserved; 0x0b is undefined.
    let mut settings = Settings::new();
    let read = read_into(
        &[
            0x21, 0x05, 0x40, 0x40, 0x00, 0x00, 0x21, 0x0b, 0x01, 0x07, 0x00,
        ],
        &mut settings,
    )
    .unwrap();
    assert_eq!(read.len(), 5);
    let expected = [
        (0x21, VarIntWidth::One, 5),
        (0x40, VarIntWidth::Two, 0),
        (0x00, VarIntWidth::One, 0x21),
        (0x0b, VarIntWidth::One, 1),
    ];
    for (setting, (identifier, width, value)) in read.iter().zip(expected) {
        let setting = unknown(setting);
        assert_eq!(setting.identifier().get().get(), identifier);
        assert_eq!(setting.identifier().width(), width);
        assert_eq!(setting.value().get().get(), value);
    }
    // The known setting after them is still read, and is the only one kept.
    known::<QpackBlockedStreams, _>(&read[4]);
    let mut only_blocked = Settings::<HttpSettings>::new();
    read_into(&[0x07, 0x00], &mut only_blocked).unwrap();
    assert_eq!(settings, only_blocked);
}

#[test]
fn identifiers_of_http2_are_a_settings_error() {
    for (identifier, expected) in [
        (0x02, Http2SettingIdentifier::EnablePush),
        (0x03, Http2SettingIdentifier::MaxConcurrentStreams),
        (0x04, Http2SettingIdentifier::InitialWindowSize),
        (0x05, Http2SettingIdentifier::MaxFrameSize),
    ] {
        for payload in [
            vec![identifier, 0x01],
            vec![0x40, identifier, 0x01],
            // Rejected at the identifier, before the value is read.
            vec![identifier],
        ] {
            let error = read(&payload).unwrap_err();
            assert!(
                matches!(&error, ReadSettingError::Http2Identifier { source } if source.identifier() == expected),
                "{error:?}"
            );
            assert_eq!(error.error_code(), Some(ErrorCode::H3_SETTINGS_ERROR));
        }
    }
}

#[test]
fn a_repeated_known_identifier_is_a_settings_error() {
    for (identifier, again) in [
        (vec![0x01], vec![0x01]),
        (vec![0x06], vec![0x06]),
        (vec![0x07], vec![0x07]),
        // The same identifier in another encoding is the same identifier.
        (vec![0x06], vec![0x40, 0x06]),
        (vec![0x80, 0, 0, 0x07], vec![0x07]),
    ] {
        let payload = [identifier.clone(), vec![0x00], again, vec![0x01]].concat();
        let mut settings = Settings::new();
        let error = read_into(&payload, &mut settings).unwrap_err();
        assert!(
            matches!(&error, ReadSettingError::Duplicate { source }
                if source.identifier().get() == u64::from(*identifier.last().unwrap())),
            "{error:?}"
        );
        assert_eq!(error.error_code(), Some(ErrorCode::H3_SETTINGS_ERROR));
        // The slot keeps the first.
        let kept = [
            settings
                .get::<QpackMaxTableCapacity, _>()
                .map(|s| s.value()),
            settings.get::<MaxFieldSectionSize, _>().map(|s| s.value()),
            settings.get::<QpackBlockedStreams, _>().map(|s| s.value()),
        ];
        assert_eq!(
            kept.iter()
                .flatten()
                .map(|value| value.get().get())
                .collect::<Vec<_>>(),
            [0]
        );
    }
}

#[test]
fn a_new_set_of_settings_takes_each_identifier_again() {
    let wire = frame(&[0x06, 0x01]);
    let mut settings = Settings::<HttpSettings>::new();
    PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut settings)
        .unwrap();
    assert!(matches!(
        PacedSlice::new(&wire).sync_read_settings_unpin(&mut settings),
        Err(ReadSettingError::Duplicate { .. })
    ));
    PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
        .unwrap();
}

#[test]
fn repeated_unknown_identifiers_are_not_an_error() {
    let read = read(&[0x21, 0x00, 0x21, 0x01, 0x00, 0x00, 0x00, 0x02]).unwrap();
    assert_eq!(read.len(), 4);
    assert_eq!(unknown(&read[1]).value().get().get(), 1);
}

#[test]
fn a_payload_that_ends_between_the_pair_is_a_frame_error() {
    // Identifier only; the Length cuts the pair although the stream goes on.
    let mut wire = frame(&[0x01]);
    wire.extend([0x00, 0x04, 0x00]);
    let error = PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
        .unwrap_err();
    assert!(matches!(error, ReadSettingError::Value { .. }), "{error:?}");
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));

    // Inside the identifier.
    let error = read(&[0x40]).unwrap_err();
    assert!(
        matches!(error, ReadSettingError::Identifier { .. }),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));

    // Inside the value, after a complete setting.
    let error = read(&[0x06, 0x01, 0x07, 0x80, 0x00]).unwrap_err();
    assert!(matches!(error, ReadSettingError::Value { .. }), "{error:?}");
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn a_stream_that_ends_inside_the_payload_is_a_frame_error() {
    let wire = [0x04, 0x04, 0x06, 0x01];
    let error = PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
        .unwrap_err();
    assert!(
        matches!(&error, ReadSettingError::Identifier { source }
            if matches!(source.host_error(), Some(PayloadError::Truncated { .. }))),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_FRAME_ERROR));
}

#[test]
fn an_empty_settings_frame_has_no_settings() {
    assert!(read(&[]).unwrap().is_empty());
}

fn built(settings: Vec<Item>) -> Result<SettingsPayload<HttpSettings>, SettingsPayloadError> {
    SettingsPayload::new(settings)
}

/// The SETTINGS frame of `payload`, whose Type and Length are the shortest.
fn framed(payload: SettingsPayload<HttpSettings>) -> SettingsFrame<HttpSettings> {
    Frame::new(SettingsFrameType, payload).unwrap()
}

fn write(payload: SettingsPayload<HttpSettings>) -> Vec<u8> {
    let mut out = Vec::new();
    out.sync_encode_unpin(framed(payload)).unwrap();
    out
}

#[test]
fn a_read_frame_is_written_back_with_its_shortest_head() {
    // Non-shortest widths everywhere: Type, Length, identifiers and values.
    let wire = vec![
        0x40, 0x04, 0x80, 0, 0, 0x13, // SETTINGS, Length 19 in four bytes
        0x40, 0x01, 0x80, 0, 0x04, 0x00, // QPACK_MAX_TABLE_CAPACITY = 1024
        0x06, 0xc0, 0, 0, 0, 0, 0, 0x10, 0x00, // MAX_FIELD_SECTION_SIZE = 4096
        0x21, 0x00, // reserved
        0x07, 0x05, // QPACK_BLOCKED_STREAMS = 5
    ];
    let mut input = PacedSlice::new(&wire);
    let read = input
        .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
        .unwrap();
    assert!(input.rest().is_empty());
    let payload = built(read).unwrap();
    assert_eq!(payload.settings().len(), 4);
    let frame = framed(payload.clone());
    assert_eq!(frame.length().get().get(), 19);
    assert_eq!(frame.widths(), FrameWidths::SHORTEST);
    // The head is the shortest; the identifiers and values keep their widths.
    let expected = [&[0x04, 0x13][..], &wire[6..]].concat();
    assert_eq!(write(payload), expected);
}

#[test]
fn each_setting_of_http3_is_written_and_read_back() {
    let value = value_field(0x1234, VarIntWidth::Eight);
    for (setting, identifier) in [
        (keyed(QpackMaxTableCapacity::new(value)), 0x01),
        (keyed(MaxFieldSectionSize::new(value)), 0x06),
        (keyed(QpackBlockedStreams::new(value)), 0x07),
    ] {
        let wire = write(built(vec![setting]).unwrap());
        assert_eq!(wire, [0x04, 9, identifier, 0xc0, 0, 0, 0, 0, 0, 0x12, 0x34]);
        let mut input = PacedSlice::new(&wire);
        let read = input
            .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
            .unwrap();
        assert_eq!(read, [setting]);
    }
}

#[test]
fn a_frame_of_new_settings_is_written_in_order() {
    let settings = vec![
        keyed(MaxFieldSectionSize::new(VarIntField::shortest(
            VarInt::from_u32(0x1000),
        ))),
        Setting::Unknown(
            UnknownSetting::new(
                VarIntField::shortest(VarInt::from_u32(0x21)),
                VarIntField::shortest(VarInt::from_u32(0)),
            )
            .unwrap(),
        ),
        Setting::Known(sum::inject(
            Keyed::with_identifier_width(
                QpackBlockedStreams::new(VarIntField::shortest(VarInt::from_u32(1))),
                VarIntWidth::Eight,
            )
            .unwrap(),
        )),
    ];
    let wire = write(built(settings.clone()).unwrap());
    assert_eq!(
        wire,
        [
            &[0x04, 14, 0x06, 0x50, 0x00, 0x21, 0x00][..],
            &[0xc0, 0, 0, 0, 0, 0, 0, 0x07, 0x01],
        ]
        .concat()
    );
    let mut input = PacedSlice::new(&wire);
    let read = input
        .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
        .unwrap();
    assert_eq!(read, settings);
}

#[test]
fn a_frame_refuses_a_repeated_identifier_even_if_unknown() {
    let setting = |identifier: u32, width| {
        Setting::Unknown(
            UnknownSetting::new(
                value_field(identifier, width),
                value_field(0, VarIntWidth::One),
            )
            .unwrap(),
        )
    };
    let error = built(vec![
        setting(0x21, VarIntWidth::One),
        setting(0x21, VarIntWidth::Two),
    ])
    .unwrap_err();
    assert!(
        matches!(&error, SettingsPayloadError::Duplicate { source } if source.identifier().get() == 0x21),
        "{error:?}"
    );
    let max = || {
        keyed(MaxFieldSectionSize::new(VarIntField::shortest(
            VarInt::ZERO,
        )))
    };
    let error = built(vec![max(), max()]).unwrap_err();
    assert!(
        matches!(error, SettingsPayloadError::Duplicate { .. }),
        "{error:?}"
    );
}

#[test]
fn the_length_of_a_frame_takes_the_width_it_needs() {
    // Each setting takes three bytes: 21 of them make 63, 22 make 66.
    let settings = |count: u32| -> Vec<Item> {
        (0..count)
            .map(|n| {
                Setting::Unknown(
                    UnknownSetting::new(
                        VarIntField::shortest(VarInt::from_u32(0x21 + 0x1f * n)),
                        value_field(0, VarIntWidth::One),
                    )
                    .unwrap(),
                )
            })
            .collect()
    };
    // Identifiers 0x21 and 0x40 take one and two bytes: count the length.
    let fits = framed(built(settings(2)).unwrap());
    assert_eq!(fits.length().get().get(), 2 + 3);
    assert_eq!(fits.widths(), FrameWidths::SHORTEST);
    let wide = framed(built(settings(30)).unwrap());
    let length = wide.length().get().get();
    assert!(length > 63);
    assert_eq!(
        wide.widths(),
        FrameWidths::new(VarIntWidth::One, VarIntWidth::Two)
    );
    let mut wire = Vec::new();
    wire.sync_encode_unpin(wide).unwrap();
    assert_eq!(wire.len() as u64, 1 + 2 + length);
}

#[test]
fn unknown_settings_cannot_be_the_identifiers_of_http2() {
    for (identifier, expected) in [
        (0x02, Http2SettingIdentifier::EnablePush),
        (0x03, Http2SettingIdentifier::MaxConcurrentStreams),
        (0x04, Http2SettingIdentifier::InitialWindowSize),
        (0x05, Http2SettingIdentifier::MaxFrameSize),
    ] {
        for width in VarIntWidth::ALL {
            let error = UnknownSetting::new(
                value_field(identifier, width),
                value_field(0, VarIntWidth::One),
            )
            .unwrap_err();
            assert_eq!(error.identifier(), expected);
            assert_eq!(error.identifier().value().get(), u64::from(identifier));
            assert_eq!(
                error,
                hatate_wire::settings::Http2SettingIdentifierError::new(expected)
            );
        }
    }
    assert!(
        UnknownSetting::new(
            value_field(0, VarIntWidth::One),
            value_field(0, VarIntWidth::One)
        )
        .is_ok()
    );
}

#[test]
fn a_pending_between_every_byte_changes_nothing() {
    let wire = [
        0x04, 0x0b, 0x40, 0x01, 0x40, 0x40, 0x21, 0x00, 0x06, 0x80, 0, 0, 0x10, 0xff,
    ];
    let mut expected_settings = Settings::<HttpSettings>::new();
    let expected = PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut expected_settings)
        .unwrap();
    let mut host = PacedSlice::dribbling(&wire, 1);
    let mut settings = Settings::<HttpSettings>::new();
    let (read, pending) = run(host.read_settings_unpin(&mut settings));
    assert_eq!(read.unwrap(), expected);
    assert_eq!(settings, expected_settings);
    assert!(pending >= wire.len() - 1, "{pending}");
    assert_eq!(host.rest(), [0xff]);
}

#[test]
fn an_unknown_setting_cannot_take_an_identifier_a_type_claims() {
    let unknown = |identifier: u32, width| {
        Setting::Unknown(
            UnknownSetting::new(
                value_field(identifier, width),
                value_field(0, VarIntWidth::One),
            )
            .unwrap(),
        )
    };
    // MAX_FIELD_SECTION_SIZE and the two settings of QPACK, in any width.
    for identifier in [0x01, 0x06, 0x07] {
        for width in [VarIntWidth::Two, VarIntWidth::Four, VarIntWidth::Eight] {
            let error = built(vec![unknown(identifier, width)]).unwrap_err();
            assert!(
                matches!(&error, SettingsPayloadError::ClaimedIdentifier { identifier: found }
                    if found.get() == u64::from(identifier)),
                "{error:?}"
            );
        }
    }
    // Where the claimed identifier comes second the first is fine.
    let error = built(vec![
        unknown(0x22, VarIntWidth::One),
        unknown(0x06, VarIntWidth::One),
    ])
    .unwrap_err();
    assert!(
        matches!(error, SettingsPayloadError::ClaimedIdentifier { .. }),
        "{error:?}"
    );
    // Identifiers that no type claims are accepted, reserved or not.
    for identifier in [0x00, 0x08, 0x0a, 0x21, 0x33, 0x40] {
        let frame = built(vec![unknown(identifier, VarIntWidth::Two)])
            .unwrap_or_else(|error| panic!("{identifier:#x}: {error:?}"));
        assert_eq!(frame.settings().len(), 1);
    }
}

#[test]
fn a_stream_that_ends_between_the_pair_is_a_frame_error_too() {
    // After the identifier, inside the value, and inside a later identifier.
    for wire in [
        &[0x04, 0x02, 0x06, 0x80][..],
        &[0x04, 0x05, 0x06, 0x01, 0x07, 0x80, 0x00][..],
        &[0x04, 0x03, 0x06, 0x01, 0x40][..],
    ] {
        let error = PacedSlice::new(wire)
            .sync_read_settings_unpin(&mut Settings::<HttpSettings>::new())
            .unwrap_err();
        assert!(
            matches!(&error, ReadSettingError::Identifier { source } | ReadSettingError::Value { source }
                if matches!(source.host_error(), Some(PayloadError::Truncated { .. }))
                    || source.is_incomplete()),
            "{error:?}"
        );
        assert_eq!(
            error.error_code(),
            Some(ErrorCode::H3_FRAME_ERROR),
            "{wire:x?}"
        );
    }
}

/// A sink that accepts `room` bytes, one at a time, and then fails.
struct Narrow {
    room: usize,
    bytes: Vec<u8>,
}

family_receiver!(impl [] for Narrow);

impl Write<()> for Narrow {
    type Error = Boom;
    type Report = ();
    fn poll_write<'v, B: bytes::Buf + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'v>>,
        _: &mut Context<'_>,
        input: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Boom>>
    where
        Self: 'v,
    {
        let this = host.get_pin_mut().get_mut();
        if !input.has_remaining() {
            return Poll::Ready(Ok(None));
        }
        if this.room == 0 {
            return Poll::Ready(Err(Boom));
        }
        this.room -= 1;
        this.bytes.push(input.get_u8());
        Poll::Ready(Ok(Some(WriteSegment {
            count: core::num::NonZeroUsize::MIN,
            report: (),
        })))
    }
}

#[test]
fn a_sink_that_fails_inside_a_setting_names_the_setting() {
    let setting = |identifier: u32| {
        Setting::Unknown(
            UnknownSetting::new(
                value_field(identifier, VarIntWidth::One),
                value_field(0, VarIntWidth::One),
            )
            .unwrap(),
        )
    };
    let payload = built(vec![setting(0x21), setting(0x22), setting(0x23)]).unwrap();
    // The head takes two bytes and each setting two more.
    for (room, index, in_identifier) in [(2, 0, true), (3, 0, false), (4, 1, true), (7, 2, false)] {
        let mut sink = Narrow {
            room,
            bytes: Vec::new(),
        };
        let error = sink.sync_encode_unpin(framed(payload.clone())).unwrap_err();
        match error {
            EncodeTlvError::Payload {
                source:
                    EncodePayloadError::Value {
                        source: EncodeSettingsError::Identifier { index: found, .. },
                    },
            } if in_identifier => assert_eq!(found, index),
            EncodeTlvError::Payload {
                source:
                    EncodePayloadError::Value {
                        source: EncodeSettingsError::Value { index: found, .. },
                    },
            } if !in_identifier => assert_eq!(found, index),
            error => panic!("room {room}: {error:?}"),
        }
        // What was accepted before the failure stays written.
        assert_eq!(sink.bytes.len(), room);
    }
}

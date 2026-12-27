#![feature(impl_trait_in_assoc_type)]
//! The parts of HTTP/3, HTTP Datagrams, Extended CONNECT and WebTransport in
//! one list (RFC 9114 §9, RFC 9297 §2.1.1, RFC 9220 §3,
//! draft-ietf-webtrans-http3-17 §3.1).
use hatate_wire::{
    Role,
    error_code::{ErrorCode, ErrorCodeOf},
    frame::{Frame, SettingsFrameType, payload::PayloadError, set::FramePartOn},
    parts::PartsError,
    settings::{
        Http2SettingIdentifierError, Keyed, KeyedSetting, MaxFieldSectionSize, Setting,
        codec::{
            DecodeSettingParameterError, DuplicateSettingError, InsertSettingError,
            SettingParameter, SettingsPayload,
        },
        set::{SettingList, Settings, SettingsOf},
    },
    stream::{
        class::{
            ClientInitiatedBidirectional, ClientInitiatedUnidirectional,
            ServerInitiatedBidirectional, ServerInitiatedUnidirectional,
        },
        kind::{ControlStreamKind, PushStreamKind, RequestStreamKind},
        part::{StreamSet, StreamVerdict},
    },
    test_support::{BorrowedFrames, PacedSlice, PacedSliceError},
};
use hatate_wire_datagram::H3Datagram;
use hatate_wire_extended_connect::EnableConnectProtocol;
use hatate_wire_qpack::{QpackBlockedStreams, QpackMaxTableCapacity};
use hatate_wire_web_transport::{
    WtEnabled, WtEnabledValueError, WtInitialMaxData, WtInitialMaxStreamsBidi,
    WtInitialMaxStreamsUni,
};
use nitori_call::{ReceiverAccess, call};
use nitori_codec::host::EncodeHostExt as _;
use nitori_hetero::{
    List,
    sum::{Alternative, Sum0},
};
use nitori_io::{Read, Skip};
use sakuya_var_int::{VarInt, VarIntField, VarIntWidth};

type All = List![
    hatate_wire::Part,
    hatate_wire_datagram::Part,
    hatate_wire_extended_connect::Part,
    hatate_wire_web_transport::Part
];
type Http3Only = List![hatate_wire::Part];
hatate_wire::assert_claims_valid!(All);
hatate_wire::assert_claims_valid!(List![
    hatate_wire_web_transport::Part,
    hatate_wire_extended_connect::Part,
    hatate_wire_datagram::Part,
    hatate_wire::Part
]);

/// The failures of reading a parameter of a SETTINGS frame and of inserting
/// it into the settings.
#[derive(Debug)]
#[allow(dead_code)] // Read through `Debug`.
enum ReadSettingError<E, V> {
    Identifier {
        source: sakuya_var_int::stream::ReadVarIntError<E>,
    },
    Http2Identifier {
        source: Http2SettingIdentifierError,
    },
    Value {
        source: sakuya_var_int::stream::ReadVarIntError<E>,
    },
    Rejected {
        source: PartsError<V>,
    },
    Duplicate {
        source: DuplicateSettingError,
    },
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

type AllList = <All as SettingsOf>::Settings;
type AllSetting = <AllList as SettingList>::Setting;
type AllValueErrors = <AllList as SettingList>::ValueErrors;
type Http3List = <Http3Only as SettingsOf>::Settings;

/// Reads one whole SETTINGS frame, the first frame of a control stream of
/// the parts of `All`, into `settings`.
#[call(sync)]
async fn read_settings<
    L: SettingList,
    F: Read + Skip<Count = usize, Metadata = ()>,
    A: ReceiverAccess<Family = F>,
>(
    io: &mut A,
    settings: &mut Settings<L>,
) -> Result<
    Vec<Setting<L::Setting>>,
    ReadSettingError<PayloadError<F::Error, VarInt>, L::ValueErrors>,
>
where
    <F as Read>::Error:
        core::fmt::Debug + hatate_wire::error_code::ErrorCodeOf<hatate_wire::error_code::ErrorCode>,
{
    let Ok(Some(mut stream)) =
        BorrowedFrames::<All, ControlStreamKind>::read(&mut *io, Role::Server).await
    else {
        panic!("no frame head");
    };
    let mut frame = stream.frame();
    assert_eq!(frame.frame_type().value().get(), 0x04);
    let mut read = Vec::new();
    while frame.payload().remaining().get() > 0 {
        let parameter = frame
            .payload()
            .decode::<SettingParameter, _>()
            .await
            .map_err(ReadSettingError::from)?;
        read.push(settings.insert(parameter)?);
    }
    let payload = frame.into_payload();
    assert_eq!(
        payload.remaining().get(),
        0,
        "the payload was read to its end"
    );
    Ok(read)
}

fn frame(payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 64);
    [&[0x04, payload.len() as u8][..], payload].concat()
}

type AllResult = Result<
    Vec<Setting<AllSetting>>,
    ReadSettingError<PayloadError<PacedSliceError, VarInt>, AllValueErrors>,
>;

fn read_all_into(payload: &[u8], settings: &mut Settings<AllList>) -> AllResult {
    let wire = frame(payload);
    PacedSlice::new(&wire).sync_read_settings_unpin(settings)
}

fn read_all(payload: &[u8]) -> AllResult {
    read_all_into(payload, &mut Settings::new())
}

type Http3Result = Result<
    Vec<Setting<<Http3List as SettingList>::Setting>>,
    ReadSettingError<
        PayloadError<PacedSliceError, VarInt>,
        <Http3List as SettingList>::ValueErrors,
    >,
>;

fn read_http3(payload: &[u8]) -> Http3Result {
    let wire = frame(payload);
    PacedSlice::new(&wire).sync_read_settings_unpin(&mut Settings::<Http3List>::new())
}

fn keyed<T: KeyedSetting, I>(setting: T) -> Setting<AllSetting>
where
    AllSetting: Alternative<Keyed<T>, I>,
{
    Setting::Known(AllSetting::inject(Keyed::new(setting)))
}

/// SETTINGS_WT_ENABLED: its identifier, 0x20b8933b, as a four-byte integer.
const WT_ENABLED: [u8; 4] = [0xa0, 0xb8, 0x93, 0x3b];

#[test]
fn each_type_takes_its_own_setting_out_of_one_frame() {
    // QPACK_MAX_TABLE_CAPACITY = 0, MAX_FIELD_SECTION_SIZE = 16,
    // QPACK_BLOCKED_STREAMS = 1, ENABLE_CONNECT_PROTOCOL = 1,
    // H3_DATAGRAM = 1, WT_ENABLED = 1 and a reserved identifier.
    let mut settings = Settings::new();
    let read = read_all_into(
        &[
            &[0x01, 0x00, 0x06, 0x10, 0x07, 0x01, 0x08, 0x01, 0x33, 0x01][..],
            &WT_ENABLED,
            &[0x01, 0x21, 0x00],
        ]
        .concat(),
        &mut settings,
    )
    .unwrap();
    assert_eq!(read.len(), 7);
    assert_eq!(
        settings
            .get::<QpackMaxTableCapacity, _>()
            .unwrap()
            .value()
            .get()
            .get(),
        0
    );
    assert_eq!(
        settings
            .get::<MaxFieldSectionSize, _>()
            .unwrap()
            .value()
            .get()
            .get(),
        16
    );
    assert_eq!(
        settings
            .get::<QpackBlockedStreams, _>()
            .unwrap()
            .value()
            .get()
            .get(),
        1
    );
    assert!(settings.get::<H3Datagram, _>().unwrap().enabled());
    assert!(
        settings
            .get::<EnableConnectProtocol, _>()
            .unwrap()
            .enabled()
    );
    assert!(settings.get::<WtEnabled, _>().unwrap().enabled());
    let Setting::Unknown(unknown) = read[6] else {
        panic!("{:?}", read[6]);
    };
    assert_eq!(unknown.identifier().get().get(), 0x21);
}

#[test]
fn a_setting_is_found_by_its_type_in_the_sum() {
    let read = read_all(&[&WT_ENABLED[..], &[0x01, 0x08, 0x01]].concat()).unwrap();
    let Setting::Known(wt) = &read[0] else {
        panic!("unknown")
    };
    assert!(nitori_hetero::sum::get::<Keyed<H3Datagram>, _, _>(wt).is_none());
    assert!(nitori_hetero::sum::get::<Keyed<EnableConnectProtocol>, _, _>(wt).is_none());
    assert!(
        nitori_hetero::sum::get::<Keyed<WtEnabled>, _, _>(wt)
            .unwrap()
            .setting()
            .enabled()
    );
    let Setting::Known(connect) = &read[1] else {
        panic!("unknown")
    };
    assert!(nitori_hetero::sum::get::<Keyed<WtEnabled>, _, _>(connect).is_none());
}

#[test]
fn the_width_of_the_setting_is_kept() {
    // The identifier in eight octets, the value in four.
    let payload = [0xc0, 0, 0, 0, 0x20, 0xb8, 0x93, 0x3b, 0x80, 0, 0, 0x00];
    let read = read_all(&payload).unwrap();
    let Setting::Known(wt) = &read[0] else {
        panic!()
    };
    let wt = nitori_hetero::sum::get::<Keyed<WtEnabled>, _, _>(wt).unwrap();
    assert_eq!(wt.identifier_width(), VarIntWidth::Eight);
    assert_eq!(wt.setting().value().width(), VarIntWidth::Four);
    assert!(!wt.setting().enabled());
}

#[test]
fn wt_enabled_other_than_0_or_1_is_a_settings_error() {
    for value in [
        &[0x02][..],
        &[0x40, 0x02],
        &[0x7f, 0xff],
        &[0xc0, 0, 0, 1, 0, 0, 0, 0],
    ] {
        let mut settings = Settings::new();
        let error = read_all_into(&[&WT_ENABLED[..], value].concat(), &mut settings).unwrap_err();
        assert_eq!(error.error_code(), Some(ErrorCode::H3_SETTINGS_ERROR));
        let ReadSettingError::Rejected { source } = &error else {
            panic!("{error:?}");
        };
        let rejected: &WtEnabledValueError = source.get().get().expect("the setting's failure");
        assert!(rejected.value().get() > 1);
        // A rejected value takes no slot.
        assert!(settings.get::<WtEnabled, _>().is_none());
    }
    let error = read_all(&[&WT_ENABLED[..], &[0x02]].concat()).unwrap_err();
    let ReadSettingError::Rejected { source } = &error else {
        panic!()
    };
    assert_eq!(
        source.to_string(),
        "SETTINGS_WT_ENABLED is 2 rather than 0 or 1"
    );
}

#[test]
fn the_value_error_reports_the_value_and_0_and_1_are_taken_at_any_width() {
    let value = VarIntField::shortest(VarInt::from_u32(5));
    let error = WtEnabled::from_value(value).unwrap_err();
    let _: WtEnabledValueError = error;
    assert_eq!(error.value().get(), 5);
    for value in [0, 1] {
        for width in VarIntWidth::ALL {
            let field = VarIntField::new(VarInt::from_u32(value), width).unwrap();
            assert_eq!(WtEnabled::from_value(field).unwrap().value(), field);
        }
    }
    assert!(WtEnabled::new(true).enabled());
    assert!(!WtEnabled::new(false).enabled());
    assert_eq!(WtEnabled::IDENTIFIER.get(), 0x20b8_933b);
}

#[test]
fn only_wt_enabled_of_a_client_is_ignored() {
    for sender in [Role::Client, Role::Server] {
        for identifier in [
            0x01,
            0x06,
            0x07,
            0x08,
            0x33,
            0x21,
            0x2b61,
            0x2b64,
            0x2b65,
            0x20b8_933b,
        ] {
            assert_eq!(
                AllList::ignores(VarInt::from_u32(identifier), sender),
                identifier == 0x20b8_933b && sender == Role::Client,
                "{identifier:#x} from {sender:?}"
            );
        }
    }
}

#[test]
fn a_repeat_is_found_before_the_value_is_checked() {
    let repeat = |first: u8, second: u8| {
        read_all(&[&WT_ENABLED[..], &[first], &WT_ENABLED, &[second]].concat())
    };
    // 2 after 1: the repeat, not the value.
    assert!(matches!(
        repeat(1, 2),
        Err(ReadSettingError::Duplicate { .. })
    ));
    // 2 first: the value.
    assert!(matches!(
        repeat(2, 1),
        Err(ReadSettingError::Rejected { .. })
    ));
    let error = repeat(0, 0).unwrap_err();
    assert!(
        matches!(&error, ReadSettingError::Duplicate { source }
            if source.identifier().get() == 0x20b8_933b),
        "{error:?}"
    );
    assert_eq!(error.error_code(), Some(ErrorCode::H3_SETTINGS_ERROR));
    // Each type has its own slot: one does not take another's.
    read_all(&[&WT_ENABLED[..], &[0x00], &[0x33, 0x00, 0x08, 0x00]].concat()).unwrap();
}

#[test]
fn without_the_part_the_setting_is_unknown_and_unchecked() {
    // The value 2, twice, would be rejected by the type.
    let payload = [&WT_ENABLED[..], &[0x02], &WT_ENABLED, &[0x02]].concat();
    let read = read_http3(&payload).unwrap();
    assert_eq!(read.len(), 2);
    for setting in read {
        let Setting::Unknown(setting) = setting else {
            panic!("{setting:?}");
        };
        assert_eq!(setting.identifier().get().get(), 0x20b8_933b);
        assert_eq!(setting.value().get().get(), 2);
    }
    // The list of the other extensions does not know it either.
    type Others = <List![
        hatate_wire::Part,
        hatate_wire_datagram::Part,
        hatate_wire_extended_connect::Part
    ] as SettingsOf>::Settings;
    let wire = frame(&[&WT_ENABLED[..], &[0x01]].concat());
    let read = PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut Settings::<Others>::new())
        .unwrap();
    assert!(matches!(read[0], Setting::Unknown(_)));
}

/// The bytes of a SETTINGS frame of `settings`, at the shortest widths.
fn write_settings(settings: Vec<Setting<AllSetting>>) -> Vec<u8> {
    let payload = SettingsPayload::<AllList>::new(settings).unwrap();
    let frame = Frame::new(SettingsFrameType, payload).unwrap();
    let mut wire = Vec::new();
    wire.sync_encode_unpin(frame).unwrap();
    wire
}

#[test]
fn the_setting_is_written_and_read_back() {
    for (setting, last) in [
        (keyed(WtEnabled::new(false)), 0x00),
        (keyed(WtEnabled::new(true)), 0x01),
    ] {
        let wire = write_settings(vec![setting]);
        assert_eq!(wire, [&[0x04, 0x05][..], &WT_ENABLED, &[last]].concat());
        let mut input = PacedSlice::new(&wire);
        let read = input
            .sync_read_settings_unpin(&mut Settings::<AllList>::new())
            .unwrap();
        assert_eq!(read, [setting]);
        assert!(input.rest().is_empty());
    }
    // Together with the settings of the other parts.
    let settings: Vec<Setting<AllSetting>> = vec![
        keyed(H3Datagram::new(true)),
        keyed(WtEnabled::new(true)),
        keyed(EnableConnectProtocol::new(true)),
        keyed(MaxFieldSectionSize::new(VarIntField::shortest(
            VarInt::from_u32(1000),
        ))),
    ];
    let wire = write_settings(settings.clone());
    let mut input = PacedSlice::new(&wire);
    let read = input
        .sync_read_settings_unpin(&mut Settings::<AllList>::new())
        .unwrap();
    assert_eq!(read, settings);
    assert!(input.rest().is_empty());
}

#[test]
fn the_flow_control_settings_are_written_and_read_back() {
    let settings: Vec<Setting<AllSetting>> = vec![
        keyed(WtInitialMaxStreamsUni::new(VarInt::from_u32(3)).unwrap()),
        keyed(WtInitialMaxStreamsBidi::new(VarInt::from_u32(100)).unwrap()),
        keyed(WtInitialMaxData::new(VarInt::from_u32(0x10_0000))),
    ];
    let wire = write_settings(settings.clone());
    assert_eq!(
        wire,
        [
            0x04, 13, 0x6b, 0x64, 3, 0x6b, 0x65, 0x40, 100, 0x6b, 0x61, 0x80, 0x10, 0, 0
        ]
    );
    let mut held = Settings::<AllList>::new();
    let read = PacedSlice::new(&wire)
        .sync_read_settings_unpin(&mut held)
        .unwrap();
    assert_eq!(read, settings);
    // Each setting is in the slot of its own type.
    let uni = held.get::<WtInitialMaxStreamsUni, _>().unwrap();
    assert_eq!(uni.value().get().get(), 3);
    let bidi = held.get::<WtInitialMaxStreamsBidi, _>().unwrap();
    assert_eq!(bidi.value().get().get(), 100);
    let data = held.get::<WtInitialMaxData, _>().unwrap();
    assert_eq!(data.value().get().get(), 0x10_0000);
}

#[test]
fn an_endpoint_offers_at_most_2_60_streams_and_reads_any_value() {
    let most = VarInt::new(1 << 60).unwrap();
    let more = VarInt::new((1 << 60) + 1).unwrap();
    assert_eq!(
        WtInitialMaxStreamsUni::new(most).unwrap().value().get(),
        most
    );
    assert_eq!(
        WtInitialMaxStreamsBidi::new(most).unwrap().value().get(),
        most
    );
    let error = WtInitialMaxStreamsUni::new(more).unwrap_err();
    assert_eq!(error.value(), more);
    assert_eq!(WtInitialMaxStreamsBidi::new(more).unwrap_err(), error);
    assert_eq!(
        error.to_string(),
        "an initial limit of 1152921504606846977 streams exceeds 2^60"
    );
    assert_eq!(WtInitialMaxData::new(more).value().get(), more);

    let mut held = Settings::<AllList>::new();
    let value = [0xd0, 0, 0, 0, 0, 0, 0, 1];
    read_all_into(&[&[0x6b, 0x64][..], &value].concat(), &mut held).unwrap();
    let uni = held.get::<WtInitialMaxStreamsUni, _>().unwrap();
    assert_eq!(uni.value().get(), more);
}

#[test]
fn the_part_adds_no_ordinary_frame_to_any_kind_of_stream() {
    fn none<K: hatate_wire::stream::kind::StreamKind, P: FramePartOn<K>>() -> bool
    where
        P::FrameType: 'static,
    {
        core::any::TypeId::of::<P::FrameType>() == core::any::TypeId::of::<Sum0>()
    }
    assert!(none::<RequestStreamKind, hatate_wire_web_transport::Part>());
    assert!(none::<ControlStreamKind, hatate_wire_web_transport::Part>());
    assert!(none::<PushStreamKind, hatate_wire_web_transport::Part>());
}

// An extension with no failure of its own must not erase the error
// interface of other parts in a composed stream decoder.
#[test]
fn stream_failure_sums_expose_their_source_in_every_direction() {
    fn check<E: core::error::Error + ErrorCodeOf<ErrorCode>>() {}
    macro_rules! stream {
        ($class:ty) => {
            check::<PartsError<<All as StreamSet<$class, All>>::Rejection>>();
            check::<PartsError<<All as StreamSet<$class, All>>::ReadError<PacedSliceError>>>();
        };
    }
    stream!(ClientInitiatedUnidirectional);
    stream!(ServerInitiatedUnidirectional);
    stream!(ClientInitiatedBidirectional);
    stream!(ServerInitiatedBidirectional);
}

type Reversed = List![
    hatate_wire_web_transport::Part,
    hatate_wire_extended_connect::Part,
    hatate_wire_datagram::Part,
    hatate_wire::Part
];

/// What a list's verdict on a value is, apart from the form of the claim.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Claimed,
    NotClaimed,
    Error(ErrorCode),
    ErrorUnlessClaimed(ErrorCode),
}

fn verdict<T, R: ErrorCodeOf<ErrorCode>>(verdict: StreamVerdict<T, R>) -> Verdict {
    let code = |reason: R| reason.error_code().expect("a rejection has a code");
    match verdict {
        StreamVerdict::Claimed(_) => Verdict::Claimed,
        StreamVerdict::NotClaimed => Verdict::NotClaimed,
        StreamVerdict::Error(reason) => Verdict::Error(code(reason)),
        StreamVerdict::ErrorUnlessClaimed(reason) => Verdict::ErrorUnlessClaimed(code(reason)),
    }
}

#[test]
fn only_the_two_webtransport_starts_change_the_verdict_in_either_order() {
    type WtOnly = List![hatate_wire_web_transport::Part];
    macro_rules! check {
        ($class:ty, $value:expr, $skipped:expr, $wt:expr) => {{
            let wt = $wt;
            assert_eq!(
                verdict(<WtOnly as StreamSet<$class, All>>::judge($value, $skipped)),
                wt,
                "WT alone: {} {:?} skipped={}",
                stringify!($class),
                $value,
                $skipped,
            );
            let expected = if wt == Verdict::NotClaimed {
                verdict(<Http3Only as StreamSet<$class, Http3Only>>::judge(
                    $value, $skipped,
                ))
            } else {
                wt
            };
            assert_eq!(
                verdict(<All as StreamSet<$class, All>>::judge($value, $skipped)),
                expected,
                "HTTP first: {} {:?} skipped={}",
                stringify!($class),
                $value,
                $skipped,
            );
            assert_eq!(
                verdict(<Reversed as StreamSet<$class, Reversed>>::judge(
                    $value, $skipped
                )),
                expected,
                "WT first: {} {:?} skipped={}",
                stringify!($class),
                $value,
                $skipped,
            );
        }};
    }
    let mut values: Vec<u64> = (0..0x100)
        .chain([0x3fff, 0x4000, 0x20b8_933b, (1 << 62) - 1])
        .collect();
    for n in [0, 1, 2, 100, 1 << 30] {
        values.push(hatate_wire::registry::reserved(n).unwrap().get());
    }
    for value in values {
        let value = VarInt::new(value).unwrap();
        for skipped in [false, true] {
            let uni = || {
                if value.get() == 0x54 {
                    Verdict::Claimed
                } else {
                    Verdict::NotClaimed
                }
            };
            let bi = || match (value.get(), skipped) {
                (0x41, false) => Verdict::Claimed,
                (0x41, true) => Verdict::Error(ErrorCode::H3_FRAME_UNEXPECTED),
                _ => Verdict::NotClaimed,
            };
            check!(ClientInitiatedBidirectional, value, skipped, bi());
            check!(ServerInitiatedBidirectional, value, skipped, bi());
            check!(ClientInitiatedUnidirectional, value, skipped, uni());
            check!(ServerInitiatedUnidirectional, value, skipped, uni());
            if value.get() != 0x41 {
                // RFC 9114 §6.1: no ordinary request on a server-opened stream.
                assert_eq!(
                    verdict(
                        <All as StreamSet<ServerInitiatedBidirectional, All>>::judge(
                            value, skipped
                        )
                    ),
                    Verdict::ErrorUnlessClaimed(ErrorCode::H3_STREAM_CREATION_ERROR),
                );
            }
        }
    }
}

#[test]
fn an_unknown_setting_cannot_take_the_identifier_of_the_type_of_the_list() {
    use hatate_wire::settings::{UnknownSetting, codec::SettingsPayloadError};
    fn unknown<T>() -> Setting<T> {
        Setting::Unknown(
            UnknownSetting::new(
                VarIntField::new(VarInt::from_u32(0x20b8_933b), VarIntWidth::Four).unwrap(),
                VarIntField::shortest(VarInt::from_u32(0)),
            )
            .unwrap(),
        )
    }
    let error = SettingsPayload::<AllList>::new(vec![unknown()]).unwrap_err();
    assert!(
        matches!(&error, SettingsPayloadError::ClaimedIdentifier { identifier }
            if identifier.get() == 0x20b8_933b),
        "{error:?}"
    );
    // Free when the part is not in the list.
    SettingsPayload::<Http3List>::new(vec![unknown()]).unwrap();
}

#[test]
fn the_error_codes_are_those_of_the_draft() {
    use hatate_wire_web_transport::{
        WT_ALPN_ERROR, WT_BUFFERED_STREAM_REJECTED, WT_FLOW_CONTROL_ERROR, WT_REQUIREMENTS_NOT_MET,
        WT_SESSION_GONE,
    };
    assert_eq!(WT_ALPN_ERROR.value().get(), 0x0817_b3dd);
    assert_eq!(WT_REQUIREMENTS_NOT_MET.value().get(), 0x212c_0d48);
    assert_eq!(WT_BUFFERED_STREAM_REJECTED.value().get(), 0x3994_bd84);
    assert_eq!(WT_SESSION_GONE.value().get(), 0x170d_7b68);
    assert_eq!(WT_FLOW_CONTROL_ERROR.value().get(), 0x045d_4487);
}

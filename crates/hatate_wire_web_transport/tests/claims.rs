//! Check which frames, stream starts and settings each part claims,
//! both on its own and in combination with the other extensions.
use hatate_wire::{
    frame::set::{FramePart, FrameSet, FrameSetOn},
    registry::{ClaimedValue, ClaimedValues},
    settings::{
        KeyedSetting,
        set::{SettingList, SettingsOf, SettingsPart},
    },
    stream::{
        class::{ClientInitiatedUnidirectional, ServerInitiatedUnidirectional},
        kind::{ControlStreamKind, PushStreamKind, RequestStreamKind},
        part::{StreamSet, StreamVerdict},
    },
    stream_type::{StreamTypePart, StreamTypeSet},
};
use nitori_hetero::List;
use sakuya_var_int::VarInt;

fn probes() -> Vec<VarInt> {
    let mut values: Vec<u64> = (0..0x100).collect();
    // The reserved values 0x1f * N + 0x21, small and large, and their
    // neighbours; the largest integer.
    for n in [0, 1, 2, 3, 7, 8, 100, 1 << 20, 1 << 40, 1 << 56] {
        if let Some(reserved) = hatate_wire::registry::reserved(n) {
            let reserved = reserved.get();
            values.extend([reserved - 1, reserved, reserved + 1]);
        }
    }
    values.extend([0x40, 0x3fff, 0x4000, (1 << 62) - 1]);
    // The WebTransport settings.
    values.extend([0x2b61, 0x2b64, 0x2b65, 0x20b8_933b]);
    values.sort_unstable();
    values.dedup();
    values
        .into_iter()
        .filter_map(|v| VarInt::new(v).ok())
        .collect()
}

/// Whether the list has `value` as a frame type on some kind of stream.
fn on_some_kind<L>(value: VarInt) -> bool
where
    L: FrameSetOn<RequestStreamKind> + FrameSetOn<ControlStreamKind> + FrameSetOn<PushStreamKind>,
{
    <<L as FrameSetOn<RequestStreamKind>>::FrameType as ClaimedValue>::of(value).is_some()
        || <<L as FrameSetOn<ControlStreamKind>>::FrameType as ClaimedValue>::of(value).is_some()
        || <<L as FrameSetOn<PushStreamKind>>::FrameType as ClaimedValue>::of(value).is_some()
}

fn agree<L>(name: &str)
where
    L: FrameSet
        + StreamTypeSet
        + FrameSetOn<RequestStreamKind>
        + FrameSetOn<ControlStreamKind>
        + FrameSetOn<PushStreamKind>
        + StreamSet<ClientInitiatedUnidirectional, L>
        + StreamSet<ServerInitiatedUnidirectional, L>,
{
    assert!(!probes().is_empty());
    for value in probes() {
        let ordinary = on_some_kind::<L>(value);
        let signal = L::STREAM_SIGNALS.contains(value);
        assert!(!(ordinary && signal), "{name}: ambiguous type {value:?}");
        assert_eq!(
            L::FRAME_TYPES.contains(value),
            ordinary || signal,
            "{name}: frame registry {value:?}"
        );
        // What a server opens is claimed or not; what a client opens may
        // also be rejected, which only a claimed value is.
        let claimed = <L as StreamTypeSet>::STREAM_TYPES.contains(value);
        let by_server = <L as StreamSet<ServerInitiatedUnidirectional, L>>::judge(value, false);
        assert_eq!(
            matches!(by_server, StreamVerdict::Claimed(_)),
            claimed,
            "{name}: stream type {value:?} of a server"
        );
        assert!(!matches!(
            by_server,
            StreamVerdict::Error(_) | StreamVerdict::ErrorUnlessClaimed(_)
        ));
        let by_client = <L as StreamSet<ClientInitiatedUnidirectional, L>>::judge(value, false);
        assert_eq!(
            !matches!(by_client, StreamVerdict::NotClaimed),
            claimed,
            "{name}: stream type {value:?} of a client"
        );
    }
}

#[test]
fn every_part_claims_what_it_reads() {
    agree::<List![hatate_wire::Part]>("hatate_wire::Part");
    agree::<List![hatate_wire_web_transport::Part]>("hatate_wire_web_transport::Part");
}

#[test]
fn the_claims_of_the_list_of_all_parts_agree_with_what_it_reads() {
    type All = List![
        hatate_wire::Part,
        hatate_wire_datagram::Part,
        hatate_wire_extended_connect::Part,
        hatate_wire_web_transport::Part
    ];
    type Reversed = List![
        hatate_wire_web_transport::Part,
        hatate_wire_extended_connect::Part,
        hatate_wire_datagram::Part,
        hatate_wire::Part
    ];
    agree::<All>("all parts");
    agree::<Reversed>("all parts reversed");
    for value in probes() {
        assert_eq!(
            <<All as SettingsOf>::Settings as SettingList>::IDENTIFIERS.contains(value),
            [
                0x01,
                0x06,
                0x07,
                0x08,
                0x33,
                0x2b61,
                0x2b64,
                0x2b65,
                0x20b8_933b
            ]
            .contains(&value.get()),
            "{value:?}"
        );
    }
}

#[test]
fn the_part_claims_four_settings_one_stream_type_and_one_signal() {
    use hatate_wire_web_transport::{
        WtEnabled, WtInitialMaxData, WtInitialMaxStreamsBidi, WtInitialMaxStreamsUni,
    };
    type WebTransport = List![hatate_wire_web_transport::Part];
    assert_eq!(WtEnabled::IDENTIFIER.get(), 0x20b8_933b);
    let settings = [
        WtEnabled::IDENTIFIER,
        WtInitialMaxStreamsUni::IDENTIFIER,
        WtInitialMaxStreamsBidi::IDENTIFIER,
        WtInitialMaxData::IDENTIFIER,
    ];
    for value in probes().into_iter().chain(settings) {
        assert_eq!(
            <<hatate_wire_web_transport::Part as SettingsPart>::Settings as SettingList>::IDENTIFIERS
                .contains(value),
            settings.contains(&value)
        );
        let signal = value.get() == 0x41;
        let unidirectional = value.get() == 0x54;
        type Wt = hatate_wire_web_transport::Part;
        assert!(!Wt::FRAME_TYPES.contains(value), "{value:?}");
        assert_eq!(Wt::STREAM_SIGNALS.contains(value), signal, "{value:?}");
        assert_eq!(
            Wt::STREAM_TYPES.contains(value),
            unidirectional,
            "{value:?}"
        );
        assert_eq!(
            WebTransport::FRAME_TYPES.contains(value),
            signal,
            "{value:?}"
        );
        assert_eq!(
            WebTransport::STREAM_SIGNALS.contains(value),
            signal,
            "{value:?}"
        );
        assert_eq!(
            WebTransport::STREAM_TYPES.contains(value),
            unidirectional,
            "{value:?}"
        );
    }
}

#[test]
fn signals_reserve_frame_numbers_in_both_orders_but_not_unidirectional_types() {
    type Wt = hatate_wire_web_transport::Part;
    const SIGNAL: VarInt = VarInt::from_u32(0x41);
    const STREAM: VarInt = VarInt::from_u32(0x54);
    struct Ordinary;
    impl FramePart for Ordinary {
        const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::new(&[SIGNAL..=SIGNAL]);
    }
    struct SamePart;
    impl FramePart for SamePart {
        const FRAME_TYPES: &'static ClaimedValues = Ordinary::FRAME_TYPES;
        const STREAM_SIGNALS: &'static ClaimedValues = Wt::STREAM_SIGNALS;
    }
    struct InvalidSignal<const VALUE: u32>;
    impl<const VALUE: u32> FramePart for InvalidSignal<VALUE> {
        const FRAME_TYPES: &'static ClaimedValues = &ClaimedValues::NONE;
        const STREAM_SIGNALS: &'static ClaimedValues =
            &ClaimedValues::new(&[VarInt::from_u32(VALUE)..=VarInt::from_u32(VALUE)]);
    }
    struct SameStream;
    impl StreamTypePart for SameStream {
        const STREAM_TYPES: &'static ClaimedValues = &ClaimedValues::new(&[STREAM..=STREAM]);
    }
    struct OtherRegistry;
    impl StreamTypePart for OtherRegistry {
        const STREAM_TYPES: &'static ClaimedValues = Wt::STREAM_SIGNALS;
    }
    impl FramePart for OtherRegistry {
        const FRAME_TYPES: &'static ClaimedValues = Wt::STREAM_TYPES;
    }
    const {
        assert!(!<List![Ordinary, Wt] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Wt, Ordinary] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![Wt, Wt] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![SamePart] as FrameSet>::CLAIMS_VALID);
        // HTTP/2 PRIORITY and a reserved frame number.
        assert!(!<List![InvalidSignal<0x02>] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![InvalidSignal<0x21>] as FrameSet>::CLAIMS_VALID);
        assert!(!<List![SameStream, Wt] as StreamTypeSet>::CLAIMS_VALID);
        assert!(!<List![Wt, SameStream] as StreamTypeSet>::CLAIMS_VALID);
        assert!(<List![OtherRegistry, Wt] as FrameSet>::CLAIMS_VALID);
        assert!(<List![Wt, OtherRegistry] as FrameSet>::CLAIMS_VALID);
        assert!(<List![OtherRegistry, Wt] as StreamTypeSet>::CLAIMS_VALID);
        assert!(<List![Wt, OtherRegistry] as StreamTypeSet>::CLAIMS_VALID);
    }
}

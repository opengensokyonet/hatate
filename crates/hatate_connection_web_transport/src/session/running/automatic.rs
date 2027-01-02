//! The driver owns only protocol capsules. It lends CONNECT for one poll
//! outside both trees, retaining the encoder across transport backpressure.
use super::*;
use crate::flow::Update;
use hatate_connection::{Data, HttpSend, HttpSendSource};
use hatate_wire_web_transport::WT_FLOW_CONTROL_ERROR;
use iku_capsule::Capsule;
use iku_web_transport::{
    DataBlocked, MaxData, MaxStreams, StreamsBlocked, WebTransportCapsuleType as Kind,
};
use nitori_call::{CallSlot, ReceiverAccess};
use nitori_codec::{EncodeInto, EncodeOn, host::EncodeOperation};
use nitori_io::{Combine, KnownLen, Write};
use sakuya_var_int::{VarIntField, stream::WriteVarIntError};

impl KnownLen for Update {
    type Length = usize;
    fn known_len(&self) -> usize {
        VarIntField::shortest(self.value).encoded_len()
    }
}
impl<'a, A: ReceiverAccess<Family: Write<(), Report: Combine>>> EncodeOn<&'a mut A> for Update {
    type Output = <A::Family as Write<()>>::Report;
    type Error = WriteVarIntError<<A::Family as Write<()>>::Error>;
    type EncodingOn = impl Future<Output = Result<Self::Output, Self::Error>>;
    fn encode_on(self, io: &'a mut A) -> Self::EncodingOn {
        async move {
            match self.kind {
                Kind::MaxData => MaxData::new(self.value).encode_into(io).await,
                Kind::DataBlocked => DataBlocked::new(self.value).encode_into(io).await,
                Kind::MaxStreamsUnidirectional | Kind::MaxStreamsBidirectional => {
                    MaxStreams::new(self.value.try_into().unwrap())
                        .encode_into(io)
                        .await
                }
                _ => {
                    StreamsBlocked::new(self.value.try_into().unwrap())
                        .encode_into(io)
                        .await
                }
            }
        }
    }
}
type Frame = EncodeOperation<Data<Capsule<CapsuleType, Update>>>;
pub(super) struct Automatic<S: WebTransportConnection + 'static, R: RequestStreamRole> {
    call: Pin<Box<CallSlot<HttpSendSource<S, R>, Frame>>>,
    frame: Option<Frame>,
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole> Automatic<S, R> {
    fn new(update: Update) -> Self {
        let capsule =
            Capsule::new(update.kind.capsule_type(), update).expect("one variable-length integer");
        Self {
            call: Box::pin(CallSlot::new()),
            frame: Some(EncodeOperation::new(Data(capsule))),
        }
    }
    fn poll(&mut self, writer: &mut HttpSend<S, R>, cx: &mut Context<'_>) -> Poll<bool> {
        writer.poll_access(cx, |access, cx| {
            self.call
                .as_mut()
                .poll_with(access.into_pin(), cx, |_| self.frame.take())
                .map(|written| written.expect("one control frame").is_ok())
        })
    }
}

impl<S: WebTransportConnection, R: RequestStreamRole> Work<S, R> {
    pub(in crate::session) fn pending_credit(&self) -> bool {
        self.enabled
            && self.delivery.with_session(|loan| {
                loan.is_ok_and(|l| {
                    l.owner
                        .streams
                        .active
                        .get(&self.reader.id())
                        .and_then(|s| s.live.flow.as_ref())
                        .is_some_and(|f| f.pending())
                })
            })
    }
    // A transport notification may have been consumed while the
    // application owned CONNECT. Keep the decoder's wake slot independent.
    pub(in crate::session) fn resume_credit(&self) {
        if self.enabled && matches!(self.life, Life::Live) {
            self.delivery.with_session(|loan| {
                if let Ok(l) = loan
                    && let Some(book) = l.owner.streams.active.get_mut(&self.reader.id())
                {
                    let live = &mut book.live;
                    if let Some(flow) = &mut live.flow
                        && flow.pending()
                    {
                        flow.notify(&mut live.wakes)
                    }
                }
            });
        }
    }
    pub(in crate::session) fn violation(&mut self, source: crate::FlowControlError) {
        self.interrupt(
            Outcome::Failure(NextEventError::FlowControl { source }),
            WT_FLOW_CONTROL_ERROR,
        );
    }
    pub(in crate::session) fn update_credit(
        &self,
        update: Update,
    ) -> Result<(), crate::FlowControlError> {
        self.delivery.with_session(|loan| {
            if let Ok(l) = loan
                && let Some(book) = l.owner.streams.active.get_mut(&self.reader.id())
            {
                let live = &mut book.live;
                if let Some(flow) = &mut live.flow
                    && flow.receive(update)?
                {
                    live.credit_changed()
                }
            }
            Ok(())
        })
    }
    fn next_update(&mut self) -> Option<Update> {
        let result = self.delivery.with_session(|loan| {
            if let Ok(l) = loan
                && let Some(book) = l.owner.streams.active.get_mut(&self.reader.id())
                && let Some(flow) = &mut book.live.flow
            {
                return flow.next();
            }
            Ok(None)
        });
        match result {
            Ok(value) => value,
            Err(error) => {
                self.violation(error);
                None
            }
        }
    }
}

impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> SessionDriver<S, R, Y>
{
    fn work<T>(&mut self, f: impl FnOnce(&mut Work<S, R>) -> T) -> Option<T> {
        self.with_connection(|state, later| state.visit(later, f).ok())
    }
    pub(super) fn check_flow(&mut self, cx: &Context<'_>) {
        let mut waker = Some(cx.waker().clone());
        self.work(|work| {
            if !work.enabled || !matches!(work.life, Life::Live) {
                return;
            }
            work.delivery.with_session(|loan| {
                if let Ok(l) = loan
                    && let Some(book) = l.owner.streams.active.get_mut(&work.reader.id())
                {
                    let live = &mut book.live;
                    if let Some(flow) = &mut live.flow
                        && let Some(old) = flow.resident.replace(waker.take().unwrap())
                    {
                        live.wakes.discard(old)
                    }
                }
            });
            if let Some(error) = work.signal.error() {
                work.violation(error)
            }
        });
    }
    pub(super) fn send_updates(&mut self, cx: &mut Context<'_>) {
        // Each of the six slots can be replenished concurrently. Yield after
        // a full batch even when QUIC can accept more.
        for _ in 0..6 {
            let Some(Some((writer, update))) = self.work(|work| {
                if !work.enabled || work.writing {
                    return None;
                }
                let update = if work.automatic {
                    if !matches!(work.life, Life::Live | Life::LocalClose) {
                        return None;
                    }
                    None
                } else {
                    if !matches!(work.life, Life::Live) {
                        return None;
                    }
                    let Some(update) = work.next_update() else {
                        work.waits.wake(Task::Writing);
                        return None;
                    };
                    work.automatic = true;
                    Some(update)
                };
                Some((work.writer.take_for_poll(), update))
            }) else {
                return;
            };
            let mut loan = Loan {
                driver: self,
                writer: Some(writer),
                completed: false,
            };
            if let Some(update) = update {
                loan.driver.automatic = Some(Automatic::new(update))
            }
            let result = loan
                .driver
                .automatic
                .as_mut()
                .unwrap()
                .poll(loan.writer.as_mut().unwrap(), cx);
            let writer = loan.writer.take().unwrap();
            let finish = loan
                .driver
                .work(|work| {
                    work.writer.returned(writer);
                    if result.is_pending() {
                        return None;
                    }
                    work.automatic = false;
                    if matches!(work.life, Life::Live | Life::LocalClose) {
                        if result == Poll::Ready(false) {
                            work.interrupt(Outcome::End(SessionEnd::WriteFailed), WT_SESSION_GONE)
                        } else if matches!(work.life, Life::LocalClose) {
                            return Some(work.writer.take_for_poll());
                        }
                    }
                    None
                })
                .flatten();
            if result.is_ready() {
                loan.driver.automatic = None
            }
            if let Some(writer) = finish {
                let success = writer.finish().is_ok();
                loan.driver.work(|work| work.finished(success));
            }
            loan.completed = true;
            if result.is_pending() {
                return;
            }
        }
        cx.waker().wake_by_ref()
    }
}

struct Loan<
    'a,
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> {
    driver: &'a mut SessionDriver<S, R, Y>,
    writer: Option<HttpSend<S, R>>,
    completed: bool,
}
impl<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    Y: MutState<State = SessionCore<S, R>>,
> Drop for Loan<'_, S, R, Y>
{
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.driver.work(|work| {
            if let Some(writer) = self.writer.take() {
                work.writer.returned(writer)
            } else if work.writer.polling() {
                work.finished(false);
                return;
            }
            if matches!(work.life, Life::Live | Life::LocalClose) {
                work.interrupt(Outcome::End(SessionEnd::WriteFailed), WT_SESSION_GONE)
            }
        });
    }
}

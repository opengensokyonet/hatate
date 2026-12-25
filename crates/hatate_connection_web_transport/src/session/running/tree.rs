//! The session is a driver in its own right. Its root owns one CONNECT
//! stream, independent of the lifetime of the HTTP/3 connection tree.
use super::{Progress, WebTransportConnection, Work};
use core::{
    future::poll_fn,
    marker::PhantomData,
    pin::{Pin, pin},
    task::{Context, Waker},
};
use hatate_connection::{
    RequestStreamRole,
    driver_declarations::{StoppedClock, Wakes},
};
use nitori_call::{LentAccess, call};
use nitori_driver::{
    call::{CallFamily, CallKind, Composition, Declared, LoanNeeds as _},
    component::{ArgsOf, Build, Component, Part, PartList},
    composition,
    driver::Driver,
    export_needs,
    id::Numbered,
    need::{Mut, Pos, View},
    nitori_hetero::{List, list, list::List0, list_pat},
    part,
    structure::NodeKind,
};

#[derive(Numbered)]
pub struct WorkTag;
impl<S: WebTransportConnection + 'static, R: RequestStreamRole> Numbered for Work<S, R> {
    type Number = <WorkTag as Numbered>::Number;
}

#[derive(Numbered)]
struct RootTag;
struct Root<S, R>(PhantomData<fn() -> (S, R)>);
impl<S, R> Numbered for Root<S, R> {
    type Number = <RootTag as Numbered>::Number;
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole> NodeKind for Root<S, R> {
    type Children = List0;
    type Start = Option<Work<S, R>>;
}

#[derive(Numbered)]
struct ControlTag;
struct Control<S, R>(PhantomData<fn() -> (S, R)>);
impl<S, R> Numbered for Control<S, R> {
    type Number = <ControlTag as Numbered>::Number;
}
part! {
    impl<S:WebTransportConnection+'static,R:RequestStreamRole,L> Part<L> for Control<S,R>{
        type Args=();
        components [Root<S,R>:[Work<S,R>]];
        calls [Root<S,R>:[Maintain<S,R>]];
    }
}
#[export_needs]
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, L: PartList<L>>
    Build<Control<S, R>, L, Root<S, R>> for Work<S, R>
{
    fn build<P: Pos>(
        start: &mut Option<Work<S, R>>,
        (): &(),
        _: &ArgsOf<L>,
        _: View<'_, Self::BuildNeeds, P>,
    ) -> Self {
        start.take().expect("the root takes the session once")
    }
}
#[export_needs]
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, L: PartList<L>>
    Component<Control<S, R>, L, Root<S, R>> for Work<S, R>
{
}

#[export_needs]
impl<S: WebTransportConnection + 'static, R: RequestStreamRole, Q: Composition>
    CallKind<Q, Root<S, R>> for Maintain<S, R>
{
    type Needs = List![Mut<Work<S, R>>];
    type Plan = Declared<Self>;
    type Op = Self;
    fn start(_: &mut Option<Work<S, R>>) -> Self {
        Maintain::new()
    }
}

#[call]
async fn maintain<
    S: WebTransportConnection + 'static,
    R: RequestStreamRole,
    W: CallFamily<C = Maintain<S, R>, K = Root<S, R>>,
>(
    host: &mut impl LentAccess<Family = W>,
) {
    let mut read = pin!(Progress::<S, R>::new());
    poll_fn(|cx| {
        host.with(|mut view| {
            let list_pat![work] = view.needs();
            work.progress(read.as_mut(), cx)
        })
    })
    .await;
}

struct Tree<S, R>(PhantomData<fn() -> (S, R)>);
composition! {
    impl<Connection:WebTransportConnection+'static,Role:RequestStreamRole> for Tree<Connection,Role>: Root<Connection,Role>, StoppedClock, u8;
    parts [Control<Connection,Role>];
    views { RootView for Root<Connection,Role>; }
}

/// The owner of one tree. Its root is private to this module, and no
/// caller can lend out the driver for operations on a different stream.
pub(super) struct Resident<S: WebTransportConnection + 'static, R: RequestStreamRole> {
    driver: Driver<Tree<S, R>>,
    /// The waker of the last [`advance`](Self::advance). The driver keeps it
    /// as well, and drops it while the session is borrowed, which is then not
    /// the last.
    outer: Option<Waker>,
    /// Whether an operation unwound through the driver. It is not entered
    /// again: it would drop its tree there and then.
    unwound: bool,
}
impl<S: WebTransportConnection + 'static, R: RequestStreamRole> Resident<S, R> {
    pub(super) fn new(work: Work<S, R>) -> Self {
        Self {
            driver: Driver::new(StoppedClock, Some(work), list![()], 0),
            outer: None,
            unwound: false,
        }
    }
    pub(super) fn advance(&mut self, cx: &mut Context<'_>, wakes: &mut Wakes) {
        if self.unwound {
            return;
        }
        match &mut self.outer {
            Some(outer) => wakes.replace(outer, cx.waker()),
            none => *none = Some(cx.waker().clone()),
        }
        self.unwound = true;
        let _ = Pin::new(&mut self.driver).poll(cx);
        self.unwound = false;
    }
    /// The waker of the task that drives the session, once.
    pub(super) const fn take_outer(&mut self) -> Option<Waker> {
        self.outer.take()
    }
    pub(super) fn lend<T>(&mut self, f: impl FnOnce(&mut Work<S, R>) -> T) -> Option<T> {
        if self.unwound {
            return None;
        }
        self.unwound = true;
        let lent = self
            .driver
            .lend::<Root<S, R>, Mut<Work<S, R>>, _>(
                &nitori_driver::structure::KeyAddress::here(),
                f,
            )
            .ok()
            .flatten();
        self.unwound = false;
        lent
    }
}

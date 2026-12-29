//! Writes into a loan from the in-memory stream.
use super::{MemorySendStream, lock};
use core::{
    num::NonZeroUsize,
    task::{Context, Poll},
};

impl MemorySendStream {
    /// A loan for the test adapter. The lock protects only this direction.
    pub fn poll_test_loan<T, A, F>(
        &mut self,
        cx: &mut Context<'_>,
        wanted: NonZeroUsize,
        fill: F,
    ) -> Poll<nitori_io::WriteLentResult<Self, (), T, A>>
    where
        F: for<'b> FnOnce(
            &mut nitori_io::LentBuffer<&'b mut [u8]>,
        ) -> Result<nitori_io::Filled<T, ()>, A>,
    {
        use nitori_io::{Filled, LentBuffer, LentOutcome, LentSegment};
        let mut task = cx.waker().clone();
        let mut pipe = lock(&self.pipe);
        pipe.writable()?;
        let mut storage = [0u8; 8];
        let Some(n) =
            pipe.write_allowance(&mut self.copy, &mut task, wanted.get().min(storage.len()))
        else {
            return Poll::Pending;
        };
        let granted = NonZeroUsize::new(n).expect("positive quota");
        let mut lent = LentBuffer::new(&mut storage[..n], granted).expect("exact grant");
        let outcome = match fill(&mut lent) {
            Err(value) => LentOutcome::GaveUp(value),
            Ok(Filled { value, options: () }) => {
                if let Some(count) = NonZeroUsize::new(lent.filled()) {
                    if let Some(budget) = &mut pipe.budget {
                        budget.left -= count.get();
                    }
                    pipe.data.extend(&storage[..count.get()]);
                    pipe.wake_reader();
                    pipe.answer_stop();
                    LentOutcome::Kept(LentSegment {
                        count,
                        report: (),
                        value,
                    })
                } else {
                    LentOutcome::NotKept(value)
                }
            }
        };
        Poll::Ready(Ok(Some(outcome)))
    }
}

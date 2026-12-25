//! Whether a component of a request stream shares its direction of the
//! datagrams with copies, and which of them is the last to go.
use alloc::sync::Arc;

use nitori_sync::IsExclusive;

/// What a component has of its direction. The first copy allocates.
pub(super) enum Share {
    /// All of it.
    Sole,
    /// As much as each copy.
    Copied(Arc<()>),
    /// Nothing more.
    Released,
}

/// What a copy has of the direction: `None` once it let go.
#[derive(Clone)]
pub(super) struct CopyShare(Option<Arc<()>>);

impl Share {
    /// A share for a copy.
    pub(super) fn copy(&mut self) -> CopyShare {
        if matches!(self, Self::Sole) {
            *self = Self::Copied(Arc::new(()));
        }
        CopyShare(match self {
            Self::Copied(share) => Some(share.clone()),
            Self::Sole | Self::Released => None,
        })
    }

    /// Gives up what the copies share: it has all afterwards if they are gone,
    /// and nothing otherwise. Of several holders that let go at the same time,
    /// exactly one is the last. Again, it changes nothing.
    pub(super) fn settle(&mut self) {
        *self = match core::mem::replace(self, Self::Released) {
            Self::Copied(share) => match Arc::into_inner(share) {
                Some(()) => Self::Sole,
                None => Self::Released,
            },
            settled => settled,
        };
    }

    /// Lets go, and tells whether nobody else has the direction.
    pub(super) fn release(&mut self) -> bool {
        self.settle();
        matches!(core::mem::replace(self, Self::Released), Self::Sole)
    }
}

impl IsExclusive for Share {
    fn is_exclusive(&self) -> bool {
        match self {
            Self::Sole => true,
            // Only a holder can make another one, so a single one stays alone.
            Self::Copied(share) => Arc::strong_count(share) == 1,
            Self::Released => false,
        }
    }
}

impl CopyShare {
    /// Lets go, and tells whether nobody else has the direction. Only the
    /// first call can say so.
    pub(super) fn release(&mut self) -> bool {
        self.0.take().and_then(Arc::into_inner).is_some()
    }
}

impl IsExclusive for CopyShare {
    fn is_exclusive(&self) -> bool {
        self.0
            .as_ref()
            .is_some_and(|share| Arc::strong_count(share) == 1)
    }
}

#[cfg(test)]
mod tests;

//! Delivery and abandonment can change the outcome of a reset wait without
//! any change to the peer's protocol state.
use super::*;

pub(super) enum Progress {
    Exclusive(Option<Waker>),
    Shared {
        tasks: Arc<OnceLock<WakerRegistry>>,
        registration: Option<WakerRegistration>,
    },
}

impl Progress {
    pub(super) fn into_shared(self) -> Self {
        let Self::Exclusive(task) = self else {
            return self;
        };
        let mut shared = Self::Shared {
            tasks: Arc::default(),
            registration: None,
        };
        if let Some(task) = task {
            shared.register(&task);
        }
        shared
    }

    pub(super) fn register(&mut self, task: &Waker) {
        match self {
            Self::Exclusive(slot) => *slot = Some(task.clone()),
            Self::Shared {
                tasks,
                registration,
            } => {
                *registration = Some(tasks.get_or_init(WakerRegistry::default).register(task));
            }
        }
    }

    pub(super) fn clear(&mut self) {
        match self {
            Self::Exclusive(slot) => *slot = None,
            Self::Shared { registration, .. } => *registration = None,
        }
    }

    pub(super) fn notify(&mut self) {
        match self {
            Self::Exclusive(slot) => {
                if let Some(task) = slot.take() {
                    task.wake();
                }
            }
            Self::Shared { tasks, .. } => {
                if let Some(tasks) = tasks.get() {
                    tasks.wake_all();
                }
            }
        }
    }

    pub(super) fn is_exclusive(&self, reader: &impl IsExclusive) -> bool {
        match self {
            Self::Exclusive(_) => reader.is_exclusive(),
            // Internal shares that wait for peer facts are not user handles.
            Self::Shared { tasks, .. } => Arc::strong_count(tasks) == 1,
        }
    }
}

impl Clone for Progress {
    fn clone(&self) -> Self {
        match self {
            Self::Exclusive(_) => Self::Exclusive(None),
            Self::Shared { tasks, .. } => Self::Shared {
                tasks: tasks.clone(),
                registration: None,
            },
        }
    }
}

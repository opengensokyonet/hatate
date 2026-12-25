use std::{sync::Barrier, thread};

use super::*;

#[test]
fn a_direction_is_exclusive_until_it_is_copied_and_again_once_the_copies_are_gone() {
    let mut share = Share::Sole;
    assert!(share.is_exclusive());
    let copy = share.copy();
    assert!(!share.is_exclusive() && !copy.is_exclusive());
    let second = copy.clone();
    drop(copy);
    assert!(!share.is_exclusive() && !second.is_exclusive());
    drop(second);
    assert!(share.is_exclusive());

    let copy = share.copy();
    assert!(!share.release());
    assert!(!share.is_exclusive());
    assert!(copy.is_exclusive());
}

#[test]
fn a_component_that_settled_gives_the_same_answer_again() {
    let mut sole = Share::Sole;
    sole.settle();
    sole.settle();
    assert!(matches!(sole, Share::Sole));
    assert!(sole.release());
    assert!(!sole.release());

    let mut shared = Share::Sole;
    let mut copy = shared.copy();
    shared.settle();
    shared.settle();
    assert!(matches!(shared, Share::Released));
    assert!(!shared.release());
    assert!(copy.release());
    assert!(!copy.release());

    let mut last = Share::Sole;
    assert!(!last.copy().release());
    last.settle();
    assert!(matches!(last, Share::Sole));
}

#[test]
fn exactly_one_of_the_holders_that_let_go_together_is_the_last() {
    let barrier = Barrier::new(4);
    for _ in 0..100 {
        let mut share = Share::Sole;
        let copies = [share.copy(), share.copy(), share.copy()];
        let last = thread::scope(|scope| {
            let component = scope.spawn(|| {
                barrier.wait();
                share.release()
            });
            let copies = copies.map(|mut copy| {
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    copy.release()
                })
            });
            usize::from(component.join().unwrap())
                + copies
                    .into_iter()
                    .map(|copy| usize::from(copy.join().unwrap()))
                    .sum::<usize>()
        });
        assert_eq!(last, 1);
    }
}

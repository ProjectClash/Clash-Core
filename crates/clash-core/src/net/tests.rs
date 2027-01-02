//! What becomes of connections when the app says that the network is another one.

use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

use super::{Cost, Outside, Side, Way};

/// A way over an interface that is made up.
fn way(interface: &str) -> Way {
    Way {
        interface: interface.to_owned(),
        has_v4: true,
        has_v6: true,
        cost: Cost::default(),
    }
}

fn outside() -> Arc<Outside> {
    Arc::new(Outside::new(false, &[]))
}

#[derive(Default)]
struct Count(AtomicUsize);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[test]
fn only_another_interface_is_a_change() {
    let outside = outside();
    assert_eq!(outside.way(), None);
    // The first one replaces nothing.
    assert!(!outside.change(Some(way("one0"))));
    let dear = Way {
        has_v6: false,
        cost: Cost {
            is_expensive: true,
            is_constrained: true,
        },
        ..way("one0")
    };
    assert!(!outside.change(Some(dear.clone())));
    assert_eq!(outside.way(), Some(dear));
    assert!(outside.change(Some(way("two0"))));
    // The same is said many times.
    assert!(!outside.change(Some(way("two0"))));
    // It was gone for a moment.
    assert!(!outside.change(None));
    assert_eq!(outside.way(), None);
    assert!(!outside.change(Some(way("two0"))));
    // Another one came after the moment.
    assert!(!outside.change(None));
    assert!(outside.change(Some(way("one0"))));
    // An interface without a name is none.
    assert!(!outside.change(Some(way(""))));
    assert_eq!(outside.way(), None);
}

#[test]
fn connections_over_the_old_interface_end_once() {
    let outside = outside();
    outside.change(Some(way("one0")));
    let (_, usual) = outside.open("");
    let (_, named) = outside.open("one0");
    let (_, other) = outside.open("other0");
    let (_, next) = outside.open("two0");
    let all = [&usual, &named, &other, &next];
    let ends = || all.map(|line| line.check().is_err());
    let count = Arc::new(Count::default());
    let waker = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&waker);
    for side in [Side::Read, Side::Write] {
        assert!(all.iter().all(|line| line.wait(side, &mut cx).is_ok()));
    }

    // Nothing ends while the interface stays the same.
    outside.change(Some(Way {
        has_v4: false,
        ..way("one0")
    }));
    outside.change(None);
    outside.change(Some(way("one0")));
    assert_eq!(ends(), [false; 4]);
    assert_eq!(count.0.load(Ordering::Relaxed), 0);

    outside.change(Some(way("two0")));
    assert_eq!(ends(), [true, true, false, false]);
    // Both sides of both were waiting.
    assert_eq!(count.0.load(Ordering::Relaxed), 4);
    outside.change(Some(way("two0")));
    assert_eq!(count.0.load(Ordering::Relaxed), 4);
    // Those that are left go over their own interface.
    outside.change(Some(way("one0")));
    assert_eq!(ends(), [true, true, false, true]);
    assert!(usual.wait(Side::Read, &mut cx).is_err());
}

#[test]
fn a_connection_from_between_two_networks_ends_if_its_way_is_gone() {
    for (holds, ends) in [(Some(true), false), (Some(false), true), (None, true)] {
        let outside = outside();
        outside.change(Some(way("one0")));
        outside.change(None);
        let (_, line) = outside.open("");
        if let Some(holds) = holds {
            line.ask_later(move || holds);
        }
        // The one from before is back, and it is taken to be over that.
        let (_, back) = outside.open("");
        back.ask_later(|| true);
        outside.change(Some(way("two0")));
        assert_eq!(line.check().is_err(), ends, "{holds:?}");
        assert!(back.check().is_ok());
        // From here on it is as any other.
        outside.change(Some(way("one0")));
        assert!(back.check().is_err() && line.check().is_err());
    }
    let outside = outside();
    let (_, line) = outside.open("");
    outside.change(Some(way("one0")));
    assert!(line.check().is_ok());
    outside.change(Some(way("two0")));
    assert!(line.check().is_err());
}

/// The interface may come back while a connection is being opened. It is looked at once it is open.
#[test]
fn a_connection_that_is_open_late_ends_if_its_way_is_gone() {
    for holds in [true, false] {
        let outside = outside();
        outside.change(Some(way("one0")));
        outside.change(None);
        let (_, line) = outside.open("");
        outside.change(Some(way("one0")));
        assert!(line.check().is_ok());
        line.ask_later(move || holds);
        assert_eq!(line.check().is_ok(), holds);
        assert_eq!(outside.count(), usize::from(holds));
        outside.change(Some(way("two0")));
        assert!(line.check().is_err());
    }
}

#[test]
fn nothing_is_held_for_a_connection_that_is_over() {
    let outside = outside();
    outside.change(Some(way("one0")));
    let lines: Vec<_> = (0..100).map(|_| outside.open("").1).collect();
    assert_eq!(outside.count(), 100);
    drop(lines);
    assert_eq!(outside.count(), 0);
    let (_, line) = outside.open("");
    outside.change(Some(way("two0")));
    assert_eq!(outside.count(), 0);
    let (_, next) = outside.open("");
    drop(line);
    assert_eq!(outside.count(), 1);
    drop(next);
}

#[tokio::test]
async fn whoever_waits_learns_that_the_network_changed() {
    let outside = outside();
    outside.change(Some(way("one0")));
    let (_, line) = outside.open("");
    let waiting = tokio::spawn(async move {
        poll_fn(|cx| match line.wait(Side::Read, cx) {
            Ok(()) => Poll::Pending,
            Err(why) => Poll::Ready(why),
        })
        .await
    });
    tokio::task::yield_now().await;
    outside.change(Some(way("two0")));
    let why = waiting.await.unwrap();
    assert_eq!(why.kind(), std::io::ErrorKind::ConnectionAborted);
}

/// What one core is told is nothing to another.
#[test]
fn no_core_hears_of_the_network_of_another() {
    let (one, other) = (outside(), outside());
    one.change(Some(way("one0")));
    assert_eq!(other.way(), None);
}

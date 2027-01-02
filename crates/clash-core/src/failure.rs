//! Why something did not come about, and what that says about the way it was on.
//!
//! A group goes on to its next member if one does not work. It must not do that for what only this core cannot do yet, as the
//! next one may be the direct way. So a [`Failure`] carries what it is from where it arises to where that is decided. Its words
//! are for people.

use std::collections::HashSet;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::time::{Instant, timeout_at};

use crate::stations::Station;

/// What is behind a failure.
#[derive(Clone, Debug, Default)]
pub enum Cause {
    /// It does not work now, whoever tries.
    #[default]
    Down,
    /// The same, and the other machine said at once that nobody is there.
    Refused,
    /// This core cannot do yet what it takes. That says nothing about whether the way works. Nobody said yet whose way it was.
    Undone,
    /// The same, of this one: a proxy, or a group with the file of a provider.
    Lacks(Arc<Station>),
}

/// Why there is no way to a target, or no answer.
#[derive(Clone, Debug)]
pub struct Failure {
    pub why: String,
    /// Whether trying again is of no use.
    pub is_final: bool,
    pub cause: Cause,
}

impl<T: Into<String>> From<T> for Failure {
    fn from(why: T) -> Self {
        Self {
            why: why.into(),
            is_final: false,
            cause: Cause::Down,
        }
    }
}

impl Failure {
    /// One that stays, however often one tries.
    pub fn lasting(why: impl Into<String>) -> Self {
        Self {
            is_final: true,
            ..why.into().into()
        }
    }

    /// Something that this core cannot do yet.
    pub fn undone(why: impl Into<String>) -> Self {
        Self {
            cause: Cause::Undone,
            ..Self::lasting(why)
        }
    }

    /// Takes an error for what its kind says, with other words for it.
    pub fn of_kind(kind: io::ErrorKind, why: String) -> Self {
        match kind {
            io::ErrorKind::Unsupported => Self::undone(why),
            io::ErrorKind::ConnectionRefused => Self {
                cause: Cause::Refused,
                ..why.into()
            },
            _ => why.into(),
        }
    }

    /// Why no address of a target could be connected to. Sockets say that in words, one line for each address, and only here are
    /// they looked at.
    pub fn of_dialing(self) -> Self {
        let refused = crate::socket::say(&io::ErrorKind::ConnectionRefused.into());
        let is_refused = self.why.lines().any(|line| line.ends_with(&refused));
        Self {
            cause: if is_refused {
                Cause::Refused
            } else {
                self.cause
            },
            ..self
        }
    }

    /// Says what failed in front of why.
    pub fn of(self, what: &str) -> Self {
        Self {
            why: format!("{what}: {}", self.why),
            ..self
        }
    }

    /// Whether this core cannot do yet what it takes.
    pub fn is_undone(&self) -> bool {
        matches!(self.cause, Cause::Undone | Cause::Lacks(_))
    }

    /// What lacks something, if that is why.
    pub fn lacks(&self) -> Option<&Arc<Station>> {
        match &self.cause {
            Cause::Lacks(station) => Some(station),
            _ => None,
        }
    }

    /// Leaves open again whose way it was, for someone who has this as a part of a way of their own.
    pub fn of_nobody(self) -> Self {
        Self {
            cause: match self.cause {
                Cause::Lacks(_) => Cause::Undone,
                cause => cause,
            },
            ..self
        }
    }

    /// Says whose way it was, if something is lacking and nobody said so yet.
    pub fn of_station(self, station: &Arc<Station>) -> Self {
        Self {
            cause: match self.cause {
                Cause::Undone => Cause::Lacks(Arc::clone(station)),
                cause => cause,
            },
            ..self
        }
    }

    /// Of two ways that both failed, the failure that counts for both: one that says nothing about whether the way works, or else
    /// the first.
    pub fn or(self, next: Self) -> Self {
        if next.is_undone() && !self.is_undone() {
            next
        } else {
            self
        }
    }
}

#[derive(Debug, Default)]
struct Known {
    undone: Option<Failure>,
    /// What is waited for as a part of this.
    parts: Vec<Weak<Mutex<Known>>>,
    /// Whose way is waited for, if it is one.
    whose: Option<Arc<Station>>,
}

/// What someone who waits for something knows of it before it is there: that a part of it cannot be done yet.
///
/// Several servers may be asked at once, and one that cannot be asked says so at once, while the others may take longer than
/// anyone waits. Who gives up then drops all that was under way, and with it what it knew. This is held outside of that. It
/// forgets a part as soon as nobody waits for that any more.
#[derive(Clone, Debug, Default)]
pub struct Doubt(Arc<Mutex<Known>>);

fn lock(known: &Mutex<Known>) -> MutexGuard<'_, Known> {
    known.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Doubt {
    /// Has this know all that the other one knows, for as long as that is there.
    pub fn follow(&self, part: &Self) {
        let mut known = lock(&self.0);
        known.parts.retain(|part| part.strong_count() > 0);
        known.parts.push(Arc::downgrade(&part.0));
    }

    /// One for a part of this.
    pub fn part(&self) -> Self {
        let part = Self::default();
        self.follow(&part);
        part
    }

    /// One for the way of a station, which is a part of what someone else may wait for.
    pub fn of(station: &Arc<Station>, above: Option<&Self>) -> Self {
        let part = Self(Arc::new(Mutex::new(Known {
            whose: Some(Arc::clone(station)),
            ..Known::default()
        })));
        if let Some(above) = above {
            above.follow(&part);
        }
        part
    }

    /// Notes that a part of it failed, if that is for something that cannot be done yet.
    pub fn note(&self, why: &Failure) {
        if why.is_undone() {
            lock(&self.0).undone.get_or_insert_with(|| why.clone());
        }
    }

    /// Why there is nothing when the time is over. Whoever is nearest to the one who asks is the one that lacks something.
    pub fn late(&self) -> Failure {
        let mut seen = HashSet::new();
        let mut all = vec![(Arc::clone(&self.0), None)];
        while let Some((next, whose)) = all.pop() {
            if !seen.insert(Arc::as_ptr(&next)) {
                continue;
            }
            let known = lock(&next);
            let whose: Option<Arc<Station>> = whose.or_else(|| known.whose.clone());
            if let Some(undone) = &known.undone {
                let undone = undone.clone();
                return match &whose {
                    Some(station) => undone.of_nobody().of_station(station),
                    None => undone,
                };
            }
            let parts = known.parts.iter().filter_map(Weak::upgrade);
            all.extend(parts.map(|part| (part, whose.clone())));
        }
        "context deadline exceeded".into()
    }

    /// Waits until it is there, but no longer than `end`. Whoever waits holds it, as what it knows is gone with it. Each that held
    /// it once more would make the whole larger by that.
    pub async fn until<T>(
        &self,
        end: Instant,
        mut what: Pin<&mut impl Future<Output = Result<T, Failure>>>,
    ) -> Result<T, Failure> {
        match timeout_at(end, what.as_mut()).await {
            Ok(done) => done,
            Err(_) => Err(self.late()),
        }
    }

    /// The same, but for no longer than so long.
    pub async fn within<T>(
        &self,
        patience: Duration,
        what: Pin<&mut impl Future<Output = Result<T, Failure>>>,
    ) -> Result<T, Failure> {
        self.until(Instant::now() + patience, what).await
    }
}

#[cfg(test)]
mod tests {
    use std::future::pending;
    use std::io::ErrorKind;
    use std::pin::pin;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{Cause, Doubt, Failure};
    use crate::config::{Outbound, Proxy, ProxyKind, ProxyOptions};
    use crate::stations::Station;

    fn station(name: &str) -> Arc<Station> {
        let proxy = Proxy {
            name: name.to_owned(),
            kind: ProxyKind::Direct,
            options: ProxyOptions::None,
            smux: None,
        };
        Station::new(Arc::new(Outbound::Proxy(proxy)))
    }

    const SOON: Duration = Duration::from_millis(5);

    async fn never() -> Result<(), Failure> {
        pending().await
    }

    /// Why nothing came, and who lacks something.
    async fn end(doubt: &Doubt) -> (String, bool, Option<String>) {
        let why = doubt.within(SOON, pin!(never())).await.unwrap_err();
        let lacks = why.lacks().map(|one| one.name().to_owned());
        (why.why.clone(), why.is_undone(), lacks)
    }

    #[test]
    fn of_two_failures_one_that_says_nothing_about_the_way_counts() {
        let (down, other) = (Failure::from("down"), Failure::from("other"));
        let (undone, later) = (Failure::undone("undone"), Failure::undone("later"));
        for (first, second, counts) in [
            (&down, &other, "down"),
            (&down, &undone, "undone"),
            (&undone, &down, "undone"),
            (&undone, &later, "undone"),
        ] {
            let both = first.clone().or(second.clone());
            assert_eq!(both.why, counts);
            assert_eq!(both.is_undone(), counts == "undone");
        }
    }

    #[test]
    fn a_failure_is_what_its_kind_says_and_not_its_words() {
        let of = |kind| Failure::of_kind(kind, "connection refused, not supported yet".to_owned());
        assert!(of(ErrorKind::Unsupported).is_undone() && of(ErrorKind::Unsupported).is_final);
        let refused = of(ErrorKind::ConnectionRefused);
        assert!(matches!(refused.cause, Cause::Refused) && !refused.is_final);
        let other = of(ErrorKind::TimedOut);
        assert!(matches!(other.cause, Cause::Down) && !other.is_final);
    }

    /// One of several addresses that refuses is enough, as in the reference.
    #[tokio::test]
    async fn sockets_tell_whether_nobody_is_there() {
        let any = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = any.local_addr().unwrap().port();
        drop(any);
        let setup = crate::socket::Setup::default();
        let near = ["127.0.0.1".parse().unwrap()];
        let why = setup.dial(&near, port).await.err().unwrap();
        assert!(matches!(why.of_dialing().cause, Cause::Refused));
        let why = Failure::from("dial tcp 192.0.2.1:1: connect: no route to host");
        assert!(matches!(why.of_dialing().cause, Cause::Down));
    }

    #[tokio::test]
    async fn who_runs_out_of_time_knows_what_was_lacking_so_far() {
        const LATE: &str = "context deadline exceeded";
        let doubt = Doubt::default();
        let silent = (LATE.to_owned(), false, None);
        assert_eq!(end(&doubt).await, silent);
        // That something does not work tells nothing of the rest.
        doubt.note(&"down".into());
        assert_eq!(end(&doubt).await, silent);

        let known = |who: Option<&str>| ("quic".to_owned(), true, who.map(str::to_owned));
        let part = doubt.part().part();
        assert_eq!(end(&doubt).await, silent, "nobody waits for it");
        let between = doubt.part();
        between.follow(&part);
        part.note(&Failure::undone("quic"));
        assert_eq!(end(&doubt).await, known(None));
        // Whoever is on the way of another one is not the one that lacks something to who asked for that.
        let (near, far) = (station("near"), station("far"));
        let of_near = Doubt::of(&near, Some(&doubt));
        let of_far = Doubt::of(&far, Some(&of_near));
        drop((part, between));
        assert_eq!(end(&doubt).await, silent, "nobody waits for it any more");
        of_far.note(&Failure::undone("quic"));
        assert_eq!(end(&doubt).await, known(Some("near")));
        assert_eq!(end(&of_near).await, known(Some("near")));
        assert_eq!(end(&of_far).await, known(Some("far")));
        // Several may wait for the same, and for each other.
        of_far.follow(&doubt);
        let other = Doubt::default();
        other.follow(&of_far);
        assert_eq!(end(&other).await, known(Some("far")));
        let empty = Doubt::default();
        empty.follow(&empty);
        assert_eq!(end(&empty).await, silent);
    }

    /// Others may hold on to a way that is part of many, each time for a moment.
    #[test]
    fn what_is_over_takes_no_room() {
        let doubt = Doubt::default();
        for _ in 0..1000 {
            drop(doubt.part());
        }
        assert!(super::lock(&doubt.0).parts.len() <= 1);
    }

    #[tokio::test]
    async fn what_comes_in_time_is_there() {
        let doubt = Doubt::default();
        doubt.note(&Failure::undone("quic"));
        let came = doubt
            .within(SOON, pin!(async { Ok::<_, Failure>(1) }))
            .await;
        assert_eq!(came.ok(), Some(1));
        let failed = async { Err::<(), _>("down".into()) };
        let failed = doubt.within(SOON, pin!(failed)).await.unwrap_err();
        assert_eq!(failed.why, "down");
    }
}

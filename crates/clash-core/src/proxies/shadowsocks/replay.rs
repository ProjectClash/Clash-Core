//! Which packets came already, and by which sessions of the server.

/// How many numbers behind the newest one are still taken.
const REACH: u64 = 127 * 64;
/// One word more than that, so that a word can be emptied before it is used again.
const WORDS: usize = 128;

/// The numbers of the packets of one session that came lately.
#[derive(Clone, Debug)]
pub struct Window {
    newest: u64,
    /// One bit for each number, in a ring.
    seen: [u64; WORDS],
}

impl Default for Window {
    fn default() -> Self {
        Self {
            newest: 0,
            seen: [0; WORDS],
        }
    }
}

/// The word and the bit of a number.
fn place(number: u64) -> (usize, u64) {
    ((number / 64 % WORDS as u64) as usize, 1 << (number % 64))
}

impl Window {
    /// Whether a number did not come yet. One that is too old counts as known.
    pub fn is_new(&self, number: u64) -> bool {
        if number > self.newest {
            return true;
        }
        let (word, bit) = place(number);
        self.newest - number <= REACH && self.seen[word] & bit == 0
    }

    /// Notes a number that is new.
    pub fn note(&mut self, number: u64) {
        if number > self.newest {
            let (before, now) = (self.newest / 64, number / 64);
            // Those in between were never seen in this round of the ring.
            for word in (before + 1..=now).rev().take(WORDS) {
                self.seen[(word % WORDS as u64) as usize] = 0;
            }
            self.newest = number;
        }
        let (word, bit) = place(number);
        self.seen[word] |= bit;
    }
}

/// How many seconds nothing may have come from the session before the one in use when it is given up for a third one. Clocks may
/// be 30 apart, and a packet may be 30 old: one second more, and nothing that came with it can come again. mihomo is content
/// with 60.
const STAY: u64 = 60;

/// Why a packet is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Again,
    TooManySessions,
}

impl Refused {
    /// The words of mihomo for it.
    pub fn words(self) -> &'static str {
        match self {
            Self::Again => "packet id not unique",
            Self::TooManySessions => "server session changed more than once during the last minute",
        }
    }
}

#[derive(Debug)]
struct Session<K> {
    id: u64,
    key: K,
    window: Window,
}

/// The sessions of the server: the one in use and the one before it, for which there is no memory until something comes. `K` is
/// what its packets are opened with.
#[derive(Debug)]
pub struct Sessions<K> {
    now: Option<Box<Session<K>>>,
    before: Option<Box<Session<K>>>,
    /// When the one before was heard of last, in seconds since 1970.
    heard: Option<u64>,
}

impl<K> Default for Sessions<K> {
    fn default() -> Self {
        Self {
            now: None,
            before: None,
            heard: None,
        }
    }
}

impl<K> Sessions<K> {
    /// The key of a session that is known, unless this packet came already. `None` is for a session that is new.
    /// To be asked before a packet is opened, so that one that comes again costs nothing.
    pub fn key(&self, id: u64, number: u64) -> Result<Option<&K>, Refused> {
        let known = [&self.now, &self.before].into_iter().flatten();
        match known.into_iter().find(|session| session.id == id) {
            Some(session) if !session.window.is_new(number) => Err(Refused::Again),
            session => Ok(session.map(|session| &session.key)),
        }
    }

    /// Notes a packet that was opened and is of the right time. `key` is that of a session that is new.
    pub fn note(&mut self, id: u64, number: u64, now: u64, key: Option<K>) -> Result<(), Refused> {
        if let Some(session) = self.now.as_mut().filter(|session| session.id == id) {
            session.window.note(number);
            return Ok(());
        }
        if let Some(session) = self.before.as_mut().filter(|session| session.id == id) {
            session.window.note(number);
            self.heard = Some(now);
            return Ok(());
        }
        let Some(key) = key else { return Ok(()) };
        if self.now.is_some() {
            if self.heard.is_some_and(|heard| now.abs_diff(heard) <= STAY) {
                return Err(Refused::TooManySessions);
            }
            self.before = self.now.take();
            self.heard = Some(now);
        }
        let mut window = Window::default();
        window.note(number);
        self.now = Some(Box::new(Session { id, key, window }));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{REACH, Refused, Sessions, Window};

    #[test]
    fn a_number_is_taken_once() {
        let mut window = Window::default();
        for number in [0, 1, 5, 3, 64, 63, 4000, 8128, 8127, u64::MAX] {
            assert!(window.is_new(number), "{number}");
            window.note(number);
            assert!(!window.is_new(number), "{number}");
        }
    }

    #[test]
    fn it_reaches_as_far_back_as_in_mihomo() {
        let mut window = Window::default();
        window.note(REACH + 100);
        assert!(window.is_new(100));
        assert!(!window.is_new(99));
    }

    #[test]
    fn it_agrees_with_a_list_of_all_that_came() {
        // Steps of every size, made up by a generator that always gives the same ones.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut random = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for spread in [8, 300, 9_000, 40_000] {
            let (mut window, mut came, mut newest) = (Window::default(), HashSet::new(), 0_u64);
            for _ in 0..60_000 {
                let number = (newest + random() % spread).saturating_sub(spread * 3 / 4);
                let is_new = number > newest || newest - number <= REACH && !came.contains(&number);
                assert_eq!(window.is_new(number), is_new, "{number} after {newest}");
                if is_new {
                    window.note(number);
                    came.insert(number);
                    newest = newest.max(number);
                }
            }
        }
    }

    #[test]
    fn a_session_keeps_its_key_and_its_numbers() {
        let mut sessions = Sessions::default();
        assert_eq!(sessions.key(7, 0), Ok(None));
        sessions.note(7, 0, 1000, Some("seven")).unwrap();
        assert_eq!(sessions.key(7, 0), Err(Refused::Again));
        assert_eq!(sessions.key(7, 1), Ok(Some(&"seven")));
        // The old one still counts after a new one began.
        sessions.note(8, 0, 1001, Some("eight")).unwrap();
        assert_eq!(sessions.key(7, 0), Err(Refused::Again));
        assert_eq!(sessions.key(7, 1), Ok(Some(&"seven")));
        assert_eq!(sessions.key(8, 0), Err(Refused::Again));
        assert_eq!(sessions.key(8, 1), Ok(Some(&"eight")));
    }

    #[test]
    fn a_session_of_number_zero_is_one_like_others() {
        let mut sessions = Sessions::default();
        assert_eq!(sessions.key(0, 0), Ok(None));
        sessions.note(0, 0, 1, Some(())).unwrap();
        assert_eq!(sessions.key(0, 0), Err(Refused::Again));
    }

    #[test]
    fn a_server_may_not_change_its_session_all_the_time() {
        let mut sessions = Sessions::default();
        sessions.note(1, 0, 1000, Some(())).unwrap();
        sessions.note(2, 0, 1000, Some(())).unwrap();
        let refused = Err(Refused::TooManySessions);
        assert_eq!(sessions.note(3, 0, 1060, Some(())), refused);
        // What was refused leaves nothing behind.
        assert_eq!(sessions.key(3, 0), Ok(None));
        assert_eq!(sessions.key(1, 0), Err(Refused::Again));
        // Whoever still hears of the old session has to wait longer.
        sessions.note(1, 1, 1050, Some(())).unwrap();
        assert_eq!(sessions.note(3, 0, 1110, Some(())), refused);
        sessions.note(3, 0, 1111, Some(())).unwrap();
        assert_eq!(sessions.key(1, 0), Ok(None));
    }

    #[test]
    fn a_clock_that_is_set_back_keeps_nobody_out() {
        let mut sessions = Sessions::default();
        sessions.note(1, 0, 1_000_000, Some(())).unwrap();
        sessions.note(2, 0, 1_000_000, Some(())).unwrap();
        let refused = Err(Refused::TooManySessions);
        assert_eq!(sessions.note(3, 0, 999_950, Some(())), refused);
        sessions.note(3, 0, 1000, Some(())).unwrap();
    }

    /// Else the packets of one that was given up could come again before they are too old.
    #[test]
    fn the_minute_begins_again_with_each_change() {
        let mut sessions = Sessions::default();
        sessions.note(1, 0, 1000, Some(())).unwrap();
        sessions.note(2, 0, 1000, Some(())).unwrap();
        sessions.note(3, 0, 1061, Some(())).unwrap();
        let refused = Err(Refused::TooManySessions);
        for now in [1062, 1070, 1121] {
            assert_eq!(sessions.note(4, 0, now, Some(())), refused);
        }
        sessions.note(4, 0, 1122, Some(())).unwrap();
    }
}

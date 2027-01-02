//! A large set of domain patterns in little memory, laid out as mihomo's binary rule sets store it.
//!
//! The patterns are written back to front and put into a tree, one byte an edge. Its nodes are numbered level by
//! level, and two bits per node are all that is kept of its shape: in `shape`, each node has a 0 for every edge to a
//! child and then a 1. Counting zeros and ones leads from a node to its children.

use std::cmp::Ordering;
use std::collections::HashMap;

use crate::rules::text;

/// Stands at the end of a pattern for any number of labels.
const REST: u8 = b'+';
/// Stands for one label.
const LABEL: u8 = b'*';

/// Stands behind a key. No letter holds this byte, and none the next.
const END: u8 = 0xff;
/// Stands behind a key that means the name two bytes before its end as well: `+.example.com` is `example.com`, too.
const ALSO: u8 = 0xfe;
/// How many bytes of keys stand in one piece of memory.
const PIECE: usize = 1 << 14;
/// How many levels of the tree are written at a time. Hardly a name is longer, and those that are go on in the next turn.
const LEVELS: usize = 256;
/// How many bytes may be read in vain for each key of a group, to find what all share, before the group is taken apart by
/// how much each shares with one of them.
const SPARE: usize = 16;
/// How many turns in a row may leave most of a group together before it is taken apart in the same way. That costs about as
/// much as one more turn, so it has to wait until it is likely to save some.
const TURNS: usize = 3;
/// How many keys are fetched from memory at a time.
const AHEAD: usize = 32;

/// Checks a pattern and splits it into labels, or says in mihomo's words what is wrong with it.
pub fn split(pattern: &str) -> Result<Vec<String>, String> {
    Ok(lower(pattern)?.split('.').map(str::to_owned).collect())
}

/// Checks a pattern and gives it in lower case, or says what is wrong with it.
fn lower(pattern: &str) -> Result<String, String> {
    let wrong = |why: &str| Err(format!("invalid domain {}: {why}", text::quote(pattern)));
    if pattern.is_empty() {
        return wrong("domain is empty");
    }
    if pattern.ends_with('.') {
        return wrong("trailing dot is not allowed");
    }
    if pattern.starts_with(char::is_whitespace) {
        return wrong("leading whitespace is not allowed");
    }
    if pattern.ends_with(char::is_whitespace) {
        return wrong("trailing whitespace is not allowed");
    }
    let lower = text::lower(pattern);
    let labels = || lower.split('.');
    if let Some(at) = labels().skip(1).position(str::is_empty) {
        return wrong(&format!("label {} is empty", at + 2));
    }
    for (at, label) in labels().enumerate() {
        let whole = |c| format!("\"{c}\" wildcard must occupy the entire label {}", at + 1);
        if label.contains('+') {
            if label != "+" {
                return wrong(&whole('+'));
            }
            if at != 0 {
                return wrong("\"+\" wildcard is only allowed in the first label");
            }
            if lower == "+" {
                return wrong("\"+\" wildcard must be followed by another label");
            }
        }
        if label.contains('*') && label != "*" {
            return wrong(&whole('*'));
        }
    }
    Ok(lower)
}

/// Patterns of domains, each with something that belongs to it.
///
/// Of all that match a name, one written in full goes before `*`, which stands for one label, and that before a leading
/// `+` or dot, which stand for any number of them. The label at the end is compared first.
#[derive(Clone, Debug)]
pub struct Tree<T> {
    value: Option<T>,
    below: HashMap<Box<str>, Self>,
}

impl<T> Default for Tree<T> {
    fn default() -> Self {
        Self {
            value: None,
            below: HashMap::new(),
        }
    }
}

impl<T: Clone> Tree<T> {
    /// What stands for all patterns, in no order.
    pub fn values(&self) -> Vec<&T> {
        let below = self.below.values().flat_map(Self::values);
        self.value.iter().chain(below).collect()
    }

    /// Adds a pattern, in the place of one that is the same.
    pub fn insert(&mut self, pattern: &str, value: T) -> Result<(), String> {
        let mut labels = split(pattern)?;
        if labels[0] == "+" {
            self.put(&labels[1..], value.clone());
            labels[0].clear();
        }
        self.put(&labels, value);
        Ok(())
    }

    fn put(&mut self, labels: &[String], value: T) {
        let mut node = self;
        for label in labels.iter().rev() {
            node = node.below.entry(label.as_str().into()).or_default();
        }
        node.value = Some(value);
    }

    /// What belongs to the pattern that matches a name.
    pub fn find(&self, name: &str) -> Option<&T> {
        let labels = split(name).ok()?;
        if labels[0].is_empty() {
            return None;
        }
        self.find_below(&labels)
    }

    fn find_below(&self, labels: &[String]) -> Option<&T> {
        let Some((last, rest)) = labels.split_last() else {
            return self.value.as_ref();
        };
        let through = |label: &str| self.below.get(label)?.find_below(rest);
        // An empty label stands for the rest of the name, however long.
        (through(last).or_else(|| through("*")))
            .or_else(|| self.below.get("").and_then(|node| node.value.as_ref()))
    }
}

/// Collects patterns for a [`DomainSet`]: `example.com`, `*.example.com`, `.example.com` and `+.example.com`.
#[derive(Default)]
pub struct Builder {
    keys: Keys,
    count: usize,
}

impl Builder {
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn insert(&mut self, pattern: &str) -> Result<(), String> {
        let pattern = lower(pattern)?;
        let (name, end) = match pattern.split_once('.') {
            Some(("+", name)) => (name, &[b'.', REST, ALSO][..]),
            Some(("", name)) => (name, &[b'.', REST, END][..]),
            _ => (&*pattern, &[END][..]),
        };
        self.keys.write(&backwards(name));
        self.keys.write(end);
        self.count += 1;
        Ok(())
    }

    pub fn build(self) -> DomainSet {
        let bits = usize::BITS - self.keys.len().leading_zeros();
        self.build_with(Entry { bits })
    }

    /// Sorts the keys, which says how much each shares with the one before it, and writes down what is new in each.
    fn build_with(self, entry: Entry) -> DomainSet {
        if self.is_empty() {
            return DomainSet::default();
        }
        let mut entries = vec![0; self.count];
        let mut sorter = Sorter {
            keys: &self.keys,
            entry,
            edges: 0,
            steps: [0; LEVELS + 1],
        };
        sorter.sort(&mut entries);
        let Sorter { edges, steps, .. } = sorter;
        let (leaves, shape, edges) = self.keys.tree(entries, entry, edges, steps);
        drop(self);
        DomainSet::new(leaves, shape, edges)
    }
}

/// By how much each level has more edges than the one above it, wrapping around where it has fewer. The last one stands for
/// all below, and is not used.
type Steps = [usize; LEVELS + 1];

/// What is known of a key, in one number. Its low bits say where the key stands. While keys are sorted, the bytes that
/// come next in it stand above, and the numbers are in the order of the keys. After that it is how many bytes the key
/// shares with the one before it, and whether that may be more.
#[derive(Clone, Copy)]
struct Entry {
    /// How many bits say where a key stands.
    bits: u32,
}

impl Entry {
    /// How many whole bytes of a key have room above its place.
    fn bytes(self) -> u32 {
        (u64::BITS - self.bits) / 8
    }

    /// All bits above the place. Those that are left hold the beginning of one more byte.
    fn mask(self) -> u64 {
        u64::MAX << self.bits
    }

    fn place(self, entry: u64) -> usize {
        (entry & ((1 << self.bits) - 1)) as usize
    }

    /// The most that can be said of how much is shared. It stands for all that is more, too.
    fn most(self) -> usize {
        (u64::MAX >> (self.bits + 1)) as usize
    }

    fn with(self, place: usize, shared: usize, is_open: bool) -> u64 {
        let shared = shared.min(self.most()) as u64;
        (shared << 1 | u64::from(is_open)) << self.bits | place as u64
    }

    fn shared(self, entry: u64) -> usize {
        (entry >> self.bits >> 1) as usize
    }

    /// Whether this key and the one before it have yet to be told apart.
    fn is_open(self, entry: u64) -> bool {
        entry >> self.bits & 1 == 1
    }
}

/// The patterns back to front, one behind the other. All pieces but the last are full, so that what is there need not
/// move, and take twice its room, when more comes.
#[derive(Default)]
struct Keys {
    pieces: Vec<Vec<u8>>,
}

impl Keys {
    fn len(&self) -> usize {
        let last = self.pieces.last().map_or(0, Vec::len);
        self.pieces.len().saturating_sub(1) * PIECE + last
    }

    fn write(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            let piece = match self.pieces.last_mut() {
                Some(piece) if piece.len() < PIECE => piece,
                _ => self.pieces.push_mut(Vec::with_capacity(PIECE)),
            };
            let (now, later) = bytes.split_at(bytes.len().min(PIECE - piece.len()));
            piece.extend_from_slice(now);
            bytes = later;
        }
    }

    /// What stands at a place and behind it in the same piece.
    #[inline(always)]
    fn rest(&self, at: usize) -> &[u8] {
        &self.pieces[at / PIECE][at % PIECE..]
    }

    /// The bytes at a place and behind it. Behind the last key there is nothing but ends.
    #[inline(always)]
    fn bytes<const N: usize>(&self, at: usize) -> [u8; N] {
        looked(N);
        match self.rest(at).first_chunk() {
            Some(bytes) => *bytes,
            None => self.bytes_of_two(at),
        }
    }

    /// The same where a piece ends in between.
    #[cold]
    fn bytes_of_two<const N: usize>(&self, at: usize) -> [u8; N] {
        let next = self.pieces.get(at / PIECE + 1).into_iter().flatten();
        let mut bytes = [END; N];
        for (byte, from) in bytes.iter_mut().zip(self.rest(at).iter().chain(next)) {
            *byte = *from;
        }
        bytes
    }

    /// Sixteen bytes, the first one lowest.
    #[inline(always)]
    fn sixteen(&self, at: usize) -> u128 {
        u128::from_le_bytes(self.bytes(at))
    }

    /// The bytes of a key from a place on, the first one highest, and nothing but ones behind its end.
    #[inline(always)]
    fn head(&self, at: usize) -> u64 {
        let bytes = u64::from_le_bytes(self.bytes(at));
        let end = ends(bytes);
        // All bits up to the lowest one in `end`, or all there are.
        (bytes | !(end ^ end.wrapping_sub(1))).swap_bytes()
    }

    /// How many bytes two keys share from these places on, if that is less than `most`.
    #[inline(always)]
    fn shared(&self, a: usize, b: usize, most: usize) -> usize {
        let mut shared = 0;
        while shared < most {
            let (one, other) = (self.sixteen(a + shared), self.sixteen(b + shared));
            let stop = (one ^ other) | ends_of_sixteen(one);
            if stop != 0 {
                shared += stop.trailing_zeros() as usize / 8;
                break;
            }
            shared += 16;
            // Where that much is the same, much more may be.
            if shared < most {
                shared += self.shared_chunks(a + shared, b + shared, most - shared);
            }
        }
        shared.min(most)
    }

    /// The same in whole steps of 32 bytes, as far as these lie in one piece.
    #[inline(always)]
    fn shared_chunks(&self, a: usize, b: usize, most: usize) -> usize {
        let (one, other) = (self.rest(a).as_chunks::<32>().0, self.rest(b).as_chunks().0);
        let same = |(one, other): &(&[u8; 32], &[u8; 32])| {
            looked(64);
            let differs = one.iter().zip(*other).fold(0, |differs, (one, other)| {
                differs | (one ^ other) | u8::from(*one >= ALSO)
            });
            differs == 0
        };
        let steps = one.iter().zip(other).take(most / 32);
        32 * steps.take_while(same).count()
    }

    /// How many bytes come before the end of a key, if that is less than `most`.
    #[inline(always)]
    fn end(&self, at: usize, most: usize) -> usize {
        let mut len = 0;
        while len < most {
            let new = ends_of_sixteen(self.sixteen(at + len)).trailing_zeros() as usize / 8;
            len += new;
            if new < 16 {
                break;
            }
            // Where that much has no end, there may be none for much longer.
            if len < most {
                let bytes = self.rest(at + len).as_chunks::<32>().0;
                let has_none = |bytes: &&[u8; 32]| {
                    looked(32);
                    bytes.iter().fold(0, |most, byte| most.max(*byte)) < ALSO
                };
                let steps = bytes.iter().take((most - len) / 32);
                len += 32 * steps.take_while(has_none).count();
            }
        }
        len.min(most)
    }

    /// Writes down the tree: its leaves, its shape and its edges. The keys are gone through in order, and each byte that is
    /// new in one goes to the end of its level.
    fn tree(
        &self,
        mut entries: Vec<u64>,
        entry: Entry,
        edges: usize,
        mut steps: Steps,
    ) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
        let mut edges = vec![0; edges];
        // One bit for each node, and one more for each edge. The last node comes last.
        let mut leaves = vec![0; edges.len() / 64 + 1];
        let mut shape = vec![0; edges.len() / 32 + 1];
        set(&mut shape, 2 * edges.len());
        // Where the next edge of each level goes. The one before it leads to the node with that number.
        let (mut next, mut begin) = ([0; LEVELS + 1], 0);
        while !entries.is_empty() {
            next[0] = begin;
            let mut width = 0_usize;
            for level in 0..LEVELS {
                width = width.wrapping_add(steps[level]);
                next[level + 1] = next[level] + width;
            }
            begin = next[LEVELS];
            steps = [0; LEVELS + 1];
            let (mut kept, mut last) = (0, 0);
            let mut ahead = [0; AHEAD];
            for at in 0..entries.len() {
                if at % AHEAD == 0 {
                    // Each is somewhere else in memory. Asked for at once, they come at the same time.
                    for (bytes, next) in ahead.iter_mut().zip(&entries[at..]) {
                        let new = entry.shared(*next).min(LEVELS);
                        *bytes = self.sixteen(entry.place(*next) + new);
                    }
                }
                let (place, mut shared) = (entry.place(entries[at]), entry.shared(entries[at]));
                let mut bytes = ahead[at % AHEAD];
                if shared == entry.most() {
                    shared += self.shared(last + shared, place + shared, usize::MAX);
                    bytes = self.sixteen(place + shared.min(LEVELS));
                }
                last = place;
                let mut level = shared.min(LEVELS);
                let end = loop {
                    let new = ends_of_sixteen(bytes).trailing_zeros() as usize / 8;
                    let new = new.min(LEVELS - level);
                    let next = &mut next[level..=level + new];
                    let mut edge = next[0];
                    for at in 0..new {
                        edges[edge] = bytes as u8;
                        bytes >>= 8;
                        next[at] = edge + 1;
                        // A new node begins, so the one before it has all its edges.
                        let below = next[at + 1];
                        set(&mut shape, below + edge);
                        edge = below;
                    }
                    level += new;
                    if new < 16 {
                        break bytes as u8;
                    }
                    bytes = self.sixteen(place + level);
                };
                if end >= ALSO {
                    set(&mut leaves, next[level - 1]);
                    if end == ALSO && level > 2 {
                        set(&mut leaves, next[level - 3]);
                    }
                    continue;
                }
                // It goes on below these levels.
                if shared <= LEVELS {
                    next[LEVELS] += 1;
                }
                let (shared, more) = (
                    shared.saturating_sub(LEVELS),
                    self.end(place + LEVELS, LEVELS),
                );
                steps[shared.min(LEVELS)] = steps[shared.min(LEVELS)].wrapping_add(1);
                steps[more] = steps[more].wrapping_sub(1);
                if more <= 2 && self.rest(place + LEVELS + more)[0] == ALSO {
                    set(&mut leaves, next[LEVELS + more - 3]);
                }
                entries[kept] = entry.with(place + LEVELS, shared, false);
                kept += 1;
            }
            entries.truncate(kept);
        }
        (leaves, shape, edges)
    }
}

/// Puts keys in order and counts the edges of their tree on the way.
struct Sorter<'a> {
    keys: &'a Keys,
    entry: Entry,
    edges: usize,
    steps: Steps,
}

impl Sorter<'_> {
    /// A key with so many bytes has an edge for each.
    fn add(&mut self, len: usize) {
        self.edges += len;
        let level = &mut self.steps[len.min(LEVELS)];
        *level = level.wrapping_sub(1);
    }

    /// What a key shares with the one before it has its edges already.
    fn share(&mut self, shared: usize) {
        self.edges -= shared;
        let level = &mut self.steps[shared.min(LEVELS)];
        *level = level.wrapping_add(1);
    }

    /// Finds all keys and sorts them.
    fn sort(&mut self, entries: &mut [u64]) {
        let (keys, entry) = (self.keys, self.entry);
        self.steps[0] = 1;
        let (mut common, mut stale) = (0, 0);
        let mut place = 0;
        for (at, slot) in entries.iter_mut().enumerate() {
            let mut shared = 0;
            if at > 0 {
                shared = keys.shared(0, place, common);
                if shared < common {
                    (common, stale) = (shared, at);
                }
            }
            // What is the same as in the first key need not be read again to find the end.
            let len = shared + keys.end(place + shared, usize::MAX);
            if at == 0 {
                common = len;
            }
            *slot = keys.head(place + common) & entry.mask() | place as u64;
            self.add(len);
            place += len + 1;
        }
        self.split(entries, stale, common, 0);
        // The groups that the next one came out of: where each ends, half of how many it had, and how often in a row most of
        // it came back. Each is less than half of the one below it, so there is room for all.
        let mut groups = [(usize::MAX, usize::MAX, 0); usize::BITS as usize + 1];
        let (mut start, mut top) = (0, 0);
        while start < entries.len() {
            let others = entries[start + 1..].iter();
            let open = others.take_while(|other| entry.is_open(**other)).count();
            if open == 0 {
                start += 1;
                continue;
            }
            while groups[top].0 <= start {
                top -= 1;
            }
            let (_, half, mut turns) = groups[top];
            if open >= half {
                turns += 1;
            } else {
                (top, turns) = (top + 1, 0);
            }
            // It is left behind in small steps.
            let is_slow = turns == TURNS;
            groups[top] = (
                start + open + 1,
                open.div_ceil(2),
                if is_slow { 0 } else { turns },
            );
            let run = &mut entries[start..=start + open];
            let (before, depth) = (entry.shared(run[0]), entry.shared(run[1]));
            // At the most that can be said they would be back with no more known of them, so there all is compared.
            let is_known = depth < entry.most();
            if is_slow && is_known {
                let pivot = entry.place(run[open / 2]);
                self.part(run, pivot, (0, 0), depth, before);
                continue;
            }
            let last = entry.place(run[open]);
            let (mut common, mut stale, mut vain) = (usize::MAX, 0, 0);
            let mut slots = run[..open].iter_mut().enumerate();
            let uneven = slots.position(|(at, slot)| {
                let place = entry.place(*slot);
                let shared = keys.shared(last + depth, place + depth, common);
                if shared < common {
                    // All before this one were read further than they need be.
                    vain += at * (common - shared);
                    (common, stale) = (shared, at);
                }
                let head = keys.head(place + depth + common);
                *slot = head & entry.mask() | place as u64;
                vain > SPARE * open && is_known
            });
            if let Some(at) = uneven {
                self.part(run, last, (at + 1, common), depth, before);
            } else {
                run[open] = keys.head(last + depth + common) & entry.mask() | last as u64;
                self.split(run, stale, depth + common, before);
            }
        }
    }

    /// Sorts keys by what comes next in them behind `depth` bytes, which all share, and says what each shares with the one
    /// before it. The first one shares `before` bytes with whatever that is.
    #[inline(always)]
    fn split(&mut self, run: &mut [u64], stale: usize, depth: usize, before: usize) {
        let entry = self.entry;
        // These were looked at when more seemed to be the same in all of them.
        for slot in &mut run[..stale] {
            let place = entry.place(*slot);
            *slot = self.keys.head(place + depth) & entry.mask() | place as u64;
        }
        run.sort_unstable();
        let mut last = run[0];
        run[0] = entry.with(entry.place(last), before, false);
        for slot in &mut run[1..] {
            let this = *slot;
            let differs = (this ^ last) & entry.mask();
            let same = match differs {
                // Nothing comes behind the end.
                0 => ends(this.swap_bytes()).trailing_zeros() / 8,
                _ => differs.leading_zeros() / 8,
            };
            let is_open = differs == 0 && same >= entry.bytes();
            let shared = depth + same.min(entry.bytes()) as usize;
            *slot = entry.with(entry.place(this), shared, is_open);
            if !is_open {
                self.share(shared);
            }
            last = this;
        }
    }

    /// Takes apart keys that go on from each other for very different lengths. Each is compared with one of them, the
    /// pivot, as far as the two are the same, and no byte of that is read again. Of those that come before the pivot, the
    /// ones that share more with it come later, and of those behind it earlier. So how much each shares with it puts them
    /// in order, but for those that leave it at the same place, which are then split by what comes there.
    ///
    /// The first `known.0` keys share at least `known.1` more bytes with the pivot than the `depth` that all do.
    #[cold]
    #[inline(never)]
    fn part(
        &mut self,
        run: &mut [u64],
        pivot: usize,
        known: (usize, usize),
        depth: usize,
        mut before: usize,
    ) {
        parted(run.len());
        let (keys, entry) = (self.keys, self.entry);
        // Small for what comes before the pivot, large for what comes behind, and in the middle for what is the same.
        let (same, all) = (entry.most(), u64::MAX >> entry.bits);
        // How much those share that are the same as the pivot, which is not told where they go on for too long.
        let mut end = same;
        for (at, slot) in run.iter_mut().enumerate() {
            let place = entry.place(*slot);
            let mut rank = same as u64;
            if place != pivot {
                let (this, other) = (place + depth, pivot + depth);
                let from = if at < known.0 { known.1.min(same) } else { 0 };
                let shared = from + keys.shared(other + from, this + from, same - from);
                if shared < same {
                    let [this] = keys.bytes(this + shared);
                    let [other] = keys.bytes(other + shared);
                    match this.cmp(&other) {
                        Ordering::Less => rank = shared as u64,
                        Ordering::Equal => end = shared,
                        Ordering::Greater => rank = all - shared as u64,
                    }
                }
            }
            *slot = rank << entry.bits | place as u64;
        }
        run.sort_unstable();
        let mut start = 0;
        while start < run.len() {
            let rank = run[start] >> entry.bits;
            let others = run[start..].iter();
            let len = others
                .take_while(|slot| *slot >> entry.bits == rank)
                .count();
            let group = &mut run[start..start + len];
            let shared = depth + rank.min(all - rank) as usize;
            if start > 0 {
                before = before.min(shared);
                self.share(before);
            }
            if len == 1 || rank == same as u64 {
                let is_open = end == same;
                group[0] = entry.with(entry.place(group[0]), before, false);
                for slot in &mut group[1..] {
                    *slot = entry.with(entry.place(*slot), depth + end, is_open);
                    if !is_open {
                        self.share(depth + end);
                    }
                }
            } else {
                self.split(group, len, shared, before);
            }
            before = shared;
            start += len;
        }
    }
}

/// Marks the ends of keys among eight bytes. The lowest mark is right; those above it may be wrong.
fn ends(bytes: u64) -> u64 {
    const LOW: u64 = u64::MAX / 0xff;
    // Zero where there is an end.
    let other = !bytes & (0xfe * LOW);
    other.wrapping_sub(LOW) & !other & (0x80 * LOW)
}

fn ends_of_sixteen(bytes: u128) -> u128 {
    u128::from(ends((bytes >> 64) as u64)) << 64 | u128::from(ends(bytes as u64))
}

fn set(bits: &mut [u64], at: usize) {
    bits[at / 64] |= 1 << (at % 64);
}

/// Turns a text around letter by letter, as mihomo does, so that the bytes of one letter keep their order.
fn backwards(text: &str) -> Vec<u8> {
    text.chars().rev().collect::<String>().into_bytes()
}

/// See the module. A set without patterns has no nodes at all.
#[derive(Debug, Default)]
pub struct DomainSet {
    leaves: Vec<u64>,
    shape: Shape,
    edges: Vec<u8>,
}

impl DomainSet {
    /// Keeps the parts, and no room for more.
    fn new(mut leaves: Vec<u64>, mut shape: Vec<u64>, mut edges: Vec<u8>) -> Self {
        leaves.shrink_to_fit();
        shape.shrink_to_fit();
        edges.shrink_to_fit();
        Self {
            leaves,
            shape: Shape::new(shape),
            edges,
        }
    }

    /// Takes the parts as a file holds them, unless they do not make a tree.
    pub fn from_parts(leaves: Vec<u64>, shape: Vec<u64>, edges: Vec<u8>) -> Option<Self> {
        let nodes = edges.len() + 1;
        let (mut ones, mut zeros) = (0, 0);
        'words: for word in &shape {
            for at in 0..64 {
                if word >> at & 1 == 0 {
                    zeros += 1;
                    continue;
                }
                ones += 1;
                if ones == nodes {
                    break 'words;
                }
                // The next node has to be someone's child already, or a walk could go around in circles.
                if zeros < ones {
                    return None;
                }
            }
        }
        (ones == nodes && zeros == edges.len()).then(|| Self::new(leaves, shape, edges))
    }

    /// Tells whether a pattern matches `domain`, which has to be in lower case.
    pub fn contains(&self, domain: &str) -> bool {
        if self.shape.words.is_empty() || domain.is_empty() {
            return false;
        }
        if domain.is_ascii() {
            let domain = domain.as_bytes();
            self.walk(domain.len(), |at| domain[domain.len() - 1 - at])
        } else {
            let domain = backwards(domain);
            self.walk(domain.len(), |at| domain[at])
        }
    }

    fn walk(&self, len: usize, byte: impl Fn(usize) -> u8) -> bool {
        // Nodes to go on from, and how much of the domain leads there. Every node is reached one way only, so the
        // walk ends however many `*` there are.
        let mut open = Vec::new();
        let (mut node, mut at) = (0, 0);
        loop {
            'down: while at < len {
                let want = byte(at);
                // The bits of a node: a 0 for each edge, in the order of their bytes, and a 1 behind the last.
                let mut bit = match node {
                    0 => 0,
                    _ => self.shape.one(node - 1) + 1,
                };
                while self.shape.words[bit / 64] >> (bit % 64) & 1 == 0 {
                    // As many ones as nodes came before, so the rest are the zeros of the edges before this one.
                    let edge = self.edges[bit - node];
                    let child = bit - node + 1;
                    if edge == want && edge > REST {
                        node = child;
                        at += 1;
                        continue 'down;
                    }
                    if edge == REST {
                        return true;
                    }
                    if edge == LABEL {
                        // It takes the label up to the next dot, even an empty one.
                        let end = (at..len).find(|&at| byte(at) == b'.').unwrap_or(len);
                        open.push((child, end));
                    } else if edge == want {
                        node = child;
                        at += 1;
                        continue 'down;
                    }
                    bit += 1;
                }
                break;
            }
            if at == len && self.is_leaf(node) {
                return true;
            }
            let Some(next) = open.pop() else { return false };
            (node, at) = next;
        }
    }

    fn is_leaf(&self, node: usize) -> bool {
        self.leaves
            .get(node / 64)
            .is_some_and(|word| word >> (node % 64) & 1 == 1)
    }
}

/// Bits in which the n-th one is found without counting from the start.
#[derive(Debug, Default)]
struct Shape {
    words: Vec<u64>,
    /// How many ones stand before each word.
    before: Vec<u32>,
    /// In which word every 64th one stands.
    samples: Vec<u32>,
}

impl Shape {
    fn new(words: Vec<u64>) -> Self {
        let ones: usize = words.iter().map(|word| word.count_ones() as usize).sum();
        let mut before = Vec::with_capacity(words.len());
        let mut samples = Vec::with_capacity(ones.div_ceil(64));
        let mut ones = 0;
        for (at, word) in words.iter().enumerate() {
            before.push(ones);
            ones += word.count_ones();
            while (samples.len() as u32) << 6 < ones {
                samples.push(at as u32);
            }
        }
        Self {
            words,
            before,
            samples,
        }
    }

    /// Where the one with this number stands, counted from 0. There have to be so many.
    fn one(&self, number: usize) -> usize {
        let mut at = self.samples[number / 64] as usize;
        while (self.before.get(at + 1)).is_some_and(|&before| before as usize <= number) {
            at += 1;
        }
        let number = number as u32 - self.before[at];
        at * 64 + nth_one(self.words[at], number)
    }
}

/// Where the one with this number stands in a word. There have to be so many.
fn nth_one(mut word: u64, number: u32) -> usize {
    for _ in 0..number {
        word &= word - 1;
    }
    word.trailing_zeros() as usize
}

/// Counts bytes of keys that [`Builder::build`] looks at, in tests only.
#[inline(always)]
fn looked(_bytes: usize) {
    #[cfg(test)]
    tests::LOOKED.set(tests::LOOKED.get() + _bytes);
}

/// Counts keys that [`Sorter::part`] takes apart, in tests only.
#[inline(always)]
fn parted(_keys: usize) {
    #[cfg(test)]
    tests::PARTED.set(tests::PARTED.get() + _keys);
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::collections::BTreeSet;

    use super::*;

    thread_local! {
        pub static LOOKED: Cell<usize> = const { Cell::new(0) };
        pub static PARTED: Cell<usize> = const { Cell::new(0) };
    }

    fn builder(patterns: &[impl AsRef<str>]) -> Builder {
        let mut builder = Builder::default();
        for pattern in patterns {
            let pattern = pattern.as_ref();
            builder.insert(pattern).expect(pattern);
        }
        builder
    }

    fn set(patterns: &[&str]) -> DomainSet {
        builder(patterns).build()
    }

    /// What a pattern means, without the tree.
    fn matches(pattern: &str, domain: &str) -> bool {
        let labels = |text: &str| text.split('.').map(str::to_owned).collect::<Vec<_>>();
        if let Some(rest) = pattern.strip_prefix("+.") {
            return domain == rest || domain.ends_with(&format!(".{rest}"));
        }
        if pattern.starts_with('.') {
            return domain.ends_with(pattern) && domain != pattern;
        }
        let (pattern, domain) = (labels(pattern), labels(domain));
        let same = |(a, b): (&String, &String)| a == "*" || a == b;
        pattern.len() == domain.len() && pattern.iter().zip(&domain).all(same)
    }

    #[test]
    fn the_tree_says_what_its_patterns_say() {
        let mut state = 7_u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        let labels = ["a", "b", "ab", "ba", "c-1", "*"];
        for _ in 0..300 {
            let patterns: Vec<String> = (0..1 + random(40))
                .map(|_| {
                    let start = ["", "", "", ".", "+."][random(5)];
                    let rest: Vec<_> = (0..1 + random(4)).map(|_| labels[random(6)]).collect();
                    format!("{start}{}", rest.join("."))
                })
                .collect();
            let refs: Vec<_> = patterns.iter().map(String::as_str).collect();
            let set = set(&refs);
            for _ in 0..200 {
                let domain: Vec<_> = (0..1 + random(5)).map(|_| labels[random(5)]).collect();
                let domain = domain.join(".");
                // `.a.*` and `+.a.*` take the last label for a `*`, which `matches` does not read there.
                let plain = |p: &&String| !(p.starts_with(['.', '+']) && p.contains('*'));
                if patterns.iter().all(|p| plain(&p)) {
                    let want = patterns.iter().any(|p| matches(p, &domain));
                    assert_eq!(set.contains(&domain), want, "{domain} in {patterns:?}");
                } else if patterns.iter().filter(plain).any(|p| matches(p, &domain)) {
                    assert!(set.contains(&domain), "{domain} in {patterns:?}");
                }
            }
        }
    }

    /// What a file holds does not depend on how the patterns were collected, and nothing stands in it twice.
    #[test]
    fn patterns_that_meet_make_one_tree() {
        let parts = |patterns: &[&str]| {
            let set = set(patterns);
            (set.leaves, set.shape.words, set.edges)
        };
        let want = parts(&["+.b.a", "c.b.a", "bb.a", "*.é"]);
        assert_eq!(want.2, b"a\xc3.\xa9b..b*+c");
        for patterns in [
            &["*.É", "bb.a", "c.b.a", ".b.a", "b.a"][..],
            &[
                "b.a", "C.b.a", "+.b.a", "*.é", "bb.a", "+.B.a", ".b.a", "bb.a",
            ],
        ] {
            assert_eq!(parts(patterns), want, "{patterns:?}");
        }
    }

    /// The leaves, the shape and the edges of a tree that is made node by node.
    fn plain(patterns: &[String]) -> (Vec<u64>, Vec<u64>, Vec<u8>) {
        let (mut nodes, mut ends) = (BTreeSet::new(), BTreeSet::new());
        for pattern in patterns {
            let pattern = lower(pattern).expect(pattern);
            let (key, also) = match pattern.strip_prefix('+') {
                Some(rest) => (backwards(rest), true),
                None => (backwards(&pattern), false),
            };
            let mut key = key;
            if also {
                ends.insert(key[..key.len() - 1].to_vec());
            }
            if pattern.starts_with(['+', '.']) {
                key.push(REST);
            }
            nodes.extend((0..=key.len()).map(|len| (len, key[..len].to_vec())));
            ends.insert(key);
        }
        let pack = |bits: Vec<bool>| -> Vec<u64> {
            let word = |bits: &[bool]| {
                (bits.iter().rev()).fold(0, |word, bit| word << 1 | u64::from(*bit))
            };
            bits.chunks(64).map(word).collect()
        };
        let (mut shape, mut edges) = (vec![], vec![]);
        // By length and then by their bytes, which is how the nodes are numbered.
        for (len, node) in &nodes {
            edges.extend(node.last());
            let below = nodes.range((len + 1, node.clone())..);
            let children = below.take_while(|(l, key)| *l == len + 1 && key.starts_with(node));
            shape.extend(children.map(|_| false));
            shape.push(true);
        }
        let leaves = nodes.iter().map(|(_, node)| ends.contains(node));
        (pack(leaves.collect()), pack(shape), edges)
    }

    /// Byte for byte, also where less is known of each key at a time, as if there were far more of them.
    #[test]
    fn the_tree_is_the_same_as_one_made_node_by_node() {
        let mut state = 11_u32;
        let mut random = |below: usize| {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (state >> 16) as usize % below
        };
        let long = ["a".repeat(LEVELS - 3), "ab".repeat(90), "é".repeat(200)];
        for turn in 0..200 {
            let mut patterns = vec![];
            for _ in 0..1 + random(if turn % 8 == 0 { 8 } else { 30 }) {
                let start = ["", "", "*.", ".", "+."][random(5)];
                let mut name = String::new();
                for _ in 0..1 + random(4) {
                    name += ["a", "b", "aa", "é", "a.", "ab.", "c-1.", "b.b"][random(8)];
                }
                if turn % 8 == 0 {
                    name += &long[random(3)];
                    name += ["", "a", "ab", "aba", "b.example"][random(5)];
                    if random(4) == 0 {
                        name += &long[random(3)];
                    }
                }
                let name = format!("{start}{}", name.trim_end_matches('.'));
                patterns.push(name);
            }
            if turn % 16 == 0 {
                // What comes behind a key may be the same as well.
                patterns.extend_from_within(..);
            }
            let want = plain(&patterns);
            let bits = [
                usize::BITS - builder(&patterns).keys.len().leading_zeros(),
                32,
                41,
                56,
            ];
            for bits in bits {
                let set = builder(&patterns).build_with(Entry { bits });
                let parts = (set.leaves, set.shape.words, set.edges);
                assert_eq!(parts, want, "{bits} bits for {patterns:?}");
            }
        }
    }

    #[test]
    fn a_name_may_be_longer_than_a_piece() {
        for length in [PIECE - 2, PIECE - 1, PIECE, PIECE + 1, 3 * PIECE] {
            let long = "a".repeat(length);
            let set = set(&["b.example", &format!("+.{long}"), "c.example"]);
            assert!(set.contains(&long) && set.contains(&format!("x.{long}")));
            assert!(!set.contains(&long[1..]) && !set.contains(&format!("a{long}")));
            assert!(set.contains("b.example") && set.contains("c.example"));
        }
    }

    #[test]
    fn a_large_set_finds_each_of_its_domains() {
        let names: Vec<_> = (0..20_000).map(|n| format!("n{n}.example")).collect();
        let set = set(&names.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(names.iter().all(|name| set.contains(name)));
        assert!(!set.contains("n20000.example"));
        assert!(!set.contains("example"));
    }

    /// Each byte has to be looked at once to find where the keys end. To tell that two keys share one, it is looked at in
    /// both, and that is all that what they share may cost, however long it is.
    #[test]
    fn what_names_share_is_looked_at_once() {
        let looks = |names: &[String]| {
            let builder = builder(names);
            let bytes = builder.keys.len();
            LOOKED.set(0);
            let set = builder.build();
            let looked = LOOKED.get();
            assert!(names.iter().all(|name| set.contains(name)));
            looked as f64 / bytes as f64
        };
        let one = "shared-by-all.".repeat(15) + "example";
        let below_one: Vec<_> = (0..2000).map(|n| format!("n{n}.{one}")).collect();
        // Four endings, each of which goes on from the one before.
        let within: Vec<_> = (0..2000)
            .map(|n| format!("n{n}.{}example", "shared-by-some.".repeat(1 + 5 * (n % 4))))
            .collect();
        // Each goes on from the one before, and the first and the last from all of them.
        let long = "x".repeat(1_000_000);
        let mut chain: Vec<_> = (1..400).rev().map(|n| "x".repeat(n)).collect();
        chain.insert(0, long.clone());
        chain.push(long);
        for (names, most) in [(below_one, 2.5), (within, 4.0), (chain, 10.0)] {
            let looked = looks(&names);
            assert!(looked < most, "{looked} times at each byte, and not {most}");
        }
        for (shape, names) in endings_of_many_lengths(400) {
            let looked = looks(&names);
            assert!(looked < 6.0, "{shape}: {looked} times at each byte");
        }
    }

    /// To take a group apart costs one more way through its names, which pays where they leave it in many small steps. In
    /// real lists most names of a zone may be below one name in it, and that is a single step.
    #[test]
    fn what_holds_most_of_a_group_is_no_reason_to_take_it_apart() {
        let parted = |names: &[String]| {
            PARTED.set(0);
            builder(names).build();
            PARTED.get()
        };
        for below in [&["downloads."][..], &["images.", "downloads."]] {
            let names: Vec<_> = (0..4000)
                .map(|n| {
                    let own = n * 7919 % 4000;
                    let zone = n / 100;
                    let depth = below.len().min(n % 10);
                    format!("n{own}.{}zone-{zone}.example", below[..depth].concat())
                })
                .collect();
            assert_eq!(parted(&names), 0, "{below:?}");
        }
        for (shape, names) in &endings_of_many_lengths(400)[..3] {
            assert!(parted(names) > 0, "{shape}");
        }
    }

    /// Names that go on from each other, in orders that are hard in different ways, and those that part again and again.
    fn endings_of_many_lengths(count: usize) -> Vec<(&'static str, Vec<String>)> {
        let up: Vec<_> = (1..=count).map(|n| "x".repeat(n)).collect();
        let down: Vec<_> = up.iter().rev().cloned().collect();
        let mixed: Vec<_> = (0..count).map(|n| up[n * 7919 % count].clone()).collect();
        // The longest one comes last as well, and each seems to share the most with it until the next one comes.
        let mut falling = down.clone();
        falling.push(up[count - 1].clone());
        // The first and the last go on from all others, and hide in bytes what those cost.
        let mut hidden = down.clone();
        hidden.insert(0, "x".repeat(50 * count));
        hidden.push("x".repeat(50 * count));
        // Each leaves the longest one at a place of its own, to both sides of it, and a few go on together from there.
        let leaving = (0..count)
            .map(|n| {
                let side = ["a", "z"][n / 4 % 2];
                let on = side.repeat(40);
                format!("n{}.{on}{}", n % 4, "m".repeat(1 + n / 4))
            })
            .collect();
        // Small groups leave at each length, and come before the large one that goes on.
        let own = ["", "b", "c", "d", "e"];
        let small = (0..4 * count)
            .map(|n| n * 7919 % (4 * count))
            .map(|n| format!("{}a{}", own[n % 5], "x".repeat(1 + n / 5)))
            .collect();
        // Half of them leave at each step, and the others share much from there on.
        let halves = (0..count)
            .map(|n| {
                let step = n.trailing_ones() as usize;
                format!("n{n}.{}{}", "b".repeat(60), "a".repeat(1 + 20 * step))
            })
            .collect();
        vec![
            ("up", up),
            ("down", down),
            ("mixed", mixed),
            ("falling", falling),
            ("hidden", hidden),
            ("leaving", leaving),
            ("small", small),
            ("halves", halves),
        ]
    }

    #[test]
    fn endings_of_many_lengths_make_the_same_tree() {
        for (shape, names) in endings_of_many_lengths(300) {
            // `hidden` is too long to be made node by node.
            let mut names: Vec<_> = names.into_iter().filter(|name| name.len() < 1000).collect();
            // Some twice, and some that stand for all below them.
            names.extend_from_within(..20);
            names.extend(
                (40..60)
                    .map(|at| format!("+.{}", names[at]))
                    .collect::<Vec<_>>(),
            );
            let want = plain(&names);
            let bits = usize::BITS - builder(&names).keys.len().leading_zeros();
            for bits in [bits, 32, 41, 56] {
                let set = builder(&names).build_with(Entry { bits });
                let parts = (set.leaves, set.shape.words, set.edges);
                assert!(parts == want, "{bits} bits for {shape}");
            }
        }
    }

    #[test]
    fn many_wildcards_do_not_take_long() {
        let set = set(&[&vec!["*"; 100].join("."), &vec!["a"; 100].join(".")]);
        assert!(!set.contains(&vec!["a"; 101].join(".")));
        assert!(set.contains(&vec!["b"; 100].join(".")));
    }

    #[test]
    fn every_one_is_found() {
        for word in [
            1,
            1 << 63,
            u64::MAX,
            0xa5a5_0000_ffff_0001,
            0x8000_0000_0000_0001,
        ] {
            let ones = (0..64).filter(|at| word >> at & 1 == 1);
            for (number, at) in ones.enumerate() {
                assert_eq!(nth_one(word, number as u32), at, "{number} in {word:x}");
            }
        }
    }

    #[test]
    fn a_set_without_patterns_is_empty() {
        assert!(!set(&[]).contains("example.com"));
        assert!(!set(&["a.example"]).contains(""));
    }

    #[test]
    fn parts_that_make_no_tree_are_refused() {
        let good = set(&["a.b", "+.c"]);
        let parts = |shape: Vec<u64>, edges: Vec<u8>| {
            DomainSet::from_parts(good.leaves.clone(), shape, edges)
        };
        let (shape, edges) = (good.shape.words.clone(), good.edges.clone());
        assert!(parts(shape.clone(), edges.clone()).is_some_and(|set| set.contains("x.c")));
        assert!(parts(shape.clone(), edges[1..].to_vec()).is_none());
        assert!(parts(shape.clone(), [edges.as_slice(), b"a"].concat()).is_none());
        assert!(parts(vec![u64::MAX], edges.clone()).is_none());
        assert!(parts(vec![0], edges).is_none());
        assert!(parts(vec![], vec![]).is_none());
        // A node that is nobody's child.
        assert!(parts(vec![0b101], b"a".to_vec()).is_none());
        assert!(parts(vec![0b110], b"a".to_vec()).is_some());
        // A lone root matches nothing, whatever the leaves say.
        let root = DomainSet::from_parts(vec![1], vec![1], vec![]).expect("a tree");
        assert!(!root.contains("a"));
    }
}

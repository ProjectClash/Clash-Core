//! A large set of domain patterns in little memory, laid out as mihomo's binary rule sets store it.
//!
//! The patterns are written back to front and put into a tree, one byte an edge. Its nodes are numbered level by
//! level, and two bits per node are all that is kept of its shape: in `shape`, each node has a 0 for every edge to a
//! child and then a 1. Counting zeros and ones leads from a node to its children.

use std::collections::HashMap;

use crate::rules::text;

/// Stands at the end of a pattern for any number of labels.
const REST: u8 = b'+';
/// Stands for one label.
const LABEL: u8 = b'*';

/// Stands behind a key. No letter holds this byte, and none the next.
const END: u8 = 0xff;
/// Stands in a key where another one ends already: `+.example.com` is `example.com`, too.
const ALSO: u8 = 0xfe;
/// How many bytes of keys stand in one piece of memory.
const PIECE: usize = 1 << 14;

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
    /// The patterns back to front, one behind the other. All pieces but the last are full, so that what is there need not
    /// move, and take twice its room, when more comes.
    pieces: Vec<Vec<u8>>,
    count: usize,
}

impl Builder {
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn insert(&mut self, pattern: &str) -> Result<(), String> {
        let pattern = lower(pattern)?;
        let (name, end) = match pattern.split_once('.') {
            Some(("+", name)) => (name, &[ALSO, b'.', REST, END][..]),
            Some(("", name)) => (name, &[b'.', REST, END][..]),
            _ => (&*pattern, &[END][..]),
        };
        self.write(&backwards(name));
        self.write(end);
        self.count += 1;
        Ok(())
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

    pub fn build(self) -> DomainSet {
        let byte = |at: usize| {
            looked(1);
            self.pieces[at / PIECE][at % PIECE]
        };
        // Where each key goes on below the nodes of one level, and whether it is the first one of its node.
        let (mut keys, mut is_first) = (Vec::new(), vec![false; self.count]);
        keys.reserve_exact(self.count);
        let mut start = 0;
        for (at, byte) in self.pieces.iter().flatten().enumerate() {
            looked(1);
            if *byte == END {
                keys.push(start);
                start = at + 1;
            }
        }
        if let Some(first) = is_first.first_mut() {
            *first = true;
        }
        let (mut leaves, mut shape, mut edges) = (Bits::default(), Bits::default(), Vec::new());
        while !keys.is_empty() {
            let (mut start, mut kept) = (0, 0);
            while start < keys.len() {
                let others = is_first[start + 1..].iter();
                let end = start + 1 + others.take_while(|is_first| !**is_first).count();
                let mut is_leaf = false;
                for key in &mut keys[start..end] {
                    if byte(*key) == ALSO {
                        is_leaf = true;
                        *key += 1;
                    }
                }
                keys[start..end].sort_unstable_by_key(|key| byte(*key));
                let mut last = END;
                for at in start..end {
                    let edge = byte(keys[at]);
                    if edge == END {
                        // So do all that are left.
                        is_leaf = true;
                        break;
                    }
                    if edge != last {
                        edges.push(edge);
                        shape.push(false);
                    }
                    // What is written over was looked at.
                    (keys[kept], is_first[kept]) = (keys[at] + 1, edge != last);
                    kept += 1;
                    last = edge;
                }
                leaves.push(is_leaf);
                shape.push(true);
                start = end;
            }
            keys.truncate(kept);
            is_first.truncate(kept);
        }
        drop((self, keys, is_first));
        DomainSet::new(leaves.words, shape.words, edges)
    }
}

/// Turns a text around letter by letter, as mihomo does, so that the bytes of one letter keep their order.
fn backwards(text: &str) -> Vec<u8> {
    text.chars().rev().collect::<String>().into_bytes()
}

#[derive(Default)]
struct Bits {
    words: Vec<u64>,
    len: usize,
}

impl Bits {
    fn push(&mut self, bit: bool) {
        if self.len.is_multiple_of(64) {
            self.words.push(0);
        }
        if let Some(word) = self.words.last_mut() {
            *word |= u64::from(bit) << (self.len % 64);
        }
        self.len += 1;
    }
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

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    thread_local! {
        pub static LOOKED: Cell<usize> = const { Cell::new(0) };
    }

    fn set(patterns: &[&str]) -> DomainSet {
        let mut builder = Builder::default();
        for pattern in patterns {
            builder.insert(pattern).expect(pattern);
        }
        builder.build()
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
            let mut builder = Builder::default();
            for name in names {
                builder.insert(name).expect(name);
            }
            let bytes: usize = builder.pieces.iter().map(Vec::len).sum();
            LOOKED.set(0);
            let set = builder.build();
            let looked = LOOKED.get();
            assert!(names.iter().all(|name| set.contains(name)));
            looked as f64 / bytes as f64
        };
        let one = "shared-by-all.".repeat(15) + "example";
        let below_one: Vec<_> = (0..2000).map(|n| format!("n{n}.{one}")).collect();
        // Ten endings, each of which goes on from the one before.
        let within: Vec<_> = (0..2000)
            .map(|n| format!("n{n}.{}example", "shared-by-some.".repeat(1 + 3 * (n % 10))))
            .collect();
        for (names, most) in [(below_one, 2.5), (within, 3.5)] {
            let looked = looks(&names);
            assert!(looked < most, "{looked} times at each byte, and not {most}");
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

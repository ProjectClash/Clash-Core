//! Bytes on their way through a connection.
//!
//! They lie in blocks and are never moved: one buffer for all of them would have to grow, which copies everything that is
//! in there, again and again, as the memory of a connection that has nothing to do is given back.

use std::collections::VecDeque;

/// How long a block is at least and about at most.
const BLOCK: (usize, usize) = (1 << 9, 1 << 14);

#[derive(Debug, Default)]
struct Block {
    /// The place of its first byte.
    start: usize,
    /// It never gets more than it has room for.
    bytes: Vec<u8>,
}

/// Where a byte lies, as long as nothing is taken.
#[derive(Clone, Copy, Debug)]
pub(super) struct Spot {
    block: usize,
    offset: usize,
}

/// Bytes that are added at one end and taken at the other.
#[derive(Debug)]
pub(super) struct Queue {
    /// The first block lies here, as there is no other one for most of what programs say. It has no room if there is
    /// nothing at all.
    first: Block,
    more: VecDeque<Block>,
    /// The place of the first byte, and how many there are. Places go round.
    start: usize,
    length: usize,
    /// How many bytes the blocks have room for.
    room: usize,
    /// Long blocks hold a multiple of this, so that parts of this length are not cut by their ends.
    unit: usize,
}

impl Queue {
    pub(super) fn new(unit: usize) -> Self {
        Self {
            first: Block::default(),
            more: VecDeque::new(),
            start: 0,
            length: 0,
            room: 0,
            unit: unit.max(1),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.length
    }

    pub(super) fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// How much memory it holds besides itself.
    pub(super) fn held(&self) -> usize {
        self.room + self.more.capacity() * size_of::<Block>()
    }

    /// Adds bytes at the end.
    pub(super) fn add(&mut self, mut bytes: &[u8]) {
        self.length += bytes.len();
        loop {
            let last = &mut self.more.back_mut().unwrap_or(&mut self.first).bytes;
            let free = last.capacity() - last.len();
            let (now, later) = bytes.split_at(free.min(bytes.len()));
            last.extend_from_slice(now);
            bytes = later;
            if bytes.is_empty() {
                return;
            }
            let end = self.start.wrapping_add(self.length);
            let block = Block {
                start: end.wrapping_sub(bytes.len()),
                bytes: Vec::with_capacity(self.next_room(bytes.len())),
            };
            self.room += block.bytes.capacity();
            if self.first.bytes.capacity() == 0 {
                self.first = block;
            } else {
                self.more.push_back(block);
            }
        }
    }

    /// How long the next block is: as all that are there, so that a few bytes take little room and many take few blocks.
    fn next_room(&self, wanted: usize) -> usize {
        let (least, most) = BLOCK;
        let most = (most / self.unit).max(1) * self.unit;
        let room = wanted.max(self.room).clamp(least.min(most), most);
        if room < self.unit {
            room
        } else {
            room.next_multiple_of(self.unit)
        }
    }

    /// Finds a byte by its place, counted from the first one. [`Self::part`] gives it.
    pub(super) fn find(&self, from: usize) -> Spot {
        let from = self.start.wrapping_add(from);
        let offset = |block: &Block| from.wrapping_sub(block.start);
        // The start of a block that lies behind it is so far before it that places went round.
        let is_reached = |block: &Block| offset(block) <= self.length + self.first.bytes.len();
        let block = self.more.partition_point(is_reached);
        Spot {
            block,
            offset: offset(self.block(block).unwrap_or(&self.first)),
        }
    }

    fn block(&self, at: usize) -> Option<&Block> {
        match at.checked_sub(1) {
            None => Some(&self.first),
            Some(at) => self.more.get(at),
        }
    }

    /// Some bytes that lie next to each other. There may be more behind them.
    pub(super) fn part(&self, spot: Spot, most: usize) -> &[u8] {
        let found = (self.block(spot.block))
            .and_then(|block| block.bytes.get(spot.offset..))
            .unwrap_or_default();
        &found[..most.min(found.len())]
    }

    /// Takes bytes off the front, and gives the memory back that they were in.
    pub(super) fn take(&mut self, count: usize) {
        self.start = self.start.wrapping_add(count);
        self.length -= count;
        while self.first.bytes.capacity() > 0
            && self.start.wrapping_sub(self.first.start) >= self.first.bytes.len()
        {
            self.room -= self.first.bytes.capacity();
            self.first = self.more.pop_front().unwrap_or_default();
        }
        if self.length == 0 {
            self.more = VecDeque::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, Queue};

    /// Bytes that differ from their neighbours.
    fn bytes(from: usize, count: usize) -> Vec<u8> {
        (from..from + count).map(|at| (at % 251) as u8).collect()
    }

    #[test]
    fn what_is_added_is_taken_in_the_same_order() {
        for unit in [1, 7, 536, 1460, 8960, 40_000] {
            let mut queue = Queue::new(unit);
            // Places go round somewhere in there.
            queue.start = usize::MAX - 50_000;
            let (mut added, mut taken) = (0, 0);
            for step in 0..3000_usize {
                let count = [1, 300, 1460, 0, 20_000][step % 5];
                queue.add(&bytes(added, count));
                added += count;
                assert_eq!(queue.len(), added - taken);
                // Every part is what was added there, wherever it starts.
                let from = (step * 977) % (queue.len() + 1);
                let part = queue.part(queue.find(from), 3000);
                assert_eq!(part, bytes(taken + from, part.len()), "{unit} {step}");
                assert_eq!(part.is_empty(), from == queue.len(), "{unit} {step}");
                let count = ((step * 7919) % 9000).min(queue.len());
                let count = if step % 50 == 49 { queue.len() } else { count };
                queue.take(count);
                taken += count;
            }
        }
    }

    #[test]
    fn whole_parts_are_not_cut() {
        for unit in [536, 1220, 1460, 4024, 8960, 20_000] {
            let mut queue = Queue::new(unit);
            // A short one comes first, as the head of an answer does.
            queue.add(&bytes(0, 300));
            (0..8).for_each(|_| queue.add(&[1; 1 << 16]));
            let (mut short, mut count) = (0, 0);
            while !queue.is_empty() {
                let size = queue.part(queue.find(0), unit).len();
                short += usize::from(size < unit);
                count += 1;
                queue.take(size);
            }
            assert!(short <= 2 && count > 10, "{unit}: {short} of {count}");
        }
    }

    #[test]
    fn it_holds_little_more_than_what_is_in_it() {
        let mut queue = Queue::new(1460);
        assert_eq!(queue.held(), 0);
        queue.add(&[1; 100]);
        assert!(queue.held() < 1000, "{}", queue.held());
        (0..100).for_each(|_| queue.add(&[1; 1460]));
        let spare = queue.held() - queue.len();
        assert!(spare < BLOCK.1 + 2000, "{spare}");
        let blocks = queue.more.len();
        assert!(blocks < 20, "{blocks}");
        // What was taken is given back while more is there, and all of it in the end.
        queue.take(140_000);
        assert!(queue.held() < 2 * BLOCK.1 + 2000, "{}", queue.held());
        queue.take(queue.len());
        assert_eq!(queue.held(), 0);
    }

    #[test]
    fn nothing_is_beyond_the_end() {
        let mut queue = Queue::new(10);
        assert_eq!(queue.part(queue.find(0), 5), b"");
        assert_eq!(queue.part(queue.find(5), 5), b"");
        queue.add(&[1; 2000]);
        assert_eq!(queue.part(queue.find(2000), 5), b"");
        assert_eq!(queue.part(queue.find(3000), 5), b"");
        assert_eq!(queue.part(queue.find(1000), 0), b"");
        queue.add(&[]);
        assert_eq!(queue.len(), 2000);
    }
}

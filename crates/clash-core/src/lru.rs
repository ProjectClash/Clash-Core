//! A map that forgets what was not used for longest.

use std::borrow::Borrow;
use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;

/// A map with room for so many entries.
#[derive(Clone, Debug)]
pub struct Lru<K, V> {
    room: usize,
    /// Counts uses.
    now: u64,
    entries: HashMap<K, (V, u64)>,
    /// The keys by their last use.
    uses: BTreeMap<u64, K>,
}

impl<K: Clone + Eq + Hash, V> Lru<K, V> {
    /// Makes an empty one.
    pub fn new(room: usize) -> Self {
        Self {
            room,
            now: 0,
            entries: HashMap::new(),
            uses: BTreeMap::new(),
        }
    }

    /// Finds an entry. This is a use of it.
    pub fn get<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let (value, used) = self.entries.get_mut(key)?;
        self.now += 1;
        let key = self.uses.remove(used)?;
        *used = self.now;
        self.uses.insert(self.now, key);
        Some(value)
    }

    /// Whether there is an entry. This is no use of it.
    pub fn has<Q: Eq + Hash + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.entries.contains_key(key)
    }

    /// Puts an entry in the place of the last one with this key.
    pub fn put(&mut self, key: K, value: V) {
        self.now += 1;
        if let Some((_, used)) = self.entries.insert(key.clone(), (value, self.now)) {
            self.uses.remove(&used);
        }
        self.uses.insert(self.now, key);
        while self.entries.len() > self.room {
            let Some((_, oldest)) = self.uses.pop_first() else {
                break;
            };
            self.entries.remove(&oldest);
        }
    }

    /// Takes an entry out.
    pub fn take<Q: Eq + Hash + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let (value, used) = self.entries.remove(key)?;
        self.uses.remove(&used);
        Some(value)
    }

    /// Takes all entries out.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.uses.clear();
    }

    /// All entries, the one that was not used for longest first.
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        (self.uses.values()).filter_map(|key| Some((key, &self.entries.get(key)?.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::Lru;

    #[test]
    fn the_oldest_is_forgotten() {
        let mut map = Lru::new(2);
        map.put("a", 1);
        map.put("b", 2);
        assert_eq!(map.get("a"), Some(&1));
        assert!(map.has("b"));
        map.put("c", 3);
        assert_eq!(map.iter().collect::<Vec<_>>(), [(&"a", &1), (&"c", &3)]);
        map.put("a", 4);
        assert_eq!((map.take("a"), map.take("a")), (Some(4), None));
        map.clear();
        assert_eq!(map.get("c"), None);
        assert!(map.uses.is_empty());
    }
}

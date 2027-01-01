//! What the core keeps between two starts, in one file of its folder.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::{fs, io};

use serde_json::{Map, Value, json};

/// The name of the file.
const FILE: &str = "clash-core.json";

/// What is kept.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Kept {
    /// The member that the user picked, for each group.
    pub selected: BTreeMap<String, String>,
    /// For each address of a file: what the server calls this state of it, and the digest of the file.
    pub tags: BTreeMap<String, (String, String)>,
    /// What each provider said about how much of it was used.
    pub usage: BTreeMap<String, String>,
    /// What clients of the API keep here, as JSON, with a number that grows with each change.
    pub storage: BTreeMap<String, (String, u64)>,
}

/// How long the name of something kept for a client may be, how much there may be of it all, and how many.
const LONGEST_NAME: usize = 64;
const ROOM: usize = 1024 * 1024;
const MOST: usize = ROOM / LONGEST_NAME;

impl Kept {
    /// Keeps something for a client. What is oldest has to go if there is no room.
    pub fn keep(&mut self, name: &str, text: &str) {
        if name.len() > LONGEST_NAME {
            return;
        }
        self.storage.remove(name);
        let size = |all: &BTreeMap<String, (String, u64)>| {
            all.values().map(|(text, _)| text.len()).sum::<usize>()
        };
        while size(&self.storage) + text.len() > ROOM || self.storage.len() >= MOST {
            let oldest = self.storage.iter().min_by_key(|(_, (_, turn))| *turn);
            let Some(oldest) = oldest.map(|(name, _)| name.clone()) else {
                break;
            };
            self.storage.remove(&oldest);
        }
        let turn = self
            .storage
            .values()
            .map(|(_, turn)| turn + 1)
            .max()
            .unwrap_or(0);
        self.storage
            .insert(name.to_owned(), (text.to_owned(), turn));
    }

    fn read(text: &[u8]) -> Self {
        let whole: Value = serde_json::from_slice(text).unwrap_or_default();
        let texts = |name: &str| -> BTreeMap<String, String> {
            let fields = whole
                .get(name)
                .and_then(Value::as_object)
                .into_iter()
                .flatten();
            fields
                .filter_map(|(name, value)| Some((name.clone(), value.as_str()?.to_owned())))
                .collect()
        };
        let tags = whole
            .get("tags")
            .and_then(Value::as_object)
            .into_iter()
            .flatten();
        Self {
            selected: texts("selected"),
            usage: texts("usage"),
            storage: (whole
                .get("storage")
                .and_then(Value::as_object)
                .into_iter()
                .flatten())
            .filter_map(|(name, pair)| {
                let text = pair.get(0)?.as_str()?.to_owned();
                Some((name.clone(), (text, pair.get(1)?.as_u64()?)))
            })
            .collect(),
            tags: tags
                .filter_map(|(url, pair)| {
                    let part = |at: usize| Some(pair.get(at)?.as_str()?.to_owned());
                    Some((url.clone(), (part(0)?, part(1)?)))
                })
                .collect(),
        }
    }

    fn write(&self) -> String {
        let texts = |all: &BTreeMap<String, String>| -> Map<String, Value> {
            all.iter()
                .map(|(name, value)| (name.clone(), json!(value)))
                .collect()
        };
        let tags: Map<_, _> = (self.tags.iter())
            .map(|(url, (tag, digest))| (url.clone(), json!([tag, digest])))
            .collect();
        let storage: Map<_, _> = (self.storage.iter())
            .map(|(name, (text, turn))| (name.clone(), json!([text, turn])))
            .collect();
        json!({
            "selected": texts(&self.selected),
            "storage": storage,
            "tags": tags,
            "usage": texts(&self.usage),
        })
        .to_string()
    }
}

/// Keeps it.
#[derive(Debug, Default)]
pub struct Store {
    /// The file, if the core has a folder.
    path: Option<PathBuf>,
    kept: Mutex<Kept>,
}

impl Store {
    /// Reads the file in a folder. One that is missing or broken counts as empty.
    pub fn in_folder(folder: PathBuf) -> Self {
        let path = (!folder.as_os_str().is_empty()).then(|| folder.join(FILE));
        let text = path.as_ref().and_then(|path| fs::read(path).ok());
        Self {
            kept: Mutex::new(text.map(|text| Kept::read(&text)).unwrap_or_default()),
            path,
        }
    }

    /// What is kept now.
    pub fn get(&self) -> MutexGuard<'_, Kept> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes something, and writes it down. The new file takes its place only once it is whole.
    pub fn change(&self, change: impl FnOnce(&mut Kept)) {
        let mut kept = self.get();
        let before = kept.clone();
        change(&mut kept);
        let Some(path) = self.path.clone().filter(|_| *kept != before) else {
            return;
        };
        // Nobody else changes it meanwhile, so that no older state is written after a newer one.
        let write = || -> io::Result<()> {
            let part = path.with_extension("part");
            fs::write(&part, kept.write())?;
            fs::rename(part, &path)
        };
        // Nothing is lost but what was to be kept, and nobody could do anything about it.
        let _ = write();
    }
}

#[cfg(test)]
mod tests {
    use super::{Kept, Store};

    #[test]
    fn the_oldest_goes_first() {
        let mut kept = Kept::default();
        let half = "1".repeat(super::ROOM / 2);
        for name in ["a", "b", "a", "c"] {
            kept.keep(name, &half);
        }
        assert_eq!(kept.storage.keys().collect::<Vec<_>>(), ["a", "c"]);
        kept.keep(&"x".repeat(65), "1");
        assert_eq!(kept.storage.len(), 2);
    }

    #[test]
    fn what_is_kept_is_there_again() {
        let folder = std::env::temp_dir().join(format!("clash-core-store-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let store = Store::in_folder(folder.clone());
        store.change(|kept| {
            kept.selected
                .insert("a \"group\"".to_owned(), "b".to_owned());
            kept.tags
                .insert("c".to_owned(), ("d".to_owned(), "e".to_owned()));
            kept.usage.insert("f".to_owned(), "g".to_owned());
            kept.keep("h", "{\"i\": 1}");
        });
        let again = Store::in_folder(folder.clone());
        assert_eq!(*again.get(), *store.get());
        assert_eq!(again.get().selected.len(), 1);
        std::fs::write(
            folder.join(super::FILE),
            "{\"selected\": {\"a\": 1, \"b\": \"c\"}, \"tags\": 3",
        )
        .unwrap();
        assert_eq!(*Store::in_folder(folder.clone()).get(), Kept::default());
        std::fs::remove_dir_all(folder).unwrap();
        // Without a folder it is kept until the end.
        let store = Store::default();
        store.change(|kept| drop(kept.selected.insert("a".to_owned(), "b".to_owned())));
        assert_eq!(store.get().selected["a"], "b");
    }
}

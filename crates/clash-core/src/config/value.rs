//! Values of any kind, for the parts of a profile whose fields depend on what they are for.

/// A value as it stands in the profile.
#[derive(Clone, Debug, Default, PartialEq)]
#[allow(missing_docs, reason = "the names say it")]
pub enum Value {
    #[default]
    Null,
    Bool(bool),
    Int(i64),
    /// A number too large for `Int`.
    Uint(u64),
    Float(f64),
    /// A date, with or without a time, as it is written.
    Time(Box<str>),
    Text(Box<str>),
    List(Vec<Value>),
    Map(Map<Value>),
    /// A map with a key that is no text.
    Mixed(Vec<(Value, Value)>),
}

/// Values by name, in the order of the profile.
#[derive(Clone, Debug, PartialEq)]
pub struct Map<T>(Vec<(Box<str>, T)>);

impl<T> Default for Map<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> Map<T> {
    /// The value with this name.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&T> {
        self.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    }

    /// All names and values.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&str, &T)> {
        self.0.iter().map(|(key, value)| (&**key, value))
    }

    /// How many values there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there is no value.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Puts a value in the place of the one that has this name, or at the end.
    pub(crate) fn insert(&mut self, name: &str, value: T) {
        match self.0.iter_mut().find(|(key, _)| **key == *name) {
            Some((_, old)) => *old = value,
            None => self.0.push((name.into(), value)),
        }
    }
}

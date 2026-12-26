//! What most have nothing of. It takes one word beside what thousands of VMs and
//! volumes do have, and one byte in a snapshot for all its fields: reading each
//! of them back is what a restore costs ([`crate::sorted`]).

use std::ops::{Deref, DerefMut};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A `T` that is most often its default, and then isn't kept.
#[derive(Debug, Clone, Default)]
pub(crate) struct Rare<T>(Option<Box<T>>);

/// What a [`Rare`] is of: what it reads as while there is none.
pub(crate) trait Few: Default + PartialEq + 'static {
    const NONE: &'static Self;
}

impl<T: Few> From<T> for Rare<T> {
    fn from(value: T) -> Self {
        Self((value != *T::NONE).then(|| Box::new(value)))
    }
}

impl<T: Few> Deref for Rare<T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.0.as_deref().unwrap_or(T::NONE)
    }
}

impl<T: Few> DerefMut for Rare<T> {
    fn deref_mut(&mut self) -> &mut T {
        self.0.get_or_insert_default()
    }
}

/// One that was written to and is its default again is as one never written to.
impl<T: Few> PartialEq for Rare<T> {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl<T: Few + Eq> Eq for Rare<T> {}

impl<T: Few + Serialize> Serialize for Rare<T> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        self.0.as_ref().filter(|v| ***v != *T::NONE).serialize(to)
    }
}

impl<'de, T: Few + Deserialize<'de>> Deserialize<'de> for Rare<T> {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        Option::deserialize(from).map(Self)
    }
}

//! Making room in the engine's bounded tables.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hash};

/// Drops the eighth (at least one) of `map`'s entries with the smallest
/// `age` (the oldest), all at once, so that a full table is scanned once
/// per eighth of its inserts, not on every insert.
///
/// Exactly that many go: entries that tie on their age, as entries made
/// within one tick of the clock do, are told apart by their key. Keeping
/// only the entries newer than the cut-off instead would drop every entry
/// that ties it, a whole table filled at once.
pub(crate) fn drop_oldest_eighth<K, V, S, T>(map: &mut HashMap<K, V, S>, age: impl Fn(&V) -> T)
where
    K: Clone + Eq + Hash + Ord,
    S: BuildHasher,
    T: Ord,
{
    if map.is_empty() {
        return;
    }
    let mut ages: Vec<(T, K)> = map.iter().map(|(key, value)| (age(value), key.clone())).collect();
    let cut = (ages.len() / 8).max(1);
    ages.select_nth_unstable(cut - 1);
    for (_, key) in &ages[..cut] {
        map.remove(key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exactly_an_eighth_goes_oldest_first_ties_by_key() {
        let mut map: HashMap<u32, u8> = (0..64).map(|k| (k, u8::from(k >= 4))).collect();
        drop_oldest_eighth(&mut map, |&age| age);
        assert_eq!(map.len(), 56);
        // The four oldest, then the smallest keys of those that tie.
        assert!((0..8).all(|k| !map.contains_key(&k)));
        assert!((8..64).all(|k| map.contains_key(&k)));
        let mut one: HashMap<u32, u8> = [(1, 0)].into();
        drop_oldest_eighth(&mut one, |&age| age);
        assert!(one.is_empty(), "at least one goes");
        drop_oldest_eighth(&mut one, |&age| age);
    }
}

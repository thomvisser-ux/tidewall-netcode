//! A fixed-capacity history keyed by tick (TS `TickBuffer`): an entry older than the
//! capacity behind a newer key in its slot is overwritten and reads back as absent. Owned by
//! M2-WP3.

use alloc::vec::Vec;

use netcore_sim::Tick;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TickRing<T> {
    /// capacity − 1, a power of two minus one.
    mask: u32,
    slots: Vec<Option<(Tick, T)>>,
}

impl<T> TickRing<T> {
    /// The most entries a ring may hold, so a configuration cannot allocate without bound.
    pub(crate) const MAX_CAPACITY: u32 = 1 << 16;

    /// A ring of `capacity` entries, or `None` unless it is a power of two in
    /// `1..=MAX_CAPACITY`.
    pub(crate) fn new(capacity: u32) -> Option<Self> {
        if !capacity.is_power_of_two() || capacity > Self::MAX_CAPACITY {
            return None;
        }
        let mut slots = Vec::new();
        slots.resize_with(usize::try_from(capacity).ok()?, || None);
        Some(Self {
            mask: capacity.wrapping_sub(1),
            slots,
        })
    }

    /// As [`Self::set`], returning the entry it displaced from the slot, with its tick.
    ///
    /// # Errors
    /// [`Newer`] when the slot holds a tick later than `tick`; nothing changes.
    pub(crate) fn replace(&mut self, tick: Tick, value: T) -> Result<Option<(Tick, T)>, Newer> {
        let Some(slot) = self.slot(tick).and_then(|i| self.slots.get_mut(i)) else {
            return Ok(None);
        };
        if slot.as_ref().is_some_and(|(t, _)| *t > tick) {
            return Err(Newer);
        }
        Ok(slot.replace((tick, value)))
    }

    /// Takes the entry in `tick`'s slot, with its tick, if it is for an earlier tick.
    pub(crate) fn evict_older(&mut self, tick: Tick) -> Option<(Tick, T)> {
        let slot = self.slot(tick).and_then(|i| self.slots.get_mut(i))?;
        if slot.as_ref().is_some_and(|(t, _)| *t < tick) {
            return slot.take();
        }
        None
    }

    /// Takes the entry for `tick`, if the ring still holds it.
    pub(crate) fn take(&mut self, tick: Tick) -> Option<T> {
        let i = self.slot(tick)?;
        let slot = self.slots.get_mut(i)?;
        if slot.as_ref().is_some_and(|(t, _)| *t == tick) {
            return slot.take().map(|(_, v)| v);
        }
        None
    }

    /// Each entry held with its tick, in slot order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Tick, &T)> + Clone {
        self.slots.iter().flatten().map(|(t, v)| (*t, v))
    }

    /// Each entry held, in slot order.
    pub(crate) fn for_each(&self, mut f: impl FnMut(&T)) {
        for (_, v) in self.slots.iter().flatten() {
            f(v);
        }
    }

    /// Forgets every entry.
    pub(crate) fn clear(&mut self) {
        for slot in &mut self.slots {
            *slot = None;
        }
    }

    fn slot(&self, tick: Tick) -> Option<usize> {
        usize::try_from(tick.get() & self.mask).ok()
    }

    /// The entry for `tick`, if the ring still holds it.
    pub(crate) fn get(&self, tick: Tick) -> Option<&T> {
        let i = self.slot(tick)?;
        match self.slots.get(i) {
            Some(Some((t, v))) if *t == tick => Some(v),
            _ => None,
        }
    }

    /// Stores `value` for `tick`, replacing an older tick's entry in its slot (review M2-WP3
    /// A: never a newer one, which would evict the newer world). The slot index is
    /// `tick & mask`, below the ring's length by construction, so the store lands unless
    /// refused.
    ///
    /// # Errors
    /// [`Newer`] when the slot holds a tick later than `tick`; nothing changes.
    pub(crate) fn set(&mut self, tick: Tick, value: T) -> Result<(), Newer> {
        if let Some(slot) = self.slot(tick).and_then(|i| self.slots.get_mut(i)) {
            if slot.as_ref().is_some_and(|(t, _)| *t > tick) {
                return Err(Newer);
            }
            *slot = Some((tick, value));
        }
        Ok(())
    }
}

/// A store refused because its slot holds a newer tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Newer;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code: a panic is a test failure")]

    use super::{Newer, TickRing};
    use netcore_sim::Tick;

    #[test]
    fn a_store_never_evicts_a_newer_tick() {
        let t = |n| Tick::new(n).unwrap();
        let mut r = TickRing::new(4).unwrap();
        assert_eq!(r.set(t(5), 'a'), Ok(()));
        assert_eq!(r.set(t(1), 'b'), Err(Newer), "tick 1 shares tick 5's slot");
        assert_eq!((r.get(t(5)), r.get(t(1))), (Some(&'a'), None));
        assert_eq!(r.set(t(9), 'c'), Ok(()), "a later tick replaces it");
        assert_eq!((r.get(t(9)), r.get(t(5))), (Some(&'c'), None));
        assert_eq!(r.set(t(9), 'd'), Ok(()), "the same tick is replaced");
        assert_eq!(r.get(t(9)), Some(&'d'));
        // As `replace`, which also returns what it displaced.
        assert_eq!(r.replace(t(5), 'e'), Err(Newer), "never a newer tick's");
        assert_eq!(r.get(t(9)), Some(&'d'));
        assert_eq!(r.replace(t(13), 'f'), Ok(Some((t(9), 'd'))));
        assert_eq!(r.replace(t(2), 'g'), Ok(None), "an empty slot");
        // Evicting takes only an older tick's.
        assert_eq!(r.evict_older(t(13)), None, "its own tick stays");
        assert_eq!(r.evict_older(t(9)), None, "so does a newer one");
        assert_eq!(r.evict_older(t(17)), Some((t(13), 'f')));
        assert_eq!(r.evict_older(t(17)), None, "gone");
    }
}

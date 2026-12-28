use roaring::RoaringBitmap;

/// Allocator that hands out wire indices, reusing freed ones before growing.
#[derive(Debug)]
pub struct FakeSlabAllocator {
    start: usize,
    next_free: usize,
    free_list: RoaringBitmap,
    max_allocated: usize, // Track peak allocation count
}

impl FakeSlabAllocator {
    /// Create a new allocator starting from index 0
    pub fn new() -> Self {
        Self {
            start: 0,
            next_free: 0,
            free_list: RoaringBitmap::new(),
            max_allocated: 0,
        }
    }

    /// Create a new allocator with a specific starting index
    pub fn with_starting_index(start: usize) -> Self {
        Self {
            start,
            next_free: start,
            free_list: RoaringBitmap::new(),
            max_allocated: start,
        }
    }

    /// Allocate and return the next available index
    pub fn allocate(&mut self) -> usize {
        let index = if let Some(free_index) = self.free_list.min() {
            // Remove from free list and return it
            self.free_list.remove(free_index);
            free_index as usize
        } else {
            // No recycled indices, use the next fresh one
            let index = self.next_free;
            self.next_free = self
                .next_free
                .checked_add(1)
                .expect("slab allocator index overflow");
            index
        };

        // Update max_allocated if we've hit a new peak
        let current_allocated = self.allocated_count();
        if current_allocated > self.max_allocated {
            self.max_allocated = current_allocated;
        }

        index
    }

    /// Allocate and return the next available 32-bit index in `0..=u32::MAX`,
    /// returning `None` if the `u32` address space is exhausted.
    pub fn try_allocate_u32(&mut self) -> Option<u32> {
        let index = if let Some(free_index) = self.free_list.min() {
            self.free_list.remove(free_index);
            free_index
        } else {
            let index = u32::try_from(self.next_free).ok()?;
            self.next_free = self.next_free.checked_add(1)?;
            index
        };

        let current_allocated = self.allocated_count();
        if current_allocated > self.max_allocated {
            self.max_allocated = current_allocated;
        }

        Some(index)
    }

    /// Allocate and return the next available index strictly below `max_exclusive`
    /// (`0..max_exclusive`), returning `None` without advancing `next_free` if no
    /// slot below `max_exclusive` is available.
    ///
    /// For v6 (`CKT6`), calling `try_allocate_below(u32::MAX)` guarantees every
    /// dynamically allocated slot stays below `NO_SINK_SLOT` (`u32::MAX`) and
    /// `total_allocated() <= u32::MAX as usize` identically on 32-bit and 64-bit
    /// targets.
    pub fn try_allocate_below(&mut self, max_exclusive: u32) -> Option<u32> {
        let index = if let Some(free_index) = self.free_list.min() {
            if free_index >= max_exclusive {
                return None;
            }
            self.free_list.remove(free_index);
            free_index
        } else {
            let index = u32::try_from(self.next_free).ok()?;
            if index >= max_exclusive {
                return None;
            }
            self.next_free = self.next_free.checked_add(1)?;
            index
        };

        let current_allocated = self.allocated_count();
        if current_allocated > self.max_allocated {
            self.max_allocated = current_allocated;
        }

        Some(index)
    }

    /// Deallocate an index, making it available for reuse.
    ///
    /// Indices below the allocator's starting index (reserved permanent/sink slots)
    /// and indices not yet allocated are ignored.
    pub fn deallocate(&mut self, index: usize) {
        if index < self.start || index >= self.next_free {
            return;
        }
        if let Ok(idx) = u32::try_from(index) {
            self.free_list.insert(idx);
        }
    }

    /// Check if an index is currently allocated
    pub fn is_allocated(&self, index: usize) -> bool {
        if index >= self.next_free {
            return false;
        }
        match u32::try_from(index) {
            Ok(idx) => !self.free_list.contains(idx),
            Err(_) => true,
        }
    }

    /// Get the count of currently allocated slots
    pub fn allocated_count(&self) -> usize {
        self.next_free - self.free_list.len() as usize
    }

    /// Get the exclusive high-water mark of slot indices ever assigned
    /// (highest allocated slot index + 1, or the starting index if none were
    /// dynamically allocated).
    pub fn total_allocated(&self) -> usize {
        self.next_free
    }

    /// Get the maximum number of slots that were allocated concurrently
    pub fn max_allocated_concurrently(&self) -> usize {
        self.max_allocated
    }

    /// Reset the max allocated counter (useful for monitoring periods)
    pub fn reset_max_allocated(&mut self) {
        self.max_allocated = self.allocated_count();
    }
}

impl Default for FakeSlabAllocator {
    fn default() -> Self {
        Self::new()
    }
}

// Example usage
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_max_allocated_tracking() {
        let mut allocator = FakeSlabAllocator::new();

        // Allocate 5 indices
        let indices: Vec<usize> = (0..5).map(|_| allocator.allocate()).collect();

        // Max should be 5
        assert_eq!(allocator.max_allocated_concurrently(), 5);
        assert_eq!(allocator.allocated_count(), 5);

        // Deallocate 2 indices
        allocator.deallocate(indices[1]);
        allocator.deallocate(indices[3]);

        // Current is 3, but max remains 5
        assert_eq!(allocator.allocated_count(), 3);
        assert_eq!(allocator.max_allocated_concurrently(), 5);

        // Allocate 4 more (reusing 2 freed + 2 new)
        for _ in 0..4 {
            allocator.allocate();
        }

        // Now we have 7 allocated, which is a new peak
        assert_eq!(allocator.allocated_count(), 7);
        assert_eq!(allocator.max_allocated_concurrently(), 7);

        // Deallocate everything
        for i in 0..7 {
            allocator.deallocate(i);
        }

        // Current is 0, but max remains 7
        assert_eq!(allocator.allocated_count(), 0);
        assert_eq!(allocator.max_allocated_concurrently(), 7);
    }

    #[test]
    fn test_reset_max_allocated() {
        let mut allocator = FakeSlabAllocator::new();

        // Create a peak of 3
        let _idx1 = allocator.allocate();
        let idx2 = allocator.allocate();
        let _idx3 = allocator.allocate();

        assert_eq!(allocator.max_allocated_concurrently(), 3);

        // Deallocate one
        allocator.deallocate(idx2);
        assert_eq!(allocator.allocated_count(), 2);

        // Reset max to current
        allocator.reset_max_allocated();
        assert_eq!(allocator.max_allocated_concurrently(), 2);

        // Allocate more to create new peak
        allocator.allocate();
        allocator.allocate();
        allocator.allocate();

        assert_eq!(allocator.max_allocated_concurrently(), 5);
    }

    #[test]
    fn test_with_starting_index_and_try_allocate_u32() {
        let mut allocator = FakeSlabAllocator::with_starting_index(5);
        assert_eq!(allocator.total_allocated(), 5);
        assert_eq!(allocator.allocated_count(), 5);
        assert_eq!(allocator.max_allocated_concurrently(), 5);

        let a = allocator.try_allocate_u32();
        let b = allocator.try_allocate_u32();
        assert_eq!(a, Some(5));
        assert_eq!(b, Some(6));
        assert_eq!(allocator.total_allocated(), 7);

        allocator.deallocate(5);
        assert_eq!(allocator.try_allocate_u32(), Some(5));
        assert_eq!(allocator.total_allocated(), 7);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn test_try_allocate_u32_boundary() {
        let mut allocator = FakeSlabAllocator::with_starting_index(u32::MAX as usize);
        assert_eq!(allocator.try_allocate_u32(), Some(u32::MAX));
        assert_eq!(allocator.total_allocated(), u32::MAX as usize + 1);
        assert_eq!(allocator.try_allocate_u32(), None);
        assert_eq!(allocator.total_allocated(), u32::MAX as usize + 1);

        allocator.deallocate(u32::MAX as usize);
        assert_eq!(allocator.try_allocate_u32(), Some(u32::MAX));
    }

    #[test]
    fn test_try_allocate_below_u32_max_boundary() {
        // One slot left below u32::MAX: allocates u32::MAX - 1, then stops without advancing past u32::MAX.
        let mut allocator = FakeSlabAllocator::with_starting_index((u32::MAX - 1) as usize);
        assert_eq!(allocator.try_allocate_below(u32::MAX), Some(u32::MAX - 1));
        assert_eq!(allocator.total_allocated(), u32::MAX as usize);
        assert_eq!(allocator.try_allocate_below(u32::MAX), None);
        assert_eq!(allocator.total_allocated(), u32::MAX as usize);

        // Recycling slot u32::MAX - 1 allows re-allocation below u32::MAX.
        allocator.deallocate((u32::MAX - 1) as usize);
        assert_eq!(allocator.try_allocate_below(u32::MAX), Some(u32::MAX - 1));
        assert_eq!(allocator.try_allocate_below(u32::MAX), None);
        assert_eq!(allocator.total_allocated(), u32::MAX as usize);

        // Starting directly at u32::MAX immediately fails closed without advancing next_free.
        let mut full = FakeSlabAllocator::with_starting_index(u32::MAX as usize);
        assert_eq!(full.try_allocate_below(u32::MAX), None);
        assert_eq!(full.total_allocated(), u32::MAX as usize);

        // Free-list entries >= max_exclusive are never handed out and remain intact.
        let mut small = FakeSlabAllocator::with_starting_index(4);
        assert_eq!(small.try_allocate_below(6), Some(4));
        assert_eq!(small.try_allocate_below(6), Some(5));
        small.deallocate(5);
        assert_eq!(small.try_allocate_below(5), None);
        assert_eq!(small.try_allocate_below(6), Some(5));
    }

    #[test]
    fn test_deallocate_rejects_reserved_below_start() {
        let mut allocator = FakeSlabAllocator::with_starting_index(5);
        for reserved in 0..5 {
            allocator.deallocate(reserved);
            assert!(allocator.is_allocated(reserved));
        }
        assert_eq!(allocator.allocated_count(), 5);
        assert_eq!(allocator.try_allocate_u32(), Some(5));
        assert_eq!(allocator.try_allocate_u32(), Some(6));
        assert_eq!(allocator.total_allocated(), 7);
    }
}

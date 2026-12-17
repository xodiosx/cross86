use core::ffi::c_void;
use core::ptr;

use runtime::callret::{
    CallRetStack, CallRetStackLayout, CallRetStackStorage, GuardedCallRetStackRegion,
    recover_callret_guard_fault,
};
use runtime::context::GuestContext;

use crate::ntdll;

// Windows reserves virtual memory at 64 KiB allocation granularity, while
// hosts such as Apple Silicon macOS (16 KiB) and 64 KiB ARM64 Linux back
// allocations with hardware pages larger than 4 KiB. Using 64 KiB for the
// guard granularity keeps the guard regions on distinct hardware pages from the
// committed stack across 4 KiB, 16 KiB, and 64 KiB hosts without increasing
// committed memory (the 4,095-entry stack + 1 sentinel is 64 KiB).
const GUARD_GRANULARITY: usize = 65536;

#[derive(Debug)]
struct GuardedCallRetStack {
    allocation: *mut c_void,
    usable_len: usize,
    layout: CallRetStackLayout,
}

// The allocation is owned by one EngineThread. Generated code and cache
// invalidation access its contents through raw pointers under the same
// lock-free cache contract as the runtime's heap-backed storage.
unsafe impl Send for GuardedCallRetStack {}
unsafe impl Sync for GuardedCallRetStack {}

impl GuardedCallRetStack {
    fn new() -> Self {
        let region = GuardedCallRetStackRegion::new(GUARD_GRANULARITY)
            .unwrap_or_else(|| panic!("invalid call/return stack guard granularity"));
        let usable_len = region.writable_len();
        let allocation_len = region.allocation_len();
        let allocation = ntdll::reserve(allocation_len)
            .unwrap_or_else(|status| panic!("failed to reserve call/return stack: {status:#x}"));
        let base = region
            .writable_base(allocation as usize)
            .unwrap_or_else(|| panic!("call/return stack base overflow"));
        if let Err(status) = ntdll::commit(base as *mut c_void, usable_len, ntdll::PAGE_READWRITE) {
            let _ = ntdll::free(allocation);
            panic!("failed to commit call/return stack: {status:#x}");
        }

        let layout = region
            .layout(allocation as usize)
            .unwrap_or_else(|| panic!("call/return stack layout overflow"));
        unsafe {
            // SAFETY: the complete writable region was committed above.
            region.initialize(layout);
        }
        Self {
            allocation,
            usable_len,
            layout,
        }
    }
}

impl Drop for GuardedCallRetStack {
    fn drop(&mut self) {
        let _ = ntdll::free(self.allocation);
    }
}

impl CallRetStackStorage for GuardedCallRetStack {
    #[inline]
    fn layout(&self) -> CallRetStackLayout {
        self.layout
    }

    #[inline]
    fn invalidate(&self) {
        unsafe {
            // SAFETY: generated code treats this range as an external lock-free
            // cache. Zeroing can only turn a racing return prediction into a miss.
            ptr::write_bytes(self.layout.base as *mut u8, 0, self.usable_len);
        }
    }
}

#[must_use]
pub(crate) fn guarded_callret_stack() -> CallRetStack {
    CallRetStack::new(GuardedCallRetStack::new())
}

pub(crate) fn recover_guard_fault(
    guest: &mut GuestContext,
    callret_sp: &mut u64,
    fault_address: u64,
) -> bool {
    let Some(reset) = recover_callret_guard_fault(&mut guest.runtime, fault_address) else {
        return false;
    };
    *callret_sp = reset;
    true
}

#[cfg(test)]
mod tests {
    use runtime::callret::{
        CALLRET_STACK_ENTRIES, CALLRET_STACK_ENTRY_SIZE, GuardedCallRetStackRegion,
    };
    use runtime::context::GuestContext;

    use super::{GUARD_GRANULARITY, recover_guard_fault};

    #[test]
    fn lower_guard_fault_resets_the_live_stack_pointer() {
        let mut guest = GuestContext::default();
        guest.runtime.callret_stack_guard_start = 0x1000;
        guest.runtime.callret_stack_base = 0x2000;
        guest.runtime.callret_stack_end = 0x4000;
        guest.runtime.callret_stack_ptr = 0x2000;
        let mut callret_sp = 0x2000;

        assert!(recover_guard_fault(&mut guest, &mut callret_sp, 0x1ff0));
        assert_eq!(callret_sp, 0x4000);
        assert_eq!(guest.runtime.callret_stack_ptr, 0x4000);
        assert!(!recover_guard_fault(&mut guest, &mut callret_sp, 0x2000));
    }

    #[test]
    fn guarded_region_uses_64k_guard_granularity() {
        assert_eq!(GUARD_GRANULARITY, 65536);
        let Some(region) = GuardedCallRetStackRegion::new(GUARD_GRANULARITY) else {
            panic!("valid guard granularity");
        };
        assert_eq!(region.writable_len(), 65536);
        assert_eq!(region.allocation_len(), 65536 * 3);

        let allocation_base = 0x10_0000;
        let Some(layout) = region.layout(allocation_base) else {
            panic!("valid layout");
        };
        assert_eq!(layout.guard_start, 0x10_0000);
        assert_eq!(layout.base, 0x11_0000);
        assert_eq!(
            layout.end,
            layout.base + (CALLRET_STACK_ENTRIES * CALLRET_STACK_ENTRY_SIZE) as u64
        );
        assert_eq!(layout.base - layout.guard_start, 65536);

        let mut guest = GuestContext::default();
        guest.runtime.callret_stack_guard_start = layout.guard_start;
        guest.runtime.callret_stack_base = layout.base;
        guest.runtime.callret_stack_end = layout.end;
        guest.runtime.callret_stack_ptr = layout.base;
        let mut callret_sp = layout.base;

        assert!(recover_guard_fault(
            &mut guest,
            &mut callret_sp,
            layout.base - 16
        ));
        assert_eq!(callret_sp, layout.end);
        assert!(recover_guard_fault(
            &mut guest,
            &mut callret_sp,
            layout.guard_start
        ));
        assert!(!recover_guard_fault(
            &mut guest,
            &mut callret_sp,
            layout.guard_start - 16
        ));
        assert!(!recover_guard_fault(
            &mut guest,
            &mut callret_sp,
            layout.base
        ));
    }
}

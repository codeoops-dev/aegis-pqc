//! Secure secret memory primitives: automatic `ZeroizeOnDrop` + OS RAM locking
//! (`VirtualLock` on Windows, `mlock` on Unix when the `std` feature is enabled)
//! to prevent sensitive key material from being swapped to disk.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Fixed-size secret byte array that automatically wipes itself on drop and
/// never leaks its contents in `Debug` output.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes<const N: usize>([u8; N]);

impl<const N: usize> SecretBytes<N> {
    #[inline]
    pub fn new(bytes: [u8; N]) -> Self {
        Self(bytes)
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes<{}>([REDACTED])", N)
    }
}

/// Heap-pinned secret buffer locked in physical RAM (preventing swap-to-disk
/// when `std` is enabled) and zeroized before unlocking on drop.
pub struct LockedSecret<const N: usize> {
    inner: Box<[u8; N]>,
    locked: bool,
}

impl<const N: usize> LockedSecret<N> {
    /// Creates a new `LockedSecret` and attempts to pin its backing page in RAM.
    pub fn new(mut bytes: [u8; N]) -> Self {
        let mut boxed = Box::new(bytes);
        // Wipe stack copy immediately.
        bytes.zeroize();
        let locked = os_lock_memory(boxed.as_mut_ptr(), N);
        Self {
            inner: boxed,
            locked,
        }
    }

    /// Returns `true` if the OS memory lock (`VirtualLock`/`mlock`) succeeded.
    #[inline]
    pub fn is_os_locked(&self) -> bool {
        self.locked
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8; N] {
        &self.inner
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        self.inner.as_slice()
    }
}

impl<const N: usize> Drop for LockedSecret<N> {
    fn drop(&mut self) {
        self.inner.zeroize();
        if self.locked {
            os_unlock_memory(self.inner.as_mut_ptr(), N);
        }
    }
}

impl<const N: usize> fmt::Debug for LockedSecret<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LockedSecret<{}>([REDACTED], os_locked={})",
            N, self.locked
        )
    }
}

/// Variable-length secret buffer pinned in physical RAM (`VirtualLock` / `mlock`)
/// for PQC private keys (ML-KEM decapsulation keys, ML-DSA / SLH-DSA signing keys).
/// Automatically zeroizes all bytes before unlocking and freeing on drop.
pub struct LockedVec {
    inner: Box<[u8]>,
    locked: bool,
}

impl LockedVec {
    /// Takes ownership of `vec`, moves its bytes into an OS-locked boxed slice,
    /// and wipes the temporary `Vec` buffer.
    pub fn from_vec(mut vec: Vec<u8>) -> Self {
        let mut boxed = vec.clone().into_boxed_slice();
        vec.zeroize();
        let locked = if boxed.is_empty() {
            false
        } else {
            os_lock_memory(boxed.as_mut_ptr(), boxed.len())
        };
        Self {
            inner: boxed,
            locked,
        }
    }

    pub fn empty() -> Self {
        Self {
            inner: Box::new([]),
            locked: false,
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    #[inline]
    pub fn is_os_locked(&self) -> bool {
        self.locked
    }
}

impl Drop for LockedVec {
    fn drop(&mut self) {
        self.inner.zeroize();
        if self.locked && !self.inner.is_empty() {
            os_unlock_memory(self.inner.as_mut_ptr(), self.inner.len());
        }
    }
}

impl fmt::Debug for LockedVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "LockedVec(len={}, [REDACTED], os_locked={})",
            self.inner.len(),
            self.locked
        )
    }
}

#[cfg(all(feature = "std", target_os = "windows"))]
fn os_lock_memory(ptr: *mut u8, len: usize) -> bool {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualLock(lp_address: *mut core::ffi::c_void, dw_size: usize) -> i32;
    }
    if len == 0 {
        return false;
    }
    // SAFETY: `ptr` points to a valid heap allocation of `len` bytes.
    unsafe { VirtualLock(ptr as *mut core::ffi::c_void, len) != 0 }
}

#[cfg(all(feature = "std", target_os = "windows"))]
fn os_unlock_memory(ptr: *mut u8, len: usize) {
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn VirtualUnlock(lp_address: *mut core::ffi::c_void, dw_size: usize) -> i32;
    }
    if len > 0 {
        // SAFETY: `ptr` was previously locked by `VirtualLock`.
        unsafe {
            let _ = VirtualUnlock(ptr as *mut core::ffi::c_void, len);
        }
    }
}

#[cfg(all(feature = "std", unix))]
fn os_lock_memory(ptr: *mut u8, len: usize) -> bool {
    unsafe extern "C" {
        fn mlock(addr: *const core::ffi::c_void, len: usize) -> i32;
    }
    if len == 0 {
        return false;
    }
    unsafe { mlock(ptr as *const core::ffi::c_void, len) == 0 }
}

#[cfg(all(feature = "std", unix))]
fn os_unlock_memory(ptr: *mut u8, len: usize) {
    unsafe extern "C" {
        fn munlock(addr: *const core::ffi::c_void, len: usize) -> i32;
    }
    if len > 0 {
        unsafe {
            let _ = munlock(ptr as *const core::ffi::c_void, len);
        }
    }
}

#[cfg(not(all(feature = "std", any(target_os = "windows", unix))))]
fn os_lock_memory(_ptr: *mut u8, _len: usize) -> bool {
    false
}

#[cfg(not(all(feature = "std", any(target_os = "windows", unix))))]
fn os_unlock_memory(_ptr: *mut u8, _len: usize) {}

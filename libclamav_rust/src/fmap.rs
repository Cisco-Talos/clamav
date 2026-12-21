/*
 *  Rust interface for libclamav FMap module
 *
 *  Copyright (C) 2023-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *
 *  Authors: Micah Snyder
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

use std::{convert::TryFrom, ops::Deref};

use log::debug;

use crate::{sys, util::str_from_ptr};

/// Error enumerates all possible errors returned by this library.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("Invalid parameter: {0}")]
    InvalidParameter(String),

    #[error("{0} parameter is NULL")]
    NullParam(&'static str),

    #[error("Offset {0} and length {1} not contained in FMap of size {2}")]
    NotContained(usize, usize, usize),

    #[error("FMap pointer not initialized: {0}")]
    UninitializedPtr(&'static str),

    #[error("Attempted to create Rust FMap interface from NULL pointer")]
    Null,
}

#[derive(PartialEq, Eq, Hash, Debug)]
pub struct FMap {
    fmap_ptr: *mut sys::cl_fmap_t,
}

impl TryFrom<*mut sys::cl_fmap_t> for FMap {
    type Error = Error;

    fn try_from(value: *mut sys::cl_fmap_t) -> Result<Self, Self::Error> {
        if value.is_null() {
            return Err(Error::Null);
        }

        Ok(FMap { fmap_ptr: value })
    }
}

/// A borrowed range whose pages remain pinned until the guard is dropped.
pub(crate) struct FMapRange<'a> {
    map: &'a FMap,
    at: usize,
    bytes: &'a [u8],
    unneed: unsafe extern "C" fn(*mut sys::cl_fmap_t, usize, usize),
}

impl Deref for FMapRange<'_> {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        self.bytes
    }
}

impl AsRef<[u8]> for FMapRange<'_> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

impl Drop for FMapRange<'_> {
    fn drop(&mut self) {
        // This guard owns exactly one successful need() for this map and range.
        unsafe { (self.unneed)(self.map.fmap_ptr, self.at, self.bytes.len()) };
    }
}

impl FMap {
    /// Pin the requested range for the duration of the returned guard.
    pub(crate) fn need_off(&self, at: usize, len: usize) -> Result<FMapRange<'_>, Error> {
        let fmap_size = self.len();
        if len == 0
            || len > isize::MAX as usize
            || at.checked_add(len).is_none_or(|end| end > fmap_size)
        {
            return Err(Error::NotContained(at, len, fmap_size));
        }
        let need = unsafe { (*self.fmap_ptr).need }.ok_or(Error::UninitializedPtr("need()"))?;
        let unneed = unsafe { (*self.fmap_ptr).unneed_off }
            .ok_or(Error::UninitializedPtr("unneed_off()"))?;
        let ptr = unsafe { need(self.fmap_ptr, at, len, 1) }.cast::<u8>();
        if ptr.is_null() {
            debug!("need_off at {at} len {len} for fmap size {fmap_size} returned NULL");
            return Err(Error::NotContained(at, len, fmap_size));
        }

        // The callback pins the complete range. The public slice borrow is tied
        // to the guard through Deref and AsRef, so it cannot outlive the pin.
        let bytes = unsafe { std::slice::from_raw_parts(ptr, len) };
        Ok(FMapRange {
            map: self,
            at,
            bytes,
            unneed,
        })
    }

    pub fn len(&self) -> usize {
        unsafe { (*self.fmap_ptr).len }
    }

    pub fn is_empty(&self) -> bool {
        unsafe { (*self.fmap_ptr).len == 0 }
    }

    pub fn as_ptr(&self) -> *mut sys::cl_fmap_t {
        self.fmap_ptr
    }

    pub fn name(&self) -> &'static str {
        unsafe {
            str_from_ptr((*self.fmap_ptr).name)
                .unwrap_or(Some("<invalid-utf8>"))
                .unwrap_or("<unnamed>")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        cell::Cell,
        ffi::c_void,
        panic::{AssertUnwindSafe, catch_unwind},
    };

    unsafe extern "C" fn need(
        map: *mut sys::cl_fmap_t,
        offset: usize,
        len: usize,
        lock: i32,
    ) -> *const c_void {
        let map = unsafe { &mut *map };
        if map.handle_is_fd || lock != 1 || offset != 1 || len != 2 {
            return std::ptr::null();
        }
        let pins = unsafe { &*map.handle.cast::<Cell<usize>>() };
        pins.set(pins.get() + 1);
        unsafe { map.data.cast::<u8>().add(offset).cast() }
    }

    unsafe extern "C" fn unneed(map: *mut sys::cl_fmap_t, offset: usize, len: usize) {
        let map = unsafe { &mut *map };
        let pins = unsafe { &*map.handle.cast::<Cell<usize>>() };
        pins.set(pins.get() - 1);
        map.offset = offset;
        map.mtime = len as u64;
    }

    #[test]
    fn fmap_range_unpins_on_drop_and_unwind() {
        // All-zero fields are valid for the C layout. The callbacks touch only
        // the fields initialized here and the associated pin count.
        let pin_count = Cell::new(0usize);
        let mut raw: sys::cl_fmap_t = unsafe { std::mem::zeroed() };
        raw.handle = std::ptr::from_ref(&pin_count).cast_mut().cast();
        raw.data = b"test".as_ptr().cast();
        raw.len = 4;
        raw.need = Some(need);
        raw.unneed_off = Some(unneed);
        let fmap = FMap::try_from(&raw mut raw).unwrap();

        {
            let first = fmap.need_off(1, 2).unwrap();
            let second = fmap.need_off(1, 2).unwrap();
            assert_eq!(&*first, b"es");
            assert_eq!(&*second, b"es");
            assert_eq!(pin_count.get(), 2);
            drop(first);
            assert_eq!(pin_count.get(), 1);
        }
        assert_eq!(pin_count.get(), 0);
        assert_eq!(raw.offset, 1);
        assert_eq!(raw.mtime, 2);

        let panic = catch_unwind(AssertUnwindSafe(|| {
            let _locked = fmap.need_off(1, 2).unwrap();
            panic!("exercise range cleanup");
        }));
        assert!(panic.is_err());
        assert_eq!(pin_count.get(), 0);

        raw.handle_is_fd = true;
        raw.offset = 0;
        assert!(fmap.need_off(1, 2).is_err());
        assert!(fmap.need_off(usize::MAX, 2).is_err());
        assert_eq!(pin_count.get(), 0);
        assert_eq!(raw.offset, 0);
    }
}

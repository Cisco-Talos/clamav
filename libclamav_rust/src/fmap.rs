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

use std::convert::TryFrom;

use log::{debug, error};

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

    #[error("Failed to allocate an FMap read buffer")]
    Allocation,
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

impl<'a> FMap {
    /// Copy an exact range without retaining an FMap page lock.
    pub fn read_owned(&self, at: usize, len: usize) -> Result<Vec<u8>, Error> {
        let size = self.len();
        if at > size || len > size - at {
            return Err(Error::NotContained(at, len, size));
        }
        let mut output = Vec::new();
        output
            .try_reserve_exact(len)
            .map_err(|_| Error::Allocation)?;
        if len == 0 {
            return Ok(output);
        }
        let need = unsafe { (*self.fmap_ptr).need }.ok_or(Error::UninitializedPtr("need()"))?;
        // The returned pointer stays valid until the next fmap operation.
        // Copy it immediately, before any further access to this fmap.
        let ptr = unsafe { need(self.fmap_ptr, at, len, 0) } as *const u8;
        if ptr.is_null() {
            return Err(Error::NotContained(at, len, size));
        }
        output.extend_from_slice(unsafe { std::slice::from_raw_parts(ptr, len) });
        Ok(output)
    }

    /// Simple wrapper around C FMAP module's fmap.need() method.
    pub fn need_off(&'a self, at: usize, len: usize) -> Result<&'a [u8], Error> {
        // Get the need() method function pointer from the fmap.
        let need_fn = match unsafe { *self.fmap_ptr }.need {
            Some(ptr) => ptr,
            None => return Err(Error::UninitializedPtr("need()")),
        };

        let ptr: *const u8 = unsafe { need_fn(self.fmap_ptr, at, len, 1) } as *const u8;

        if ptr.is_null() {
            let fmap_size = unsafe { *self.fmap_ptr }.len;
            debug!(
                "need_off at {:?} len {:?} for fmap size {:?} returned NULL",
                at, len, fmap_size
            );
            return Err(Error::NotContained(at, len, fmap_size));
        }

        let slice: &[u8] = unsafe { std::slice::from_raw_parts(ptr, len) };

        Ok(slice)
    }

    pub fn len(&self) -> usize {
        unsafe { (*self.fmap_ptr).len }
    }

    pub fn is_empty(&self) -> bool {
        unsafe { (*self.fmap_ptr).len == 0 }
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
    use std::ffi::c_void;

    unsafe extern "C" fn need(
        map: *mut sys::fmap_t,
        offset: usize,
        _len: usize,
        lock: i32,
    ) -> *const c_void {
        assert_eq!(lock, 0);
        unsafe { ((*map).data as *const u8).add(offset).cast() }
    }

    #[test]
    fn read_owned_checks_ranges_and_copies_without_locking() {
        let bytes = b"example";
        let mut raw: sys::cl_fmap_t = unsafe { std::mem::zeroed() };
        raw.len = bytes.len();
        raw.data = bytes.as_ptr().cast();
        raw.need = Some(need);
        let map = FMap::try_from(&mut raw as *mut _).unwrap();

        assert_eq!(map.read_owned(2, 3).unwrap(), b"amp");
        assert_eq!(map.read_owned(bytes.len(), 0).unwrap(), b"");
        assert!(map.read_owned(bytes.len(), 1).is_err());
        assert!(map.read_owned(usize::MAX, 2).is_err());
        raw.need = None;
        assert!(matches!(
            map.read_owned(0, 1),
            Err(Error::UninitializedPtr(_))
        ));
    }
}

/*
 * Shared scan context access and temporary-file ownership for archive scanners.
 *
 * Copyright (C) 2026 Cisco Systems, Inc. and/or its affiliates.
 * SPDX-License-Identifier: GPL-2.0-only
 */

use std::{
    ffi::{c_char, c_int, c_void, CStr},
    marker::PhantomData,
    ptr::{self, NonNull},
};

use crate::{
    fmap::FMap,
    sys::{
        cl_error_t, cl_error_t_CL_EUNLINK, cl_error_t_CL_EWRITE, cl_error_t_CL_SUCCESS, cli_ctx,
    },
    util::{check_scan_limits, scan_archive_metadata},
};

const LAYER_ATTRIBUTES_NONE: u32 = 0;

unsafe extern "C" {
    fn cli_gentempfd(dir: *const c_char, name: *mut *mut c_char, fd: *mut c_int) -> cl_error_t;
    fn cli_magic_scan_desc(
        desc: c_int,
        filepath: *const c_char,
        ctx: *mut cli_ctx,
        name: *const c_char,
        attributes: u32,
    ) -> cl_error_t;
    fn cli_unlink(pathname: *const c_char) -> cl_error_t;
    fn cli_writen(fd: c_int, buffer: *const c_void, count: usize) -> usize;
    fn cli_append_potentially_unwanted(ctx: *mut cli_ctx, virname: *const c_char) -> cl_error_t;
}

pub(crate) struct ScanContext<'scan> {
    ctx: NonNull<cli_ctx>,
    fmap: FMap,
    lifetime: PhantomData<&'scan mut cli_ctx>,
}

impl ScanContext<'_> {
    /// Borrow the current archive layer for the duration of a scanner call.
    ///
    /// # Safety
    ///
    /// A non-null context must point to the live, initialized context supplied
    /// by libclamav for this call. The context and its current map, engine,
    /// options and any configured temporary directory must remain valid for
    /// the borrow. The caller must not access the context concurrently. C
    /// child scans may temporarily change the active layer and restore it
    /// before returning.
    pub(crate) unsafe fn new(ctx: *mut cli_ctx) -> Option<Self> {
        let ctx = NonNull::new(ctx)?;
        // Read the fields without holding a Rust reference across a C call.
        let raw = ctx.as_ptr();
        let fmap = FMap::try_from(unsafe { (*raw).fmap }).ok()?;
        if unsafe { (*raw).engine.is_null() || (*raw).options.is_null() } {
            return None;
        }
        Some(Self {
            ctx,
            fmap,
            lifetime: PhantomData,
        })
    }

    pub(crate) fn fmap(&self) -> &FMap {
        &self.fmap
    }

    pub(crate) fn check_limits(&self, module: &str, output_size: u64) -> cl_error_t {
        unsafe { check_scan_limits(module, self.ctx.as_ptr(), output_size, 0, 0) }
    }

    pub(crate) fn heuristic_enabled(&self, flag: u32) -> bool {
        unsafe { (*(*self.ctx.as_ptr()).options).heuristic & flag != 0 }
    }

    pub(crate) fn append_heuristic(&self, name: &'static CStr) -> cl_error_t {
        unsafe { cli_append_potentially_unwanted(self.ctx.as_ptr(), name.as_ptr()) }
    }

    pub(crate) fn scan_metadata(
        &self,
        name: &str,
        size: usize,
        encrypted: bool,
        filepos: usize,
        crc: i32,
    ) -> cl_error_t {
        // A compression block's packed size cannot be attributed to one member.
        unsafe { scan_archive_metadata(self.ctx.as_ptr(), name, 0, size, encrypted, filepos, crc) }
    }

    pub(crate) fn temp_file(&self) -> Result<TempFile, cl_error_t> {
        let mut path = ptr::null_mut();
        let mut fd = -1;
        let raw = self.ctx.as_ptr();
        let result = unsafe { cli_gentempfd((*raw).this_layer_tmpdir, &mut path, &mut fd) };
        if result != cl_error_t_CL_SUCCESS {
            return Err(result);
        }
        Ok(TempFile {
            fd,
            path,
            keep: unsafe { (*(*raw).engine).keeptmp != 0 },
        })
    }
}

// On Windows this owns a CRT descriptor, not just its underlying OS handle.
pub(crate) struct TempFile {
    fd: c_int,
    path: *mut c_char,
    keep: bool,
}

impl TempFile {
    pub(crate) fn write_all(&self, bytes: &[u8]) -> Result<(), cl_error_t> {
        if bytes.is_empty() {
            return Ok(());
        }
        let written = unsafe { cli_writen(self.fd, bytes.as_ptr().cast(), bytes.len()) };
        if written == bytes.len() {
            Ok(())
        } else {
            Err(cl_error_t_CL_EWRITE)
        }
    }

    /// Scan the file, then release it. Return both results so the caller can
    /// preserve a decode or scan result over a cleanup error.
    pub(crate) fn scan(
        mut self,
        context: &ScanContext<'_>,
        name: Option<&CStr>,
    ) -> (cl_error_t, cl_error_t) {
        let result = unsafe {
            cli_magic_scan_desc(
                self.fd,
                self.path,
                context.ctx.as_ptr(),
                name.map_or(ptr::null(), CStr::as_ptr),
                LAYER_ATTRIBUTES_NONE,
            )
        };
        (result, self.cleanup())
    }

    fn cleanup(&mut self) -> cl_error_t {
        if self.fd >= 0 {
            unsafe { libc::close(self.fd) };
            self.fd = -1;
        }
        if self.path.is_null() {
            return cl_error_t_CL_SUCCESS;
        }
        let result = if self.keep || unsafe { cli_unlink(self.path) } == cl_error_t_CL_SUCCESS {
            cl_error_t_CL_SUCCESS
        } else {
            cl_error_t_CL_EUNLINK
        };
        unsafe { libc::free(self.path.cast()) };
        self.path = ptr::null_mut();
        result
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        self.cleanup();
    }
}

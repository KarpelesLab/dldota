//! Calls whose arguments or results don't all travel in integer registers:
//! the trampolines must pass them through untouched on every architecture
//! (stack arguments, variadic calls, floating-point results, structs
//! returned in memory).

mod common;

use std::ffi::{CStr, c_char, c_double, c_int, c_long};

use common::{context, global, sym};

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
struct DivT {
    quot: c_int,
    rem: c_int,
}

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
struct LDivT {
    quot: c_long,
    rem: c_long,
}

type Snprintf = unsafe extern "C" fn(*mut c_char, usize, *const c_char, ...) -> c_int;

#[test]
fn floating_point_result() {
    let ctx = context();
    let libc = global(&ctx);
    // SAFETY: signature from stdlib.h.
    let strtod = unsafe {
        sym::<unsafe extern "C" fn(*const c_char, *mut *mut c_char) -> c_double>(&libc, c"strtod")
    };
    let mut end = std::ptr::null_mut();
    let text = c"-1234.5e-1 tail";
    // SAFETY: a valid string and out pointer.
    let value = unsafe { strtod(text.as_ptr(), &mut end) };
    assert_eq!(value, -123.45);
    // SAFETY: strtod points `end` into `text`.
    assert_eq!(unsafe { CStr::from_ptr(end) }, c" tail");
}

#[test]
fn struct_results() {
    let ctx = context();
    let libc = global(&ctx);
    // SAFETY: signatures from stdlib.h.
    let (div, ldiv) = unsafe {
        (
            sym::<unsafe extern "C" fn(c_int, c_int) -> DivT>(&libc, c"div"),
            sym::<unsafe extern "C" fn(c_long, c_long) -> LDivT>(&libc, c"ldiv"),
        )
    };
    // SAFETY: plain arithmetic.
    unsafe {
        assert_eq!(div(-17, 5), DivT { quot: -3, rem: -2 });
        assert_eq!(
            ldiv(1_000_003, 10),
            LDivT {
                quot: 100_000,
                rem: 3
            }
        );
    }
}

#[test]
fn variadic_with_stack_arguments() {
    let ctx = context();
    let libc = global(&ctx);
    // SAFETY: signature from stdio.h.
    let snprintf = unsafe { sym::<Snprintf>(&libc, c"snprintf") };
    let mut buf = [0 as c_char; 128];
    // More arguments than any ABI passes in registers, mixing integers,
    // pointers and doubles.
    // SAFETY: the format matches the arguments, and `buf` is large enough.
    let n = unsafe {
        snprintf(
            buf.as_mut_ptr(),
            buf.len(),
            c"%d %s %.2f %ld %d %.1f %d %d %d %lld %d %s".as_ptr(),
            1 as c_int,
            c"two".as_ptr(),
            3.25 as c_double,
            4 as c_long,
            5 as c_int,
            6.5 as c_double,
            7 as c_int,
            8 as c_int,
            9 as c_int,
            10_000_000_000i64,
            11 as c_int,
            c"twelve".as_ptr(),
        )
    };
    // SAFETY: snprintf NUL-terminated the buffer.
    let out = unsafe { CStr::from_ptr(buf.as_ptr()) };
    assert_eq!(out, c"1 two 3.25 4 5 6.5 7 8 9 10000000000 11 twelve");
    assert_eq!(n as usize, out.count_bytes());
}

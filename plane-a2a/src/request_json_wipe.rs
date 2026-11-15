// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane's in-place wipes of plain bytes and text: one bulk fill each, kept apart from the
//! request tree so a target that wipes generated messages (`tests/typed_custody.rs`) takes these
//! alone.

/// WIPE `bytes`: one bulk zero fill the compiler may not remove ([`zeroize::optimization_barrier`]
/// observes the wiped memory afterwards, as the zeroize crate documents for non-volatile wipes).
/// The same guarantee as `Zeroize` on a byte slice, whose volatile writes go one byte at a time:
/// wiping the 64-256 KiB records scratches one relayed task-opening unit lends the host took
/// ~1.1 ms of its ~1.3 ms that way (`benches/relay.rs`, `send_task`), ~20 us as one fill.
pub(crate) fn wipe_bytes(bytes: &mut [u8]) {
    bytes.fill(0);
    zeroize::optimization_barrier(bytes);
}

/// [`wipe_bytes`] the spare capacity past `bytes`' length, as `Zeroize` on a `Vec` does (a host may
/// have written anywhere in a buffer it was lent).
pub(crate) fn wipe_spare(bytes: &mut Vec<u8>) {
    let spare = bytes.spare_capacity_mut();
    spare.fill(std::mem::MaybeUninit::new(0));
    zeroize::optimization_barrier(spare);
}

pub(crate) fn wipe_string(value: &mut String) {
    #[cfg(test)]
    crate::tests::request_custody_probe::observe(false, value);

    // The String's own allocation, wiped in place as bytes (one bulk fill, not one volatile
    // write per byte) and kept by `value`, as `Zeroize` on a String keeps it.
    let mut bytes = std::mem::take(value).into_bytes();
    wipe_bytes(&mut bytes);
    #[cfg(test)]
    {
        *value = String::from_utf8(bytes).expect("zero bytes are UTF-8");
        crate::tests::request_custody_probe::observe(true, value);
        bytes = std::mem::take(value).into_bytes();
    }
    wipe_spare(&mut bytes);
    bytes.clear();
    *value = String::from_utf8(bytes).unwrap_or_default();
}

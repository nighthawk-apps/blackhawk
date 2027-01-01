//! C ABI so Kotlin JNA / Swift `dlsym` can drive the engine without a UniFFI
//! UDL regen (checksums on the checked-in bindings stay valid).

use std::os::raw::{c_char, c_int, c_uchar};

use super::types::{HEADER_LEN, MAX_PAYLOAD, SENDER_LEN};
use super::{
    clear_bulk_tcp_override, mesh_ingest_link_bytes, mesh_last_gateway_peer, mesh_neighbor_down,
    mesh_neighbor_up, mesh_peer_id, mesh_pop_events_json, mesh_publish_dag, mesh_pump_gateway,
    mesh_record_bulk_bytes, mesh_request_dag_sync, mesh_set_gateway_eligible,
    mesh_set_os_power_state, mesh_status, mesh_submit_bulk_join, mesh_submit_bulk_offer,
    mesh_submit_lwd_ctrl, mesh_wipe, set_bulk_tcp_override, start_mesh, stop_mesh,
};

/// Longest encoded mesh frame the C ABI will copy from a caller buffer.
///
/// A directed frame is `HEADER_LEN` plus an 8-byte recipient plus `MAX_PAYLOAD`.
const MAX_MESH_ABI_INGEST_BYTES: usize = HEADER_LEN + SENDER_LEN + MAX_PAYLOAD;

/// Longest lightwallet control body the C ABI will copy from a caller buffer.
const MAX_MESH_ABI_LWD_CTRL_BYTES: usize = MAX_PAYLOAD;

/// Longest bulk-transfer PSK the C ABI will copy from a caller buffer.
const MAX_MESH_ABI_PSK_BYTES: usize = 256;

/// Longest DAG event payload the C ABI will copy from a caller buffer.
const MAX_MESH_ABI_DAG_BYTES: usize = MAX_PAYLOAD;

/// Borrow caller bytes only after `len` is non-negative and at most `max`.
///
/// The length check runs before `from_raw_parts`, so an oversized `len` cannot
/// make the ABI read or allocate past the cap.
fn abi_caller_bytes<'a>(ptr: *const c_uchar, len: c_int, max: usize) -> Result<&'a [u8], c_int> {
    if ptr.is_null() || len < 0 {
        return Err(-2);
    }
    let n = len as usize;
    if n > max {
        return Err(-2);
    }
    Ok(unsafe { std::slice::from_raw_parts(ptr, n) })
}

fn copy_bytes(dst: *mut c_uchar, cap: c_int, src: &[u8]) -> c_int {
    if dst.is_null() {
        return -2;
    }
    if cap < 0 || (cap as usize) < src.len() {
        return -3;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(src.as_ptr(), dst, src.len());
    }
    src.len() as c_int
}

fn abi_catch(ctx: &'static str, f: impl FnOnce() -> c_int) -> c_int {
    crate::panic_fence::catch_string(ctx, || Ok(f())).unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn nh_mesh_start() -> c_int {
    abi_catch("nh_mesh_start", || match start_mesh() {
        Ok(()) => 0,
        Err(_) => -1,
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_stop() -> c_int {
    abi_catch("nh_mesh_stop", || match stop_mesh() {
        Ok(()) => 0,
        Err(_) => -1,
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_set_gateway_eligible(opt_in: c_int) -> c_int {
    abi_catch(
        "nh_mesh_set_gateway_eligible",
        || match mesh_set_gateway_eligible(opt_in != 0) {
            Ok(()) => 0,
            Err(_) => -1,
        },
    )
}

#[no_mangle]
pub extern "C" fn nh_mesh_set_os_power_state(
    foreground: c_int,
    charging: c_int,
    unmetered: c_int,
) -> c_int {
    abi_catch(
        "nh_mesh_set_os_power_state",
        || match mesh_set_os_power_state(foreground != 0, charging != 0, unmetered != 0) {
            Ok(()) => 0,
            Err(_) => -1,
        },
    )
}

#[no_mangle]
pub extern "C" fn nh_mesh_ingest_link_bytes(ptr: *const c_uchar, len: c_int) -> c_int {
    abi_catch("nh_mesh_ingest_link_bytes", || {
        let bytes = match abi_caller_bytes(ptr, len, MAX_MESH_ABI_INGEST_BYTES) {
            Ok(bytes) => bytes,
            Err(code) => return code,
        };
        match mesh_ingest_link_bytes(bytes.to_vec()) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_pop_outbound(ptr: *mut c_uchar, cap: c_int) -> c_int {
    abi_catch("nh_mesh_pop_outbound", || {
        if ptr.is_null() {
            return -2;
        }
        if cap < 0 {
            return -3;
        }
        match super::mesh_pop_one_outbound_if_fits(cap as usize) {
            Ok(Some(frame)) => copy_bytes(ptr, cap, &frame),
            Ok(None) => 0,
            Err(_) => -3,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_status(ptr: *mut c_uchar, cap: c_int) -> c_int {
    abi_catch("nh_mesh_status", || {
        copy_bytes(ptr, cap, mesh_status().as_bytes())
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_peer_id(ptr: *mut c_uchar, cap: c_int) -> c_int {
    abi_catch("nh_mesh_peer_id", || copy_bytes(ptr, cap, &mesh_peer_id()))
}

#[no_mangle]
pub extern "C" fn nh_mesh_last_gateway_peer(ptr: *mut c_uchar, cap: c_int) -> c_int {
    abi_catch(
        "nh_mesh_last_gateway_peer",
        || match mesh_last_gateway_peer() {
            Some(id) => copy_bytes(ptr, cap, &id),
            None => 0,
        },
    )
}

#[no_mangle]
pub extern "C" fn nh_mesh_submit_lwd_ctrl(
    dest: *const c_uchar,
    method: *const c_char,
    body: *const c_uchar,
    body_len: c_int,
    corr_out: *mut c_uchar,
) -> c_int {
    abi_catch("nh_mesh_submit_lwd_ctrl", || {
        if dest.is_null() || method.is_null() {
            return -2;
        }
        let mut dest_id = [0u8; 8];
        unsafe {
            dest_id.copy_from_slice(std::slice::from_raw_parts(dest, 8));
        }
        let method = unsafe { std::ffi::CStr::from_ptr(method) }
            .to_str()
            .unwrap_or("");
        let body = if body_len == 0 {
            Vec::new()
        } else {
            match abi_caller_bytes(body, body_len, MAX_MESH_ABI_LWD_CTRL_BYTES) {
                Ok(slice) => slice.to_vec(),
                Err(rc) => return rc,
            }
        };
        match mesh_submit_lwd_ctrl(dest_id, method, &body) {
            Ok(corr) => {
                if !corr_out.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(corr.as_ptr(), corr_out, 16);
                    }
                }
                0
            }
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_pump_gateway() -> c_int {
    abi_catch("nh_mesh_pump_gateway", || {
        mesh_pump_gateway();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_pop_events_json(ptr: *mut c_uchar, cap: c_int) -> c_int {
    abi_catch("nh_mesh_pop_events_json", || {
        copy_bytes(ptr, cap, mesh_pop_events_json().as_bytes())
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_wipe() -> c_int {
    abi_catch("nh_mesh_wipe", || match mesh_wipe() {
        Ok(()) => 0,
        Err(_) => -1,
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_submit_bulk_join(dest: *const c_uchar, corr_out: *mut c_uchar) -> c_int {
    abi_catch("nh_mesh_submit_bulk_join", || {
        if dest.is_null() {
            return -2;
        }
        let mut dest_id = [0u8; 8];
        unsafe {
            dest_id.copy_from_slice(std::slice::from_raw_parts(dest, 8));
        }
        match mesh_submit_bulk_join(dest_id) {
            Ok(corr) => {
                if !corr_out.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(corr.as_ptr(), corr_out, 16);
                    }
                }
                0
            }
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_submit_bulk_offer(
    dest: *const c_uchar,
    kind: c_int,
    port: c_int,
    ssid: *const c_char,
    psk: *const c_uchar,
    psk_len: c_int,
    session_id: *const c_uchar,
) -> c_int {
    abi_catch("nh_mesh_submit_bulk_offer", || {
        if dest.is_null() || ssid.is_null() {
            return -2;
        }
        let mut dest_id = [0u8; 8];
        unsafe {
            dest_id.copy_from_slice(std::slice::from_raw_parts(dest, 8));
        }
        let ssid = unsafe { std::ffi::CStr::from_ptr(ssid) }
            .to_str()
            .unwrap_or("");
        let Ok(port_u16) = u16::try_from(port) else {
            return -2;
        };
        let Ok(kind_u8) = u8::try_from(kind) else {
            return -2;
        };
        let psk = if psk_len == 0 {
            Vec::new()
        } else {
            match abi_caller_bytes(psk, psk_len, MAX_MESH_ABI_PSK_BYTES) {
                Ok(slice) => slice.to_vec(),
                Err(rc) => return rc,
            }
        };
        let mut sid = [0u8; 16];
        if !session_id.is_null() {
            unsafe {
                sid.copy_from_slice(std::slice::from_raw_parts(session_id, 16));
            }
        }
        match mesh_submit_bulk_offer(dest_id, kind_u8, port_u16, ssid, &psk, sid) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_set_bulk_tcp(host: *const c_char, port: c_int) -> c_int {
    abi_catch("nh_mesh_set_bulk_tcp", || {
        if host.is_null() || port <= 0 || port > 65535 {
            clear_bulk_tcp_override();
            return 0;
        }
        let host = unsafe { std::ffi::CStr::from_ptr(host) }
            .to_str()
            .unwrap_or("");
        if host.is_empty() {
            clear_bulk_tcp_override();
            return 0;
        }
        match set_bulk_tcp_override(Some(host.to_string()), port as u16) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_record_bulk_bytes(n: u64) -> c_int {
    abi_catch("nh_mesh_record_bulk_bytes", || {
        if mesh_record_bulk_bytes(n) {
            1
        } else {
            0
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_publish_dag(ptr: *const c_uchar, len: c_int) -> c_int {
    abi_catch("nh_mesh_publish_dag", || {
        let bytes = match abi_caller_bytes(ptr, len, MAX_MESH_ABI_DAG_BYTES) {
            Ok(slice) => slice,
            Err(rc) => return rc,
        };
        match mesh_publish_dag(bytes.to_vec()) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_request_dag_sync() -> c_int {
    abi_catch("nh_mesh_request_dag_sync", || {
        match mesh_request_dag_sync() {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_neighbor_up(dest: *const c_uchar) -> c_int {
    abi_catch("nh_mesh_neighbor_up", || {
        if dest.is_null() {
            return -2;
        }
        let mut dest_id = [0u8; 8];
        unsafe {
            dest_id.copy_from_slice(std::slice::from_raw_parts(dest, 8));
        }
        match mesh_neighbor_up(dest_id) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_neighbor_down(dest: *const c_uchar) -> c_int {
    abi_catch("nh_mesh_neighbor_down", || {
        if dest.is_null() {
            return -2;
        }
        let mut dest_id = [0u8; 8];
        unsafe {
            dest_id.copy_from_slice(std::slice::from_raw_parts(dest, 8));
        }
        match mesh_neighbor_down(dest_id) {
            Ok(()) => 0,
            Err(_) => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_pop_inbound_event(
    id_out: *mut c_uchar,
    ptr: *mut c_uchar,
    cap: c_int,
) -> c_int {
    abi_catch("nh_mesh_pop_inbound_event", || {
        if ptr.is_null() {
            return -2;
        }
        if cap < 0 {
            return -3;
        }
        match super::mesh_pop_inbound_event_if_fits(cap as usize) {
            Ok(Some((id, body))) => {
                if !id_out.is_null() {
                    unsafe {
                        std::ptr::copy_nonoverlapping(id.as_ptr(), id_out, 16);
                    }
                }
                copy_bytes(ptr, cap, &body)
            }
            Ok(None) => 0,
            Err(_) => -3,
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_pin_peer_key(static_public: *const c_uchar, len: c_int) -> c_int {
    abi_catch("nh_mesh_pin_peer_key", || {
        if static_public.is_null() || len != 32 {
            return -2;
        }
        let slice = unsafe { std::slice::from_raw_parts(static_public, 32) };
        if super::mesh_pin_peer_key(slice) {
            1
        } else {
            0
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_unpin_peer_key(static_public: *const c_uchar, len: c_int) -> c_int {
    abi_catch("nh_mesh_unpin_peer_key", || {
        if static_public.is_null() || len != 32 {
            return -2;
        }
        let slice = unsafe { std::slice::from_raw_parts(static_public, 32) };
        if super::mesh_unpin_peer_key(slice) {
            1
        } else {
            0
        }
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_clear_pinned_peers() -> c_int {
    abi_catch("nh_mesh_clear_pinned_peers", || {
        super::mesh_clear_pinned_peers();
        0
    })
}

#[no_mangle]
pub extern "C" fn nh_mesh_set_require_pinned_control(required: c_int) -> c_int {
    abi_catch("nh_mesh_set_require_pinned_control", || {
        super::mesh_set_require_pinned_control(required != 0);
        0
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_cap_rejects_without_popping_frames() {
        let _g = crate::mesh::tests::global_mesh_guard();
        let _ = start_mesh();
        let mut buf = [0u8; 64];
        let mut id_out = [0u8; 16];
        // Negative capacity must fail with -3 before popping anything.
        assert_eq!(nh_mesh_pop_outbound(buf.as_mut_ptr(), -1), -3);
        assert_eq!(
            nh_mesh_pop_inbound_event(id_out.as_mut_ptr(), buf.as_mut_ptr(), -1),
            -3
        );
        // Null pointer must fail with -2 before popping anything.
        assert_eq!(nh_mesh_pop_outbound(std::ptr::null_mut(), 64), -2);
        assert_eq!(
            nh_mesh_pop_inbound_event(id_out.as_mut_ptr(), std::ptr::null_mut(), 64),
            -2
        );
    }

    /// An ingest length above the encoded-frame cap is rejected before the
    /// ABI copies or allocates from the caller buffer.
    #[test]
    fn ingest_link_bytes_rejects_len_above_frame_cap_before_copy() {
        let byte = 0u8;
        let too_long = (MAX_MESH_ABI_INGEST_BYTES as c_int).saturating_add(1);
        assert_eq!(
            nh_mesh_ingest_link_bytes(&byte, too_long),
            -2,
            "oversized len must fail before from_raw_parts"
        );
        assert_eq!(nh_mesh_ingest_link_bytes(&byte, -1), -2);
        assert_eq!(nh_mesh_ingest_link_bytes(std::ptr::null(), 1), -2);
    }

    /// A length equal to the encoded-frame cap is accepted for the copy; the
    /// decoder may still reject the bytes as a malformed frame.
    #[test]
    fn ingest_link_bytes_allows_len_at_frame_cap() {
        let _g = crate::mesh::tests::global_mesh_guard();
        let _ = start_mesh();
        let buf = vec![0u8; MAX_MESH_ABI_INGEST_BYTES];
        let rc = nh_mesh_ingest_link_bytes(buf.as_ptr(), buf.len() as c_int);
        assert_ne!(
            rc, -2,
            "cap-length buffer must not be rejected as oversized"
        );
    }

    #[test]
    fn submit_and_publish_abi_reject_oversized_lengths_before_copy() {
        let dest = [0u8; 8];
        let byte = 0u8;
        let method = std::ffi::CString::new("Ping").unwrap();
        let too_long_ctrl = (MAX_MESH_ABI_LWD_CTRL_BYTES as c_int).saturating_add(1);
        assert_eq!(
            nh_mesh_submit_lwd_ctrl(
                dest.as_ptr(),
                method.as_ptr(),
                &byte,
                too_long_ctrl,
                std::ptr::null_mut(),
            ),
            -2
        );
        assert_eq!(
            nh_mesh_submit_lwd_ctrl(
                dest.as_ptr(),
                method.as_ptr(),
                &byte,
                -1,
                std::ptr::null_mut(),
            ),
            -2
        );

        let ssid = std::ffi::CString::new("nh-mesh").unwrap();
        let too_long_psk = (MAX_MESH_ABI_PSK_BYTES as c_int).saturating_add(1);
        assert_eq!(
            nh_mesh_submit_bulk_offer(
                dest.as_ptr(),
                1,
                8080,
                ssid.as_ptr(),
                &byte,
                too_long_psk,
                std::ptr::null(),
            ),
            -2
        );
        assert_eq!(
            nh_mesh_submit_bulk_offer(
                dest.as_ptr(),
                1,
                8080,
                ssid.as_ptr(),
                &byte,
                -1,
                std::ptr::null(),
            ),
            -2
        );

        let too_long_dag = (MAX_MESH_ABI_DAG_BYTES as c_int).saturating_add(1);
        assert_eq!(nh_mesh_publish_dag(&byte, too_long_dag), -2);
        assert_eq!(nh_mesh_publish_dag(&byte, -1), -2);
    }
}

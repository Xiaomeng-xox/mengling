//! Built into the same shared library as quiche's unmodified C API.
use foreign_types::ForeignTypeRef;

/// # Safety
/// q must be an exclusively borrowed quiche_connect result from this library.
/// bytes must be readable for len bytes. Call before the first packet is sent.
#[no_mangle]
pub unsafe extern "C" fn ml_quiche_set_ech(
    q: *mut quiche::Connection,
    bytes: *const u8,
    len: usize,
) -> bool {
    if q.is_null() || bytes.is_null() || !(7..=65535).contains(&len) {
        return false;
    }
    let ssl: &mut boring::ssl::SslRef = (*q).as_mut();
    boring_sys::SSL_set_reject_unusable_ech_config(ssl.as_ptr(), 1);
    ssl.set_ech_config_list(std::slice::from_raw_parts(bytes, len))
        .is_ok()
}

/// # Safety
/// q must be a live, exclusively borrowed connection from this library.
#[no_mangle]
pub unsafe extern "C" fn ml_quiche_ech_accepted(q: *mut quiche::Connection) -> bool {
    if q.is_null() || !(*q).is_established() {
        return false;
    }
    let ssl: &mut boring::ssl::SslRef = (*q).as_mut();
    ssl.ech_accepted()
}

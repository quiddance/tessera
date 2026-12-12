// The native helpers retain no caller pointers. Only the storage wrapper crosses
// this private platform boundary, never identity, device or recovery material.
use super::*;

unsafe extern "C" {
    fn ts_mobile_record(create: i32, address: *const u8, data: *mut u8) -> i32;
}
#[cfg(target_os = "android")]
/// # Safety
/// Called only by the JVM from TesseraKeys.initializeNative.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn Java_dance_quid_tessera_TesseraKeys_initializeNative(
    env: *mut std::ffi::c_void,
    cls: *mut std::ffi::c_void,
) -> u8 {
    unsafe extern "C" {
        fn ts_mobile_init(env: *mut std::ffi::c_void, cls: *mut std::ffi::c_void) -> i32;
    }
    // SAFETY: the VM supplies the current JNIEnv and calling class.
    unsafe { ts_mobile_init(env, cls) as u8 }
}

struct Mobile;
impl ProtectedRecords for Mobile {
    fn insert(&self, address: &Key, record: &[u8]) -> Result<()> {
        let mut data =
            Zeroizing::new(<[u8; 64]>::try_from(record).map_err(|_| Error::InvalidFormat)?);
        // SAFETY: both arrays are live throughout the synchronous call.
        if unsafe { ts_mobile_record(1, address.as_ptr(), data.as_mut_ptr()) } != 1 {
            return Err(Error::Unavailable);
        }
        Ok(())
    }
    fn read(&self, address: &Key) -> Result<Zeroizing<Vec<u8>>> {
        let mut data = Zeroizing::new(vec![0u8; 64]);
        // SAFETY: 32 byte address and 64 writable bytes, borrowed only during this call.
        if unsafe { ts_mobile_record(0, address.as_ptr(), data.as_mut_ptr()) } != 1 {
            return Err(Error::Unavailable);
        }
        Ok(data)
    }
}
pub fn mobile_credentials(app: &str, origin: &str) -> Result<impl KeyStore + use<>> {
    Scoped::new(app, origin, Mobile)
}

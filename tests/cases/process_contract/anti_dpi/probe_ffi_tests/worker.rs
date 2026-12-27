use super::*;
type CancelCallback = extern "C" fn(*mut c_void) -> bool;
type CallProbe = unsafe extern "C" fn(
    *const u8,
    usize,
    Option<CancelCallback>,
    *mut c_void,
    *mut *mut c_char,
) -> i32;
type FreeReport = unsafe extern "C" fn(*mut c_char);

struct ProbeApi {
    call: CallProbe,
    free: FreeReport,
    #[cfg(windows)]
    _library: LoadedLibrary,
}

#[cfg(windows)]
struct LoadedLibrary(windows_sys::Win32::Foundation::HMODULE);

#[cfg(windows)]
impl Drop for LoadedLibrary {
    fn drop(&mut self) {
        // This is the reference acquired by this test's LoadLibraryExW.
        unsafe { windows_sys::Win32::Foundation::FreeLibrary(self.0) };
    }
}

impl ProbeApi {
    #[cfg(windows)]
    fn load() -> Self {
        let library = LoadedLibrary::open();
        let (call, free) = library.exports();
        Self {
            call,
            free,
            _library: library,
        }
    }

    #[cfg(not(windows))]
    fn load() -> Self {
        Self {
            call: blazecore::ffi::blazecore_probe_outbound_json,
            free: blazecore::ffi::blazecore_free_outbound_probe_json,
        }
    }

    fn run(&self, request: &[u8], cancel: Option<&AtomicBool>) -> ProbeOutcome {
        let callback = cancel.map(|_| cancel_requested as CancelCallback);
        let context = cancel.map_or(ptr::null_mut(), |flag| {
            ptr::from_ref(flag).cast_mut().cast()
        });
        let sentinel = ptr::dangling_mut::<c_char>();
        let mut output = sentinel;
        // Input, cancellation state, and the writable output slot live throughout the call.
        let status = unsafe {
            (self.call)(
                request.as_ptr(),
                request.len(),
                callback,
                context,
                &mut output,
            )
        };
        let report = self.read_report(status, output, sentinel);
        ProbeOutcome { status, report }
    }

    fn read_report(
        &self,
        status: i32,
        output: *mut c_char,
        sentinel: *mut c_char,
    ) -> Option<Value> {
        if status == 0 {
            assert!(!output.is_null() && output != sentinel);
            // Success returns an allocated NUL-terminated string owned by the caller.
            let bytes = unsafe { CStr::from_ptr(output) }.to_bytes().to_vec();
            unsafe { (self.free)(output) };
            Some(serde_json::from_slice(&bytes).unwrap())
        } else {
            assert!(output.is_null(), "status {status} left an output pointer");
            None
        }
    }
}

extern "C" fn cancel_requested(context: *mut c_void) -> bool {
    // The test passes a borrowed AtomicBool held by this worker's active job.
    unsafe { context.cast::<AtomicBool>().as_ref() }
        .is_some_and(|flag| flag.load(Ordering::Acquire))
}

pub(super) struct ProbeJob {
    request: Vec<u8>,
    cancel: Option<Arc<AtomicBool>>,
    result: oneshot::Sender<ProbeOutcome>,
}

pub(super) struct ProbeOutcome {
    pub(super) status: i32,
    pub(super) report: Option<Value>,
}

pub(super) fn start_probe_worker() -> (mpsc::Sender<ProbeJob>, std::thread::JoinHandle<()>) {
    let (jobs, pending) = mpsc::channel::<ProbeJob>();
    // The blocking C ABI owns its own temporary Tokio runtime.
    let worker = std::thread::spawn(move || {
        let api = ProbeApi::load();
        for job in pending {
            let result = api.run(&job.request, job.cancel.as_deref());
            let _ = job.result.send(result);
        }
    });
    (jobs, worker)
}

pub(super) fn submit(
    worker: &mpsc::Sender<ProbeJob>,
    request: &Value,
    cancel: Option<Arc<AtomicBool>>,
) -> oneshot::Receiver<ProbeOutcome> {
    let (result, receive) = oneshot::channel();
    assert!(
        worker
            .send(ProbeJob {
                request: serde_json::to_vec(request).unwrap(),
                cancel,
                result,
            })
            .is_ok(),
        "the C ABI worker stopped",
    );
    receive
}
#[cfg(windows)]
impl LoadedLibrary {
    fn companion_path() -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;

        let exe = std::env::current_exe().unwrap();
        let directory = exe.parent().unwrap().canonicalize().unwrap();
        let dll = directory
            .join("blazecore.dll")
            .canonicalize()
            .expect("the Cargo build must provide blazecore.dll beside this process test");
        assert_eq!(dll.parent(), Some(directory.as_path()));
        dll.as_os_str().encode_wide().chain([0]).collect()
    }
    fn open() -> Self {
        let wide = Self::companion_path();

        // Load the absolute companion DLL and search for dependencies only in its directory
        // and System32. The buffer remains valid for the call.
        let handle = unsafe {
            LoadLibraryExW(
                wide.as_ptr(),
                ptr::null_mut(),
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        };
        assert!(
            !handle.is_null(),
            "load the native BlazeCore test DLL: {}",
            std::io::Error::last_os_error(),
        );
        Self(handle)
    }
    fn exports(&self) -> (CallProbe, FreeReport) {
        use windows_sys::Win32::System::LibraryLoader::GetProcAddress;
        let handle = self.0;

        // These are the C ABI functions exported by the companion DLL. The worker keeps
        // the library loaded until all submitted calls and report frees have completed.
        unsafe {
            let call = GetProcAddress(handle, c"blazecore_probe_outbound_json".as_ptr().cast())
                .expect("find blazecore_probe_outbound_json in the DLL");
            let free = GetProcAddress(
                handle,
                c"blazecore_free_outbound_probe_json".as_ptr().cast(),
            )
            .expect("find blazecore_free_outbound_probe_json in the DLL");
            (
                std::mem::transmute::<unsafe extern "system" fn() -> isize, CallProbe>(call),
                std::mem::transmute::<unsafe extern "system" fn() -> isize, FreeReport>(free),
            )
        }
    }
}

#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::{
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};

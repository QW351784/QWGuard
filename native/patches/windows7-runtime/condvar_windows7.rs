//! Condition variable — Windows XP .. Windows 11 runtime variant.
//!
//! Same problem as `mutex_windows7.rs`: XP has no `CONDITION_VARIABLE`, and a
//! static import of `SleepConditionVariableSRW` would prevent the executable
//! from loading on XP.  Resolve the modern functions with `GetProcAddress` and
//! fall back to a semaphore + waiter counter on older systems.

use crate::sync::atomic::{AtomicPtr, AtomicU8, AtomicUsize, Ordering};
use crate::sys::c;
use crate::sys::sync::Mutex;
use crate::time::Duration;
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct CONDITION_VARIABLE {
    ptr: *mut c_void,
}

#[repr(C)]
union CondvarInner {
    sem: *mut c_void,
    cv: MaybeUninit<CONDITION_VARIABLE>,
}

unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn CreateSemaphoreW(
        attributes: *const c_void,
        initial: i32,
        maximum: i32,
        name: *const u16,
    ) -> c::HANDLE;
    fn ReleaseSemaphore(semaphore: c::HANDLE, count: i32, previous: *mut i32) -> i32;
}

#[repr(C)]
struct OsVersionInfoExW {
    size: u32,
    major: u32,
    minor: u32,
    build: u32,
    platform: u32,
    csd_version: [u16; 128],
    service_pack_major: u16,
    service_pack_minor: u16,
    suite_mask: u16,
    product_type: u8,
    reserved: u8,
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn RtlGetVersion(info: *mut OsVersionInfoExW) -> i32;
}

type InitializeConditionVariableFn = unsafe extern "system" fn(*mut CONDITION_VARIABLE);
type SleepConditionVariableSRWFn =
    unsafe extern "system" fn(*mut CONDITION_VARIABLE, *mut c_void, u32, u32) -> i32;
type WakeConditionVariableFn = unsafe extern "system" fn(*mut CONDITION_VARIABLE);
type WakeAllConditionVariableFn = unsafe extern "system" fn(*mut CONDITION_VARIABLE);

struct ModernFns {
    init: InitializeConditionVariableFn,
    sleep: SleepConditionVariableSRWFn,
    wake: WakeConditionVariableFn,
    wake_all: WakeAllConditionVariableFn,
}

const STATE_UNKNOWN: u8 = 0;
const STATE_LEGACY: u8 = 1;
const STATE_INITIALIZING: u8 = 2;
const STATE_MODERN: u8 = 3;

static OS_STATE: AtomicU8 = AtomicU8::new(STATE_UNKNOWN);
static MODERN_FNS: AtomicPtr<ModernFns> = AtomicPtr::new(ptr::null_mut());

fn wide(name: &[u8]) -> [u16; 16] {
    let mut out = [0u16; 16];
    let mut i = 0;
    while i < name.len() && i + 1 < out.len() {
        out[i] = name[i] as u16;
        i += 1;
    }
    out
}

unsafe fn proc(module: *mut c_void, name: &[u8]) -> *mut c_void {
    let mut buf = [0u8; 64];
    let n = name.len().min(buf.len() - 1);
    buf[..n].copy_from_slice(&name[..n]);
    GetProcAddress(module, buf.as_ptr())
}

fn os_is_win10_or_newer() -> bool {
    let mut info = OsVersionInfoExW {
        size: core::mem::size_of::<OsVersionInfoExW>() as u32,
        major: 0,
        minor: 0,
        build: 0,
        platform: 0,
        csd_version: [0; 128],
        service_pack_major: 0,
        service_pack_minor: 0,
        suite_mask: 0,
        product_type: 0,
        reserved: 0,
    };
    let ok = unsafe { RtlGetVersion(&mut info) } == 0;
    ok && info.major >= 10
}

fn load_modern() -> Option<ModernFns> {
    if !os_is_win10_or_newer() {
        return None;
    }
    unsafe {
        let module = GetModuleHandleW(wide(b"kernel32.dll").as_ptr());
        if module.is_null() {
            return None;
        }
        let init = proc(module, b"InitializeConditionVariable\0");
        let sleep = proc(module, b"SleepConditionVariableSRW\0");
        let wake = proc(module, b"WakeConditionVariable\0");
        let wake_all = proc(module, b"WakeAllConditionVariable\0");
        if init.is_null() || sleep.is_null() || wake.is_null() || wake_all.is_null() {
            return None;
        }
        Some(ModernFns {
            init: core::mem::transmute(init),
            sleep: core::mem::transmute(sleep),
            wake: core::mem::transmute(wake),
            wake_all: core::mem::transmute(wake_all),
        })
    }
}

fn modern_fns() -> Option<&'static ModernFns> {
    loop {
        match OS_STATE.load(Ordering::Acquire) {
            STATE_LEGACY => return None,
            STATE_MODERN => {
                let p = MODERN_FNS.load(Ordering::Acquire);
                if p.is_null() {
                    return None;
                }
                return Some(unsafe { &*p });
            }
            STATE_UNKNOWN => {
                if OS_STATE
                    .compare_exchange(
                        STATE_UNKNOWN,
                        STATE_INITIALIZING,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    match load_modern() {
                        Some(fns) => {
                            let leaked = Box::leak(Box::new(fns));
                            MODERN_FNS.store(leaked as *mut ModernFns, Ordering::Release);
                            OS_STATE.store(STATE_MODERN, Ordering::Release);
                            return Some(leaked);
                        }
                        None => {
                            OS_STATE.store(STATE_LEGACY, Ordering::Release);
                            return None;
                        }
                    }
                }
            }
            _ => core::hint::spin_loop(),
        }
    }
}

pub struct Condvar {
    inner: core::cell::UnsafeCell<MaybeUninit<CondvarInner>>,
    init: AtomicU8,
    waiters: AtomicUsize,
}

unsafe impl Send for Condvar {}
unsafe impl Sync for Condvar {}

impl Condvar {
    #[inline]
    pub const fn new() -> Condvar {
        Condvar {
            inner: core::cell::UnsafeCell::new(MaybeUninit::uninit()),
            init: AtomicU8::new(STATE_UNKNOWN),
            waiters: AtomicUsize::new(0),
        }
    }

    #[cold]
    #[inline(never)]
    fn init_slow(&self) {
        if self
            .init
            .compare_exchange(
                STATE_UNKNOWN,
                STATE_INITIALIZING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
        {
            unsafe {
                if let Some(fns) = modern_fns() {
                    let mut inner = MaybeUninit::<CondvarInner>::uninit();
                    let cv = (*inner.as_mut_ptr()).cv.as_mut_ptr();
                    (fns.init)(cv);
                    (*self.inner.get()).write(inner.assume_init());
                    self.init.store(STATE_MODERN, Ordering::Release);
                } else {
                    let sem = CreateSemaphoreW(ptr::null(), 0, i32::MAX, ptr::null());
                    if sem.is_null() {
                        panic!("failed to create condition variable semaphore");
                    }
                    let mut inner = MaybeUninit::<CondvarInner>::uninit();
                    (*inner.as_mut_ptr()).sem = sem;
                    (*self.inner.get()).write(inner.assume_init());
                    self.init.store(STATE_LEGACY, Ordering::Release);
                }
            }
        } else {
            while self.init.load(Ordering::Acquire) == STATE_INITIALIZING {
                core::hint::spin_loop();
            }
        }
    }

    #[inline]
    fn ensure_init(&self) {
        if self.init.load(Ordering::Acquire) == STATE_UNKNOWN {
            self.init_slow();
        }
    }

    #[inline]
    unsafe fn raw_cv(&self) -> *mut CONDITION_VARIABLE {
        (*self.inner.get()).assume_init_mut().cv.as_mut_ptr()
    }

    #[inline]
    unsafe fn handle(&self) -> c::HANDLE {
        (*self.inner.get()).assume_init_mut().sem
    }

    #[inline]
    pub unsafe fn wait(&self, mutex: &Mutex) {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            let r = (fns.sleep)(
                self.raw_cv(),
                mutex.raw_srw().cast(),
                c::INFINITE,
                0,
            );
            debug_assert!(r != 0);
        } else {
            let handle = self.handle();
            self.waiters.fetch_add(1, Ordering::SeqCst);
            mutex.unlock();
            c::WaitForSingleObject(handle, c::INFINITE);
            mutex.lock();
            self.waiters.fetch_sub(1, Ordering::SeqCst);
        }
    }

    pub unsafe fn wait_timeout(&self, mutex: &Mutex, dur: Duration) -> bool {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            (fns.sleep)(
                self.raw_cv(),
                mutex.raw_srw().cast(),
                crate::sys::pal::dur2timeout(dur),
                0,
            ) != 0
        } else {
            let handle = self.handle();
            self.waiters.fetch_add(1, Ordering::SeqCst);
            mutex.unlock();
            let result = c::WaitForSingleObject(handle, crate::sys::pal::dur2timeout(dur));
            mutex.lock();
            self.waiters.fetch_sub(1, Ordering::SeqCst);
            result == c::WAIT_OBJECT_0
        }
    }

    #[inline]
    pub fn notify_one(&self) {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            unsafe { (fns.wake)(self.raw_cv()) };
        } else if self.waiters.load(Ordering::SeqCst) != 0 {
            unsafe {
                ReleaseSemaphore(self.handle(), 1, ptr::null_mut());
            }
        }
    }

    #[inline]
    pub fn notify_all(&self) {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            unsafe { (fns.wake_all)(self.raw_cv()) };
        } else {
            let waiters = self.waiters.load(Ordering::SeqCst);
            if waiters != 0 {
                let count = waiters.min(i32::MAX as usize) as i32;
                unsafe {
                    ReleaseSemaphore(self.handle(), count, ptr::null_mut());
                }
            }
        }
    }
}

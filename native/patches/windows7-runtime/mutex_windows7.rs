//! System Mutexes — Windows XP .. Windows 11 runtime variant.
//!
//! One binary must start on both Windows XP and Windows 10/11.  The loader
//! resolves the import table before `main`, so we must never statically import
//! `AcquireSRWLockExclusive` / `ReleaseSRWLockExclusive`: XP does not have
//! them and would refuse to load the executable.  Instead:
//!
//! * XP / pre-Win10: `CRITICAL_SECTION` (NT 4.0+)
//! * Win10 / Win11: `SRWLOCK`, resolved with `GetProcAddress`
//!
//! The choice is made once, lazily, on the first lock.  A single predictable
//! branch remains on the hot path.

use crate::cell::UnsafeCell;
use crate::sync::atomic::{AtomicPtr, AtomicU8, Ordering};
use core::ffi::c_void;
use core::mem::MaybeUninit;
use core::ptr;

pub type HANDLE = *mut c_void;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct CRITICAL_SECTION {
    pub debug_info: *mut c_void,
    pub lock_count: i32,
    pub recursion_count: i32,
    pub owning_thread: HANDLE,
    pub lock_semaphore: HANDLE,
    pub spin_count: usize,
}

#[repr(C)]
#[derive(Copy, Clone)]
pub struct SRWLOCK {
    pub ptr: *mut c_void,
}

const SRWLOCK_INIT: SRWLOCK = SRWLOCK { ptr: ptr::null_mut() };

unsafe extern "system" {
    fn InitializeCriticalSection(cs: *mut CRITICAL_SECTION);
    fn EnterCriticalSection(cs: *mut CRITICAL_SECTION);
    fn LeaveCriticalSection(cs: *mut CRITICAL_SECTION);
    fn TryEnterCriticalSection(cs: *mut CRITICAL_SECTION) -> i32;
    fn DeleteCriticalSection(cs: *mut CRITICAL_SECTION);
}

unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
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

type AcquireSRWLockExclusiveFn = unsafe extern "system" fn(*mut SRWLOCK);
type ReleaseSRWLockExclusiveFn = unsafe extern "system" fn(*mut SRWLOCK);
type TryAcquireSRWLockExclusiveFn = unsafe extern "system" fn(*mut SRWLOCK) -> i32;

struct ModernFns {
    acquire: AcquireSRWLockExclusiveFn,
    release: ReleaseSRWLockExclusiveFn,
    try_acquire: TryAcquireSRWLockExclusiveFn,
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
        let acquire = proc(module, b"AcquireSRWLockExclusive\0");
        let release = proc(module, b"ReleaseSRWLockExclusive\0");
        let try_acquire = proc(module, b"TryAcquireSRWLockExclusive\0");
        if acquire.is_null() || release.is_null() || try_acquire.is_null() {
            return None;
        }
        Some(ModernFns {
            acquire: core::mem::transmute(acquire),
            release: core::mem::transmute(release),
            try_acquire: core::mem::transmute(try_acquire),
        })
    }
}

pub(crate) fn modern_fns() -> Option<&'static ModernFns> {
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

#[repr(C)]
union MutexInner {
    cs: MaybeUninit<CRITICAL_SECTION>,
    srw: MaybeUninit<SRWLOCK>,
}

pub struct Mutex {
    inner: UnsafeCell<MaybeUninit<MutexInner>>,
    init: AtomicU8,
}

unsafe impl Send for Mutex {}
unsafe impl Sync for Mutex {}

impl Mutex {
    #[inline]
    pub const fn new() -> Mutex {
        Mutex {
            inner: UnsafeCell::new(MaybeUninit::uninit()),
            init: AtomicU8::new(STATE_UNKNOWN),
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
                if modern_fns().is_some() {
                    let mut inner = MaybeUninit::<MutexInner>::uninit();
                    (*inner.as_mut_ptr()).srw = MaybeUninit::new(SRWLOCK_INIT);
                    (*self.inner.get()).write(inner.assume_init());
                    self.init.store(STATE_MODERN, Ordering::Release);
                } else {
                    let mut inner = MaybeUninit::<MutexInner>::uninit();
                    let cs = (*inner.as_mut_ptr()).cs.as_mut_ptr();
                    InitializeCriticalSection(cs);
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
        let state = self.init.load(Ordering::Acquire);
        if state == STATE_UNKNOWN {
            self.init_slow();
        }
    }

    #[inline]
    pub(crate) fn is_modern(&self) -> bool {
        self.ensure_init();
        self.init.load(Ordering::Acquire) == STATE_MODERN
    }

    #[inline]
    pub(crate) unsafe fn raw_srw(&self) -> *mut SRWLOCK {
        (*self.inner.get()).assume_init_mut().srw.as_mut_ptr()
    }

    #[inline]
    pub unsafe fn raw(&self) -> *mut c_void {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            self.raw_srw().cast()
        } else {
            (*self.inner.get()).assume_init_mut().cs.as_mut_ptr().cast()
        }
    }

    #[inline]
    pub fn lock(&self) {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            unsafe { (fns.acquire)(self.raw_srw()) };
        } else {
            unsafe { EnterCriticalSection((*self.inner.get()).assume_init_mut().cs.as_mut_ptr()) };
        }
    }

    #[inline]
    pub fn try_lock(&self) -> bool {
        self.ensure_init();
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            unsafe { (fns.try_acquire)(self.raw_srw()) != 0 }
        } else {
            unsafe { TryEnterCriticalSection((*self.inner.get()).assume_init_mut().cs.as_mut_ptr()) != 0 }
        }
    }

    #[inline]
    pub unsafe fn unlock(&self) {
        if self.init.load(Ordering::Acquire) == STATE_MODERN {
            let fns = modern_fns().expect("modern function table");
            (fns.release)(self.raw_srw());
        } else {
            LeaveCriticalSection((*self.inner.get()).assume_init_mut().cs.as_mut_ptr());
        }
    }
}

/// Compatibility shim for `sys::sync::mutex::raw`.
pub unsafe fn raw(m: &Mutex) -> *mut c_void {
    m.raw()
}

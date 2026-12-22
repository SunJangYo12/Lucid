/// This file contains the logic necessary to perform context-switching between
/// Lucid and Bochs
///
/// The calling convention we use for context switching:
/// r15 -- Pointer to a LucidContext

use std::fmt;
use std::arch::{global_asm, asm};
use core::arch::x86_64::{_xgetbv, _xsave64, _fxsave64, _xrstor64,_fxrstor64};

use crate::err::LucidErr;
use crate::syscall::lucid_syscall;

// Duh
const PAGE_SIZE: usize = 0x1000;

// Magic number member of the LucidContext, chosen by ChatGPT 
const CTX_MAGIC: usize = 0x74DFF25D576D6F4D;

// In the context-switching code here, we can't really continue if we encounter
// errors at this point, so we're using this error type of `Fault` to somewhat
// differentiate errors in the project and reserving this type to mean that 
// something went awry in the "context-switching" like code. So far, we don't 
// recover from these
#[repr(i32)]
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    Success,
    BadExitReason,
    BadSaveInstruction,
    BadSaveArea,
    NullContext,
    BadMagic,
    BadXcr0,
    BadLucidExit,
    BadBochsExit,
    BadExecMode,
    Syscall,
    EarlyBochsExit,
}

// So we can plumb these up into LucidErrs if we need to
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let description = match *self {
            Fault::Success => "No fault",
            Fault::BadExitReason => "Invalid exit reason",
            Fault::BadSaveInstruction => "Invalid save instruction",
            Fault::BadSaveArea => "Invalid save area",
            Fault::NullContext => "Context was NULL",
            Fault::BadMagic => "Invalid magic value",
            Fault::BadXcr0 => "Invalid XCR0 value",
            Fault::BadLucidExit => "Invalid Lucid exit reason",
            Fault::BadBochsExit => "Invalid Bochs exit reason",
            Fault::BadExecMode => "Invalid execution mode",
            Fault::Syscall => "Fault during syscall",
            Fault::EarlyBochsExit => "Bochs exited early",
        };
        write!(f, "{}", description)
    }
}

// This represents the reason why a VM has exited execution and is now trying
// to context-switch for event handling
#[derive(Clone, Copy, Debug)]
pub enum VmExit {
    NoExit = 0,
    StartBochs = 1,
}

// We get passed an i32, have to go through this to get a Rust enum
impl TryFrom<i32> for VmExit {
    // Dummy error
    type Error = ();

    // Return value or error
    fn try_from(val: i32) -> Result<Self, Self::Error> {
        match val {
            1 => Ok(VmExit::StartBochs),
            _ => Err(()),
        }
    }
}

// The kind of extended state saving instruction we need to use based on our 
// processor
#[repr(i32)]
#[derive(Debug, Clone, Copy)]
pub enum SaveInst {
    NoSave   = 0,
    XSave64  = 1,
    FxSave64 = 2,
}

// We get passed an i32 from Bochs, have to go through this to get a Rust enum
impl TryFrom<i32> for SaveInst {
    // Dummy error 
    type Error = ();

    // Return value or error
    fn try_from(val: i32) -> Result<Self, Self::Error> {
        match val {
            0 => Ok(SaveInst::NoSave),
            1 => Ok(SaveInst::XSave64),
            2 => Ok(SaveInst::FxSave64),
            _ => Err(()),
        }
    }
}

// Modes of execution, either Bochs or Lucid
#[repr(i32)]
#[derive(Copy, Clone)]
pub enum ExecMode {
    Bochs = 0, // We exited from Bochs
    Lucid = 1, // We exited from Lucid
}

// We get passed an i32, have to go through this to get a Rust enum
impl TryFrom<i32> for ExecMode {
    // Dummy error
    type Error = ();

    // Return value or error
    fn try_from(val: i32) -> Result<Self, Self::Error> {
        match val {
            0 => Ok(ExecMode::Bochs),
            1 => Ok(ExecMode::Lucid),
            _ => Err(()),
        }
    }
}

// We have to abstract away and sandbox TLS access from Bochs, so when Bochs 
// asks for TLS, we give it a pointer to this struct which is an inline member
// of LucidContext
#[repr(C)]
#[derive(Clone)]
pub struct Tls {
    padding: [u8; 52], // Padding to offset of errno which is 52-bytes
    errno: i32,
    padding2: [u8; 144], // Additional padding to get to 200-bytes total
}

impl Tls {
    fn new() -> Self {
        Tls {
            padding: [0; 52],
            errno: 0,
            padding2: [0; 144],
        }
    }
}

// Just memory we save GPRs to when we context switch
#[repr(C)]
#[derive(Default, Clone)]
pub struct RegisterBank {
    pub rax:    usize,
    rbx:        usize,
    rcx:        usize,
    pub rdx:    usize,
    pub rsi:    usize,
    pub rdi:    usize,
    rbp:        usize,
    rsp:        usize,
    pub r8:     usize,
    pub r9:     usize,
    pub r10:    usize,
    r11:        usize,
    r12:        usize,
    r13:        usize,
    r14:        usize,
    r15:        usize,
}

// Konteks eksekusi yang diteruskan antara Lucid dan Bochs yang melacak
// semua informasi status yang dapat diubah yang kita perlukan untuk melakukan peralihan konteks
#[repr(C)]
#[derive(Clone)]
pub struct LucidContext {
    pub context_switch: usize,  // 0x00 => Address of context_switch()
    mode: ExecMode,             // 0x08 => Our current mode of execution
    lucid_regs: RegisterBank,   // 0x10 => Holds Lucid register state for GPRs
    bochs_regs: RegisterBank,   // 0x90 => Holds Bochs register state for GRPs
    pub fault: Fault,           // Current fault code if there is one
    exit_reason: VmExit,        // Why we're context switching
    lucid_syscall: usize,       // Address of lucid_syscall()
    save_inst: SaveInst,        // Type of save instruction we use for exstate
    save_size: usize,           // Size of the save area
    lucid_save_area: usize,     // Pointer to the save area for Lucid
    bochs_save_area: usize,     // Pointer to the save area for Bochs
    xcr0: usize,                // The xcr0 value when we initialize
    bochs_entry: usize,         // Entry point for Bochs ELF
    bochs_rsp: usize,           // Stack that Bochs uses
    tls: Tls,                   // Bochs' TLS instance
    magic: usize,               // Magic value for debugging purposes
}

// Functions taking a pointer as an arg should have been NULL-checked by caller
impl LucidContext {
    pub fn get_magic(context: *const LucidContext) -> usize {
        unsafe { (*context).magic }
    }

    pub fn get_exit_reason(context: *const LucidContext) ->
        Result<VmExit, ()> {
        // Raw deref to get an i32 value
        let exit_reason = unsafe { (*context).exit_reason as i32 };

        // Try to cast the i32 to a VmExit enum
        let exit_reason = VmExit::try_from(exit_reason);

        // If it's an error return it
        if exit_reason.is_err() { return Err(()); }

        // Unwrap safely
        Ok(exit_reason.unwrap())
    }

    pub fn get_save_inst(context: *const LucidContext) ->
        Result<SaveInst, ()> {
        // Raw deref to get an i32 value
        let save_inst = unsafe { (*context).save_inst as i32 };
        
        // Try to cast the i32 to a SaveInst enum
        let save_inst = SaveInst::try_from(save_inst);

        // If it's an error, return an error
        if save_inst.is_err() { return Err(()) }

        // Unwrap since it's not an error
        Ok(save_inst.unwrap())
    }

    pub fn is_lucid_mode(context: *const LucidContext) ->
        bool {
        // Raw deref to get an i32 value
        let mode = unsafe { (*context).mode as i32 };
        
        // Try to cast the i32 to a ExecMode enum
        let mode = ExecMode::try_from(mode);

        // If it's an error, return false
        if mode.is_err() { return false; }

        // Unwrap since it's not an error
        let mode = mode.unwrap();

        // Return true or false
        matches!(mode, ExecMode::Lucid)
    }

    pub fn is_bochs_mode(context: *const LucidContext) ->
        bool {
        // Raw deref to get an i32 value
        let mode = unsafe { (*context).mode as i32 };
        
        // Try to cast the i32 to a ExecMode enum
        let mode = ExecMode::try_from(mode);

        // If it's an error, return false
        if mode.is_err() { return false; }

        // Unwrap since it's not an error
        let mode = mode.unwrap();

        // Return true or false
        matches!(mode, ExecMode::Bochs)
    }

    #[allow(unreachable_patterns)]
    pub fn get_save_area(context: *const LucidContext)
        -> usize {
        let context = unsafe { &*context };

        match context.mode {
            ExecMode::Bochs => context.bochs_save_area,
            ExecMode::Lucid => context.lucid_save_area,
            _ => 0,
        }
    }

    pub fn _get_lucid_regs(context: *mut LucidContext) ->
        &'static mut RegisterBank {
        unsafe { &mut (*context).lucid_regs }
    }

    pub fn _get_bochs_regs(context: *mut LucidContext) ->
        &'static mut RegisterBank {
        unsafe { &mut (*context).bochs_regs }
    }

    // Hanya pernah dipanggil dari main.rs, jadi kembalikan LucidErr di level itu, bukan Fault
    pub fn new(entry: usize, rsp: usize) -> Result<Self, LucidErr> {
        // Periksa jenis fitur apa yang didukung, kami memeriksa dari yang paling 
        // paling canggih hingga paling rendah
        let save_inst = if std::is_x86_feature_detected!("xsave") {
            SaveInst::XSave64
        } else if std::is_x86_feature_detected!("fxsr") {
            SaveInst::FxSave64
        } else {
            SaveInst::NoSave
        };

        // Get save area size
        /*let save_size: usize = match save_inst {
            SaveInst::NoSave => 0,
            _ => calc_save_size(),
        };

        // Jika kita memiliki save_size, kita perlu menangkap nilai XCR0
        let xcr0 = if save_size != 0 {
            (unsafe { _xgetbv(0) }) as usize
        } else {
            0_usize
        };*/
        // Ukuran area save: cpuid leaf 0xD hanya valid untuk XSAVE
        let save_size: usize = match save_inst {
            SaveInst::NoSave   => 0,
            SaveInst::FxSave64 => PAGE_SIZE,          // fxsave = 512 byte, bulatkan 1 halaman
            SaveInst::XSave64  => calc_save_size(),
        };

        // xgetbv hanya aman dipanggil kalau XSAVE ada
        let xcr0 = match save_inst {
            SaveInst::XSave64 => (unsafe { _xgetbv(0) }) as usize,
            _ => 0_usize,
        };

        // Jika kita harus menyimpan, mari kita petakan sejumlah memori untuk menyimpan
        // status untuk fuzzer dan Bochs
        let (lucid_save_area, bochs_save_area) = match save_inst {
            SaveInst::NoSave => (0, 0),
            _ => map_save_areas(save_size)?,
        };

        // Create default (empty) register banks for the GPRs
        let lucid_regs = RegisterBank::default();
        let bochs_regs = RegisterBank::default();

        // Kita hanya dapat menginisialisasi konteks eksekusi dari Lucid, jadi ini
        // sudah jelas
        let mode = ExecMode::Lucid;

        // We don't start with an exit reason, that needs to be set by caller
        let exit_reason = VmExit::NoExit;

        // We don't start with a fault obviously
        let fault = Fault::Success;

        // Create a new Tls
        let tls = Tls::new();

        // Build and return the execution context so we can fuzz!
        Ok(LucidContext {
            context_switch: context_switch as usize,
            mode,
            fault,
            exit_reason,
            lucid_syscall: lucid_syscall as usize,
            save_inst,
            save_size,
            lucid_save_area,
            bochs_save_area,
            lucid_regs,
            bochs_regs,
            xcr0,
            bochs_entry: entry,
            bochs_rsp: rsp,
            tls,
            magic: CTX_MAGIC, 
        })
    }
}

// Standalone function to calculate the size of the save area for saving the 
// extended processor state based on the current processor's features. `cpuid` 
// will return the save area size based on the value of the XCR0 when ECX==0
// and EAX==0xD. The value returned to EBX is based on the current features
// enabled in XCR0, while the value returned in ECX is the largest size it
// could be based on CPU capabilities. So out of an abundance of caution we use
// the ECX value. We have to preserve EBX or rustc gets angry at us. We are
// assuming that the fuzzer and Bochs do not modify the XCR0 at any time.  
fn calc_save_size() -> usize {
    let save: usize;
    unsafe {
        asm!(
            "push rbx",
            "mov rax, 0xD",
            "xor rcx, rcx",
            "cpuid",
            "pop rbx",
            out("rax") _,       // Clobber
            out("rcx") save,    // Save the max size
            out("rdx") _,       // Clobbered by CPUID output (w EAX)
        );
    }

    // Round up to the nearest page size
    (save + PAGE_SIZE - 1) & !(PAGE_SIZE - 1)
}

// Standalone function that just maps pages for the extended state save area,
// we actually surround the save area with guard pages with no perms just to 
// fail explicitly if anything weird happens. We return two page addresses
// Guard page -- No perms
// Save area -- RW <-- Returned
// Guard page -- No perms
// Save area -- RW <-- Returned
// Guard page -- No perms
fn map_save_areas(size: usize) -> Result<(usize, usize), LucidErr> {
    assert!(size % PAGE_SIZE == 0);

    // Track the mapping addrs
    let mut ret_addrs = (0, 0);

    // We need 3 total guard pages
    let page_size = PAGE_SIZE * 3;

    // We have two separate save areas, so we multiply by 2
    let doubled_size = size.checked_mul(2)
        .ok_or(LucidErr::from("Integer Overflow"))?;

    // The total mapping size we need is the guard pages + the save areas
    let map_size = page_size.checked_add(doubled_size)
        .ok_or(LucidErr::from("Integer Overflow"))?;

    // Cast to libc
    let map_size = map_size as libc::size_t;

    // Set the protection to none for now
    let prot = libc::PROT_NONE;

    // Anonymous mem
    let flags = libc::MAP_ANONYMOUS | libc::MAP_PRIVATE;

    // No file and no offset
    let fd = -1 as libc::c_int;
    let offset = 0 as libc::off_t;

    // Map the memory
    let result = unsafe {
        libc::mmap(
            std::ptr::null_mut::<libc::c_void>(),
            map_size,
            prot,
            flags,
            fd,
            offset
        )
    };

    if result == libc::MAP_FAILED {
        return Err(LucidErr::from("Failed `mmap` memory for save area"));
    }

    // Now we need to calculate where to add permissions
    let mut curr_addr: usize = result as usize;

    // Increase by the guard page
    curr_addr += PAGE_SIZE;

    // Make a copy of this address for return
    ret_addrs.0 = curr_addr;

    // Now for size, we need to change the perms of this range
    let mut mprotect = unsafe {
        libc::mprotect(
            curr_addr as *mut libc::c_void,
            size as libc::size_t,
            libc::PROT_READ | libc::PROT_WRITE
        )
    };

    if mprotect == -1 {
        return Err(LucidErr::from("Failed to `mprotect` save area"));
    }

    // Increment the pointer now to cover the changed range
    curr_addr += size;

    // Increment the pointer over the next guard page
    curr_addr += PAGE_SIZE;

    // Make a copy again
    ret_addrs.1 = curr_addr;

    // Call mprotect a final time to change the perms of the 2nd save area
    mprotect = unsafe {
        libc::mprotect(
            curr_addr as *mut libc::c_void,
            size as libc::size_t,
            libc::PROT_READ | libc::PROT_WRITE
        )
    };

    if mprotect == -1 {
        return Err(LucidErr::from("Failed to `mprotect` save area"));
    }

    // We made it, return the mapping addresses for the save areas
    Ok(ret_addrs)
}

// Fungsi mandiri untuk benar-benar melompat ke entri Bochs dan menyediakan alamat
// stack ke Bochs
fn jump_to_bochs(context: *mut LucidContext) {
    // RDX: kita harus membersihkan register ini karena ABI menetapkan bahwa hook
    // hook diatur ketika rdx bukan nol pada saat program dimulai
    //
    // RAX: digunakan secara sewenang-wenang sebagai target lompatan ke entri program
    //
    // RSP: Rust tidak mengizinkan Anda menggunakan 'rsp' secara eksplisit dengan in(), jadi kami
    // harus mengaturnya secara manual dengan 'mov'
    //
    // R15: menyimpan penunjuk ke konteks eksekusi, jika nilai ini bukan
    // nol, maka Bochs mengetahui pada saat mulai bahwa Bochs sedang berjalan di bawah Lucid
    //
    // Kita tidak terlalu peduli dengan urutan eksekusi selama kita menentukan clobber
    // dengan out/lateout, dengan begitu kompiler tidak mengalokasikan register yang 
    // kemudian segera ditimpa
    unsafe {
        asm!(
            "xor rdx, rdx",
            "mov rsp, {0}",
            "mov r15, {1}",
            "jmp rax",
            in(reg) (*context).bochs_rsp,
            in(reg) context,
            in("rax") (*context).bochs_entry,
            lateout("rax") _,   // Clobber (inout so no conflict with in)
            out("rdx") _,       // Clobber
            out("r15") _,       // Clobber
        );
    }
}

// Di sinilah logika sebenarnya untuk menangani keluar dari Bochs, kita harus 
// menggunakan no_mangle di sini agar kita dapat memanggilnya dari blob assembly. Kita perlu
// untuk melihat mengapa kita keluar dan mengirim ke fungsi yang sesuai
#[no_mangle]
fn switch_handler(context: *mut LucidContext) {
    // We have to make sure this bad boy isn't NULL 
    if context.is_null() {
        fault_handler(context, Fault::NullContext);
    }

    // Pastikan nilai ajaib kita tetap utuh, jika ini salah, maka kita 
    // berada dalam kondisi yang sangat buruk dan hanya perlu dihentikan
    let magic = LucidContext::get_magic(context);
    if magic != CTX_MAGIC {
        fault_handler(context, Fault::BadMagic);
    }

    // Sebelum kita melakukan hal lain, simpan status yang diperluas
    // Extended state mencakup keadaan FPU dan register SIMD, bukan hanya GPR
    // seperti rax dan rbx.
    // Mengapa perlu disimpan? karena Lucid dan Bochs berjalan bergantian dan harus
    // memiliki state CPU masing-masing.
    let save_inst = LucidContext::get_save_inst(context);
    if save_inst.is_err() {
        fault_handler(context, Fault::BadSaveInstruction);
    }
    let save_inst = save_inst.unwrap();

    // Get the save area
    // Pemilihan area penyimpanan mengikuti mode eksekusi saat ini misal mode lucid/bochs
    // Pemeriksaan %64 memastikan alamat save area memenuhi alignment 64byte yang diperlukan
    // oleh instruksi XSAVE.
    let save_area = LucidContext::get_save_area(context);
    if save_area == 0 || save_area % 64 != 0 {
        fault_handler(context, Fault::BadSaveArea);
    }

    // Determine save logic
    match save_inst {
        SaveInst::XSave64 => {
            // Retrieve XCR0 value, this will serve as our save mask
            let xcr0 = unsafe { _xgetbv(0) };

            // Make sure this matches the original xcr0
            if xcr0 !=  unsafe { (*context).xcr0 } as u64 {
                fault_handler(context, Fault::BadXcr0);
            }

            // Call xsave to save the extended state to Bochs save area
            unsafe { _xsave64(save_area as *mut u8, xcr0); }             
        },
        SaveInst::FxSave64 => {
            // Call fxsave to save the extended state to Bochs save area
            unsafe { _fxsave64(save_area as *mut u8); }
        },
        _ => (), // NoSave
    }

    // Try to get the VmExit reason 
    // Membaca alasan context switch
    // sekarang handler membaca exit_reason.
    let exit_reason = LucidContext::get_exit_reason(context);
    if exit_reason.is_err() {
        fault_handler(context, Fault::BadExitReason);
    }
    let exit_reason = exit_reason.unwrap();
    

    // Menentukan tindakan berdasarkan mode
    // Handle Lucid context switches here
    if LucidContext::is_lucid_mode(context) {
        match exit_reason {
            // Dispatch to Bochs entry point
            VmExit::StartBochs => {
                jump_to_bochs(context);
            },
            _ => {
                fault_handler(context, Fault::BadLucidExit);
            }
        }
    }
    // Handle Bochs context switches here
    else if LucidContext::is_bochs_mode(context) {
        fault_handler(context, Fault::BadBochsExit);
    }
    // Should never reach this, right?
    else {
        fault_handler(context, Fault::BadExecMode);
    }

    // Mengembalikan extended state
    // ini digunakan untuk mengembalikan extended state dari save area
    // Tetapi ada hal penting dalam alur aktual:
    //      - pada jalur StartBochs, `jump_to_bochs()` melakukan `jmp rax`, sehingga
    //        tidak kembali ke kode setelah pemanggilan tersebut.
    //      - pada jalur `fault_handler()` memanggil `restore_lucid_execution()`, yang
    //        memulihkan state lucid dan kembali melalui assembly.
    // Jadi jangan menganggap blok restore di akhir selalui dijalankan
    // Restore extended state, determine restore logic
    match save_inst {
        SaveInst::XSave64 => {
            // Retrieve XCR0 value, this will serve as our save mask
            let xcr0 = unsafe { _xgetbv(0) };

            // Call xrstor to restore the extended state from Bochs save area
            unsafe { _xrstor64(save_area as *const u8, xcr0); }             
        },
        SaveInst::FxSave64 => {
            // Call fxrstor to restore the extended state from Bochs save area
            unsafe { _fxrstor64(save_area as *const u8); }
        },
        _ => (), // NoSaveS
    }
}

// Ini adalah fungsi context_switch kita, stub ini dimaksudkan untuk menyimpan sebanyak mungkin status
// sebanyak yang diperlukan sebelum kita dapat mulai memanggil fungsi Rust biasa, saat ini fungsi ini
// menyimpan flag CPU dan GPR sebelum memanggil int `switch_handler`.
extern "C" { fn context_switch(); }
global_asm!(
    ".global context_switch",
    "context_switch:",

    // Simpan penanda/flags CPU sebelum kita melakukan operasi apa pun
    "pushfq",       // Simpan CPU flags(RFLAGS) ke stack

    // Simpan register yang kita gunakan untuk scratch
    // kenapa r13 dan r14 disimpan? karena keduanya akan dipakai sebagai register
    // sementara untuk mengakses struktur LucidContext dan menyimpan register lainya.
    "push r14",     // Simpan nilai asli r14
    "push r13",     // Simpan nilai asli r13

    // Tentukan mode eksekusi yang sedang kita gunakan
    // menentukan register bank yang digunakan
    // r15 berisi pointer ke LucidContext
    "mov r14, r15",
    "add r14, 0x8",     // mode is at offset 0x8 from base, mengarah ke field mode
    "mov r14, [r14]",   // membaca nilai mode
    "cmp r14d, 0x0",    // memeriksa apakah mode bernilai 0
    "je save_bochs",    // melompat jika mode adalah bochs

    // We're in Lucid mode=1 so save Lucid GPRs
    "save_lucid: ",
    "mov r14, r15",
    "add r14, 0x10",    // lucid_regs is at offset 0x10 from base
    "jmp save_gprs",             

    // We're in Bochs mode=0 so save Bochs GPRs
    "save_bochs: ",
    "mov r14, r15",
    "add r14, 0x90",    // bochs_regs is at offset 0x90 from base
    "jmp save_gprs",
    // dengan demikian, r14 sekarang merujuk ke register bank yang akan menerima
    // hasil penyimpanan



    // Save the GPRS to memory
    "save_gprs: ",
    // Menyimpan nilai register CPU ke dalam RegisterBank
    "mov [r14 + 0x0], rax",
    "mov [r14 + 0x8], rbx",
    "mov [r14 + 0x10], rcx",
    "mov [r14 + 0x18], rdx",
    "mov [r14 + 0x20], rsi",
    "mov [r14 + 0x28], rdi",
    "mov [r14 + 0x30], rbp",

    // ini menyimpan nilai rsp asli
    // mengapa ditambah 0x18?
    // karena sebelumnya ada tiga oprasi push
    //      pushfq = 8byte
    //      push r14 = 8byte
    //      push r13 = 8byte
    //      total 24byte atau 0x18
    // jadi rsp dikembalikan ke nilai sebelum ketiga oprasi push tersebut
    "mov r13, rsp",             // Get the current RSP value
    "add r13, 0x18",            // Recover original RSP after pushfq, push, push
    "mov [r14 + 0x38], r13",    // Save original RSP value in bank

    // r13 dan r14 yang asli diambil kembali dari stack
    // lalu nilainya disimpan ke register bank
    // hasil akhirnya: GPR dari rax sampi r15 tersimpan dimemori
    "mov [r14 + 0x40], r8",
    "mov [r14 + 0x48], r9",
    "mov [r14 + 0x50], r10",
    "mov [r14 + 0x58], r11",
    "mov [r14 + 0x60], r12",
    "pop r13",                  // Original R13 value now in R13
    "mov [r14 + 0x68], r13",    // Save original R13 value
    "pop r13",                  // Original R14 value now in R13
    "mov [r14 + 0x70], r13",    // Save original R14 value to register bank
    "mov [r14 + 0x78], r15",


    // Memanggil fungsi Rust switch_handler()
    // bagian ini mempersiapkan pemanggilan fungsi Rust
    // pada ABI system v amd64, argumen pertama fungsi di berikan melalui rdi
    // artinya switch_handler(context).
    // Kemudian assembly memastikan alignment stack 16byte sebelum call
    // disinilah eksekusi masuk ke fungsi rust switch_handler()
    // Set up the context function argument for the exit handler
    "mov rdi, r15",
    // We're ready to call a function now since we've saved all of our registers
    // but we need to make sure RSP is 16-byte aligned before the call
    "test rsp, 0xF",
    "jz aligned",
    "sub rsp, 0x8",

    "aligned: ",
    "call switch_handler",


    // Mengembalikan registr jika handler kembali
    // Tujuanya adalah mengembalikan flags dan GPR dari register bank ke CPU
    // kemudian kembali ke pemanggil context_switch().
    // Namun ada hal penting dalam alur awal lucid:
    //      switch_handler() akan memanggil jump_to_bochs() ketika
    //      exit_reason == VmExit::StartBochs.
    // fungsi tersebut menggunakan
    //      jmp rax
    // jmp langsung memindahkan eksekusi ke entrypoint bochs. ia tidak kembali ke
    // instruksi setelah call switch_handler.
    // artinya, pada jalur awal menjalankan bochs bagian restore register dan ret di
    // context_switch tidak dilalui.
    // Restore the flags
    "popfq",
    // Restore the GPRS
    "mov rax, [r14 + 0x0]",
    "mov rbx, [r14 + 0x8]",
    "mov rcx, [r14 + 0x10]",
    "mov rdx, [r14 + 0x18]",
    "mov rsi, [r14 + 0x20]",
    "mov rdi, [r14 + 0x28]",
    "mov rbp, [r14 + 0x30]",
    "mov rsp, [r14 + 0x38]",
    "mov r8, [r14 + 0x40]",
    "mov r9, [r14 + 0x48]",
    "mov r10, [r14 + 0x50]",
    "mov r11, [r14 + 0x58]",
    "mov r12, [r14 + 0x60]",
    "mov r13, [r14 + 0x68]",
    "mov r15, [r14 + 0x78]",    // Restore R15 before R14
    "mov r14, [r14 + 0x70]",

    // Return execution back to caller!
    "ret"
);

// Where we handle faults that may occur when context-switching from Bochs. We
// just want to make the fault visible to Lucid so we set it in the context,
// then we try to restore Lucid execution from its last-known good state
pub fn fault_handler(contextp: *mut LucidContext, fault: Fault) {
    let context = unsafe { &mut *contextp };
    match fault {
        Fault::Success => context.fault = Fault::Success,
        Fault::BadExitReason => context.fault = Fault::BadExitReason,
        Fault::BadSaveInstruction => context.fault = Fault::BadSaveInstruction,
        Fault::BadSaveArea => context.fault = Fault::BadSaveArea,
        Fault::NullContext => context.fault = Fault::NullContext,
        Fault::BadMagic => context.fault = Fault::BadMagic,
        Fault::BadXcr0 => context.fault = Fault::BadXcr0,
        Fault::BadLucidExit => context.fault = Fault::BadLucidExit,
        Fault::BadBochsExit => context.fault = Fault::BadBochsExit,
        Fault::BadExecMode => context.fault = Fault::BadExecMode,
        Fault::Syscall => context.fault = Fault::Syscall,
        Fault::EarlyBochsExit => context.fault = Fault::EarlyBochsExit,
    }

    // Attempt to restore Lucid execution
    restore_lucid_execution(contextp);
}

// We use this function to restore Lucid execution to its last known good state
// This is just really trying to plumb up a fault to a level that is capable of
// discerning what action to take. Right now, we probably just call it fatal. 
// We don't really deal with double-faults, it doesn't make much sense at the
// moment when a single-fault will likely be fatal already. Maybe later?
fn restore_lucid_execution(contextp: *mut LucidContext) {
    let context = unsafe { &mut *contextp };
    
    // Fault should be set, but change the execution mode now since we're
    // jumping back to Lucid
    context.mode = ExecMode::Lucid;

    // Restore extended state
    let save_area = context.lucid_save_area;
    let save_inst = context.save_inst;
    match save_inst {
        SaveInst::XSave64 => {
            // Retrieve XCR0 value, this will serve as our save mask
            let xcr0 = unsafe { _xgetbv(0) };

            // Call xrstor to restore the extended state from Bochs save area
            unsafe { _xrstor64(save_area as *const u8, xcr0); }             
        },
        SaveInst::FxSave64 => {
            // Call fxrstor to restore the extended state from Bochs save area
            unsafe { _fxrstor64(save_area as *const u8); }
        },
        _ => (), // NoSave
    }

    // Next, we need to restore our GPRs. This is kind of different order than
    // returning from a successful context switch since normally we'd still be
    // using our own stack; however right now, we still have Bochs' stack, so
    // we need to recover our own Lucid stack which is saved as RSP in our 
    // register bank
    let lucid_regsp = &context.lucid_regs as *const _;

    // Move that pointer into R14 and restore our GPRs. After that we have the
    // RSP value that we saved when we called into context_switch, this RSP was
    // then subtracted from by 0x8 for the pushfq operation that comes right
    // after. So in order to recover our CPU flags, we need to manually sub
    // 0x8 from the stack pointer. Pop the CPU flags back into place, and then 
    // return to the last known good Lucid state
    unsafe {
        asm!(
            "mov r14, {0}",
            "mov rax, [r14 + 0x0]",
            "mov rbx, [r14 + 0x8]",
            "mov rcx, [r14 + 0x10]",
            "mov rdx, [r14 + 0x18]",
            "mov rsi, [r14 + 0x20]",
            "mov rdi, [r14 + 0x28]",
            "mov rbp, [r14 + 0x30]",
            "mov rsp, [r14 + 0x38]",
            "mov r8, [r14 + 0x40]",
            "mov r9, [r14 + 0x48]",
            "mov r10, [r14 + 0x50]",
            "mov r11, [r14 + 0x58]",
            "mov r12, [r14 + 0x60]",
            "mov r13, [r14 + 0x68]",
            "mov r15, [r14 + 0x78]",
            "mov r14, [r14 + 0x70]",
            "sub rsp, 0x8",
            "popfq",
            "ret",
            in(reg) lucid_regsp,
        );
    }
}

// Called from main.rs
#[inline(never)]
pub fn start_bochs(context: &mut LucidContext) {
    // Atur mode eksekusi dan alasan mengapa kita keluar dari Lucid VM
    context.mode = ExecMode::Lucid;
    context.exit_reason = VmExit::StartBochs;

    // Siapkan konvensi pemanggilan, lalu mulai Bochs dengan peralihan konteks
    unsafe {
        asm!(
            "push r15", // Callee-saved register we have to preserve
            "mov r15, {0}", // Move context into R15
            "call qword ptr [r15]", // Call context_switch
            "pop r15",  // Restore callee-saved register
            in(reg) context as *mut LucidContext,
        );
        //qword ptr [r15] adalah awal struktur LucidContext alias alamat fungsi context_switch

    }
}

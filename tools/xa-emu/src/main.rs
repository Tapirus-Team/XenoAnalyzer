//! xa-emu: controlled x86-64 emulation for XenoAnalyzer.
//!
//! Two modes:
//!   * `--image PE` maps a PE with vmp-unpack's Windows setup (synthetic export
//!     stubs, no real system DLL code) and starts at an entry point.
//!   * `--code BIN --base ADDR` maps raw x86-64 bytes and a private stack.
//!
//! No sample code runs on the host: everything is interpreted by x86rc-emu.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use serde::Serialize;
use x86rc_emu::{
    Access, Engine, Error, InstructionHook, MemoryHook, Mode, Permission, Register, StopReason,
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_ARGS: usize = 16;
const DUMP_LIMIT: u64 = 1024 * 1024;
const TRACE_LIMIT: usize = 2_000_000;
const WRITE_LIMIT: usize = 100_000;
const WRITE_LIMIT_TOTAL: usize = 5_000_000;
const READ_LIMIT: usize = 2_000_000;
const READ_CAPTURE: usize = 64;
const CODE_STACK_BASE: u64 = 0x5000_0000;
const CODE_STACK_MIN: u64 = 0x10000;
const CODE_SENTINEL: u64 = 0xDEAD_BEEF_DEAD_BEEF;
const DEFAULT_MAX_STEPS: usize = 1_000_000;
const DEFAULT_TIMEOUT_MS: u64 = 10_000;
const SHADOW_SPACE: u64 = 0x28;

const USAGE: &str = "\
usage:
  xa-emu run --image PE [--start VA] [--until VA] [--arg N ...] [--reg NAME=VALUE ...]
             [--max-steps N] [--timeout-ms N] [--trace FILE] [--dump FILE]
             [--watch-writes] [--watch-regs NAME,...] [--json]
  xa-emu run --code BIN --base ADDR [--reg NAME=VALUE ...] [--stack BYTES] [same options]
  xa-emu --capabilities [--json]
  xa-emu --version";

#[derive(Clone, Serialize)]
struct TraceEntry {
    seq: u64,
    rip: String,
    len: u32,
    bytes: String,
    // only --watch-regs fills this, so a plain trace keeps its old shape
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    regs: BTreeMap<String, String>,
}

#[derive(Clone, Serialize)]
struct WriteEntry {
    seq: u64,
    address: String,
    size: usize,
    value: i64,
}

#[derive(Clone, Serialize)]
struct ReadEntry {
    seq: u64,
    address: String,
    // access width requested by the guest
    size: usize,
    // bytes actually captured in `value` (== size unless the access is wider than READ_CAPTURE)
    len: usize,
    // hex bytes; the engine's read hook passes 0 as `value`, so they are read here
    value: String,
}

struct State {
    steps: u64,
    stop_reason: Option<&'static str>,
    trace: Vec<TraceEntry>,
    trace_enabled: bool,
    trace_truncated: bool,
    writes: Vec<WriteEntry>,
    watch_writes: bool,
    reads: Vec<ReadEntry>,
    non_deterministic: bool,
}

impl State {
    fn new(trace_enabled: bool, watch_writes: bool) -> State {
        State {
            steps: 0,
            stop_reason: None,
            trace: Vec::new(),
            trace_enabled,
            trace_truncated: false,
            writes: Vec::new(),
            watch_writes,
            reads: Vec::new(),
            non_deterministic: false,
        }
    }
}

#[derive(Debug)]
struct EmuError {
    code: &'static str,
    message: String,
}

impl EmuError {
    fn new(code: &'static str, message: impl Into<String>) -> EmuError {
        EmuError {
            code,
            message: message.into(),
        }
    }

    fn exit_code(&self) -> u8 {
        match self.code {
            "emu.arch" | "emu.kernel_unsupported" | "emu.io" | "emu.parse" => 2,
            _ => 1,
        }
    }
}

#[derive(Serialize)]
struct ErrorInfo {
    code: String,
    message: String,
    address: Option<String>,
    opcode: Option<String>,
}

#[derive(Serialize)]
struct RunReport {
    ok: bool,
    mode: &'static str,
    image: Option<String>,
    code: Option<String>,
    start: String,
    until: String,
    stop_reason: String,
    steps: u64,
    regs: BTreeMap<String, String>,
    return_value: Option<String>,
    trace: Option<String>,
    trace_entries: u64,
    trace_truncated: bool,
    writes: u64,
    reads: Option<String>,
    read_entries: u64,
    dump: Option<String>,
    dump_start: Option<String>,
    imports_emulated: bool,
    non_deterministic: bool,
    error: Option<ErrorInfo>,
}

struct Options {
    image: Option<String>,
    code: Option<String>,
    base: Option<u64>,
    start: Option<u64>,
    until: Option<u64>,
    args: Vec<u64>,
    regs: Vec<(String, u64)>,
    stack: u64,
    max_steps: usize,
    timeout_ms: u64,
    trace: Option<PathBuf>,
    dump: Option<PathBuf>,
    reads: Option<PathBuf>,
    writes: Option<PathBuf>,
    watch_writes: bool,
    watch_regs: Vec<(String, Register)>,
    json: bool,
    help: bool,
}

impl Options {
    fn parse(argv: &[String]) -> Result<Options, String> {
        let mut opts = Options {
            image: None,
            code: None,
            base: None,
            start: None,
            until: None,
            args: Vec::new(),
            regs: Vec::new(),
            stack: CODE_STACK_MIN,
            max_steps: DEFAULT_MAX_STEPS,
            timeout_ms: DEFAULT_TIMEOUT_MS,
            trace: None,
            dump: None,
            reads: None,
            writes: None,
            watch_writes: false,
            watch_regs: Vec::new(),
            json: false,
            help: false,
        };
        let mut index = 0;
        while index < argv.len() {
            let flag = argv[index].as_str();
            let takes_value = matches!(
                flag,
                "--image"
                    | "--code"
                    | "--base"
                    | "--start"
                    | "--until"
                    | "--arg"
                    | "--reg"
                    | "--stack"
                    | "--max-steps"
                    | "--timeout-ms"
                    | "--trace"
                    | "--dump"
                    | "--reads"
                    | "--writes"
                    | "--watch-regs"
            );
            let value = if takes_value {
                index += 1;
                match argv.get(index) {
                    Some(v) => v.clone(),
                    None => return Err(format!("{flag} needs a value")),
                }
            } else {
                String::new()
            };
            match flag {
                "--image" => opts.image = Some(value),
                "--code" => opts.code = Some(value),
                "--base" => opts.base = Some(parse_int(&value)?),
                "--start" => opts.start = Some(parse_int(&value)?),
                "--until" => opts.until = Some(parse_int(&value)?),
                "--arg" => {
                    if opts.args.len() >= MAX_ARGS {
                        return Err(format!("at most {MAX_ARGS} --arg values"));
                    }
                    opts.args.push(parse_int(&value)?);
                }
                "--reg" => opts.regs.push(parse_reg(&value)?),
                "--stack" => opts.stack = parse_int(&value)?,
                "--max-steps" => {
                    let steps = parse_int(&value)?;
                    if steps == 0 {
                        return Err("--max-steps must be positive".to_string());
                    }
                    opts.max_steps = steps as usize;
                }
                "--timeout-ms" => opts.timeout_ms = parse_int(&value)?,
                "--trace" => opts.trace = Some(PathBuf::from(value)),
                "--dump" => opts.dump = Some(PathBuf::from(value)),
                "--reads" => opts.reads = Some(PathBuf::from(value)),
                "--writes" => {
                    opts.writes = Some(PathBuf::from(value));
                    opts.watch_writes = true;
                }
                "--watch-writes" => opts.watch_writes = true,
                "--watch-regs" => {
                    for name in value.split(',') {
                        let name = name.trim().to_ascii_lowercase();
                        if name.is_empty() {
                            continue;
                        }
                        let register = register_by_name(&name)
                            .ok_or_else(|| format!("unknown register {name}"))?;
                        opts.watch_regs.push((name, register));
                    }
                }
                "--json" => opts.json = true,
                "--help" | "-h" => opts.help = true,
                other => return Err(format!("unknown argument {other}")),
            }
            index += 1;
        }
        if opts.image.is_some() && opts.code.is_some() {
            return Err("pass --image or --code, not both".to_string());
        }
        if opts.image.is_none() && opts.code.is_none() {
            return Err("one of --image / --code is required".to_string());
        }
        if opts.code.is_some() {
            if opts.base.is_none() {
                return Err("--code needs --base".to_string());
            }
            if !opts.args.is_empty() {
                return Err("--arg is not supported with --code: pass --reg instead".to_string());
            }
        }
        Ok(opts)
    }
}

fn parse_int(raw: &str) -> Result<u64, String> {
    let text = raw.trim();
    let (radix, digits) = if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        (16, rest)
    } else {
        (10, text)
    };
    u64::from_str_radix(digits, radix).map_err(|_| format!("not a number: {raw}"))
}

fn parse_reg(raw: &str) -> Result<(String, u64), String> {
    match raw.split_once('=') {
        Some((name, value)) => Ok((name.to_ascii_lowercase(), parse_int(value)?)),
        None => Err(format!("--reg needs NAME=VALUE, got {raw}")),
    }
}

fn project_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../3rdparty/vmp-lazy-unpack")
}

fn register_by_name(name: &str) -> Option<Register> {
    // flags are not part of BIT64.gpr; handler chains depend on CF/ZF/...
    if name == "eflags" || name == "rflags" {
        return Some(Register::Eflags);
    }
    for (label, register) in vmp_unpack::arch::BIT64.gpr {
        if *label == name {
            return Some(*register);
        }
    }
    None
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 {
            out.push(' ');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn install_hooks(engine: &mut Engine<State>, watch_regs: &[(String, Register)], watch_reads: bool) {
    let watched: Vec<(String, Register)> = watch_regs.to_vec();
    engine.add_code_hook(0, u64::MAX, move |uc, rip, len| {
        let mut buffer = [0u8; 15];
        let count = usize::min(len as usize, buffer.len());
        let readable = uc.mem_read(rip, &mut buffer[..count]).is_ok();
        // register reads borrow the engine, so they happen before data_mut()
        let regs: BTreeMap<String, String> = if watched.is_empty() {
            BTreeMap::new()
        } else {
            watched
                .iter()
                .filter_map(|(name, register)| {
                    uc.reg_read(*register)
                        .ok()
                        .map(|value| (name.clone(), hex(value)))
                })
                .collect()
        };
        let state = uc.data_mut();
        state.steps += 1;
        if state.trace_enabled && readable {
            if state.trace.len() < TRACE_LIMIT {
                state.trace.push(TraceEntry {
                    seq: state.steps,
                    rip: hex(rip),
                    len,
                    bytes: hex_bytes(&buffer[..count]),
                    regs,
                });
            } else {
                state.trace_truncated = true;
            }
        }
        Ok(())
    });

    engine.add_mem_hook(MemoryHook::Write, 0, u64::MAX, |uc, _access, address, size, value| {
        let state = uc.data_mut();
        if state.watch_writes && state.writes.len() < WRITE_LIMIT_TOTAL {
            // Stack churn fills WRITE_LIMIT fast and would hide image writes
            // (section decryption), so stack writes stay capped and the rest do not.
            let on_stack = address >= vmp_unpack::arch::BIT64.stack_base
                && address < vmp_unpack::arch::BIT64.stack_base + vmp_unpack::arch::BIT64.stack_size;
            if !on_stack || state.writes.len() < WRITE_LIMIT {
                let seq = state.steps;
                state.writes.push(WriteEntry {
                    seq,
                    address: hex(address),
                    size,
                    value,
                });
            }
        }
        Ok(true)
    });

    if watch_reads {
        engine.add_mem_hook(MemoryHook::Read, 0, u64::MAX, |uc, _access, address, size, _value| {
            // The engine passes 0 as `value` for reads, so read the bytes here.
            let mut buffer = [0u8; READ_CAPTURE];
            let count = usize::min(size, buffer.len());
            let readable = uc.mem_read(address, &mut buffer[..count]).is_ok();
            let state = uc.data_mut();
            if state.reads.len() < READ_LIMIT {
                let seq = state.steps;
                state.reads.push(ReadEntry {
                    seq,
                    address: hex(address),
                    size,
                    len: if readable { count } else { 0 },
                    value: if readable { hex_bytes(&buffer[..count]) } else { String::new() },
                });
            }
            Ok(true)
        });
    }

    for (kind, reason) in [
        (InstructionHook::Syscall, "syscall"),
        (InstructionHook::Sysenter, "syscall"),
    ] {
        engine.add_instruction_hook(kind, move |uc| {
            let state = uc.data_mut();
            if state.stop_reason.is_none() {
                state.stop_reason = Some(reason);
            }
            uc.emu_stop();
            Ok(true)
        });
    }
    let _ = Access::Write;
    for (kind, flag) in [
        (InstructionHook::Cpuid, ()),
        (InstructionHook::Rdtsc, ()),
        (InstructionHook::Rdtscp, ()),
    ] {
        let _ = flag;
        engine.add_instruction_hook(kind, |uc| {
            uc.data_mut().non_deterministic = true;
            Ok(false)
        });
    }
    engine.add_interrupt_hook(|uc, _vector| {
        let state = uc.data_mut();
        if state.stop_reason.is_none() {
            state.stop_reason = Some("interrupt");
        }
        uc.emu_stop();
        Ok(true)
    });
}

fn stop_reason(result: &Result<StopReason, Error>, state: &State, max_steps: usize) -> String {
    match result {
        Ok(StopReason::Exit) => "exit".to_string(),
        Ok(StopReason::Halted) => "halted".to_string(),
        Ok(StopReason::Timeout) => "timeout".to_string(),
        Ok(StopReason::Limit) => "limit".to_string(),
        Ok(StopReason::Requested) => match state.stop_reason {
            Some(reason) => reason.to_string(),
            None if state.steps >= max_steps as u64 => "limit".to_string(),
            _ => "requested".to_string(),
        },
        Ok(_) => "requested".to_string(),
        Err(Error::Unsupported { .. }) => "unsupported".to_string(),
        Err(Error::InvalidInstruction(_)) => "invalid".to_string(),
        Err(_) => "error".to_string(),
    }
}

fn error_info(error: &Error) -> ErrorInfo {
    match error {
        Error::Unsupported { address, opcode } => ErrorInfo {
            code: "emu.unsupported".to_string(),
            message: error.to_string(),
            address: Some(hex(*address)),
            opcode: Some(opcode.to_string()),
        },
        Error::InvalidInstruction(address) => ErrorInfo {
            code: "emu.invalid_instruction".to_string(),
            message: error.to_string(),
            address: Some(hex(*address)),
            opcode: None,
        },
        other => ErrorInfo {
            code: "emu.error".to_string(),
            message: other.to_string(),
            address: None,
            opcode: None,
        },
    }
}

fn collect_regs(engine: &Engine<State>) -> BTreeMap<String, String> {
    let mut regs = BTreeMap::new();
    for (name, register) in vmp_unpack::arch::BIT64.gpr {
        if let Ok(value) = engine.reg_read(*register) {
            regs.insert((*name).to_string(), hex(value));
        }
    }
    regs
}

fn write_writes(path: &Path, entries: &[WriteEntry]) -> Result<(), EmuError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EmuError::new("emu.writes", format!("cannot create {parent:?}: {e}")))?;
        }
    }
    let mut text = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| EmuError::new("emu.writes", format!("cannot serialize writes: {e}")))?;
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(path, text)
        .map_err(|e| EmuError::new("emu.writes", format!("cannot write {}: {e}", path.display())))
}

fn write_reads(path: &Path, entries: &[ReadEntry]) -> Result<(), EmuError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EmuError::new("emu.reads", format!("cannot create {parent:?}: {e}")))?;
        }
    }
    let mut text = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| EmuError::new("emu.reads", format!("cannot serialize reads: {e}")))?;
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(path, text)
        .map_err(|e| EmuError::new("emu.reads", format!("cannot write {}: {e}", path.display())))
}

fn write_trace(path: &Path, entries: &[TraceEntry]) -> Result<(), EmuError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EmuError::new("emu.trace", format!("cannot create {parent:?}: {e}")))?;
        }
    }
    let mut text = String::new();
    for entry in entries {
        let line = serde_json::to_string(entry)
            .map_err(|e| EmuError::new("emu.trace", format!("cannot serialize trace: {e}")))?;
        text.push_str(&line);
        text.push('\n');
    }
    std::fs::write(path, text)
        .map_err(|e| EmuError::new("emu.trace", format!("cannot write {}: {e}", path.display())))
}

fn dump_memory(
    engine: &Engine<State>,
    path: &Path,
    stack_base: u64,
    rsp: u64,
) -> Result<(String, String), EmuError> {
    let low = stack_base.min(rsp);
    let start = if rsp - low > DUMP_LIMIT {
        rsp - DUMP_LIMIT
    } else {
        low
    };
    let mut buffer = vec![0u8; (rsp - start) as usize];
    engine
        .mem_read(start, &mut buffer)
        .map_err(|e| EmuError::new("emu.dump", format!("cannot read stack: {e}")))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| EmuError::new("emu.dump", format!("cannot create {parent:?}: {e}")))?;
        }
    }
    std::fs::write(path, &buffer)
        .map_err(|e| EmuError::new("emu.dump", format!("cannot write {}: {e}", path.display())))?;
    Ok((hex(start), hex(rsp)))
}

fn run_image(opts: &Options) -> Result<(RunReport, u8), EmuError> {
    let image = opts.image.clone().unwrap_or_default();
    let path = Path::new(&image);
    if path
        .extension()
        .map(|ext| ext.eq_ignore_ascii_case("sys"))
        .unwrap_or(false)
    {
        return Err(EmuError::new(
            "emu.kernel_unsupported",
            "kernel drivers (.sys) are out of scope; analyze them with an external native toolchain",
        ));
    }
    let data = std::fs::read(path)
        .map_err(|e| EmuError::new("emu.io", format!("cannot read {}: {e}", path.display())))?;
    let pe = vmp_unpack::pe::Pe::parse(data)
        .map_err(|e| EmuError::new("emu.parse", format!("cannot parse PE: {e}")))?;
    if !pe.is_64() {
        return Err(EmuError::new(
            "emu.arch",
            "xa-emu maps PE32+ only; PE32 samples are handled by the Ghidra backend (xa fd)",
        ));
    }

    let root = project_root();
    let mut catalog = vmp_unpack::catalog::Catalog::open(&root, &vmp_unpack::arch::BIT64)
        .map_err(|e| EmuError::new("emu.catalog", format!("catalog: {e}")))?;
    catalog
        .add_local_modules(&pe, path)
        .map_err(|e| EmuError::new("emu.catalog", format!("local modules: {e}")))?;
    let import_slots = vmp_unpack::windows::collect_imports(&pe)
        .map_err(|e| EmuError::new("emu.imports", format!("import table: {e}")))?;

    let mut engine = vmp_unpack::windows::bit64::process::create_engine(State::new(opts.trace.is_some(), opts.watch_writes));
    install_hooks(&mut engine, &opts.watch_regs, opts.reads.is_some());

    let input = vmp_unpack::windows::SetupInput {
        pe: &pe,
        catalog: &catalog,
        import_slots: &import_slots,
        name: "xa-emu.exe",
        path: "C:\\host.exe",
    };
    let environment = vmp_unpack::windows::bit64::process::setup(&mut engine, &input).map_err(|e| {
        let message = e.to_string();
        if message.contains("missing from catalog") {
            EmuError::new("emu.imports_unresolved", message)
        } else {
            EmuError::new("emu.setup", message)
        }
    })?;

    let image_base = pe.optional_header.image_base;
    let start = match opts.start {
        Some(value) => {
            if value < image_base {
                image_base + value
            } else {
                value
            }
        }
        None => environment.entry,
    };

    for (index, argument) in opts.args.iter().take(4).enumerate() {
        let register = [Register::Rcx, Register::Rdx, Register::R8, Register::R9][index];
        engine
            .reg_write(register, *argument)
            .map_err(|e| EmuError::new("emu.setup", format!("cannot set argument register: {e}")))?;
    }
    for (name, value) in &opts.regs {
        let register = register_by_name(name)
            .ok_or_else(|| EmuError::new("emu.arg", format!("unknown register {name}")))?;
        engine
            .reg_write(register, *value)
            .map_err(|e| EmuError::new("emu.setup", format!("cannot set {name}: {e}")))?;
    }
    let rsp = engine
        .reg_read(Register::Rsp)
        .map_err(|e| EmuError::new("emu.setup", format!("cannot read rsp: {e}")))?;
    for (index, argument) in opts.args.iter().skip(4).enumerate() {
        let slot = rsp + SHADOW_SPACE + 8 * index as u64;
        engine
            .mem_write(slot, &argument.to_le_bytes())
            .map_err(|e| EmuError::new("emu.setup", format!("cannot write stack argument: {e}")))?;
    }

    let stop = match opts.until {
        Some(value) => value,
        None => {
            let mut buffer = [0u8; 8];
            match engine.mem_read(rsp, &mut buffer) {
                Ok(()) => u64::from_le_bytes(buffer),
                Err(_) => vmp_unpack::arch::BIT64.return_sentinel,
            }
        }
    };
    engine.set_exits(&[stop]);

    let timeout = Duration::from_millis(opts.timeout_ms);
    let outcome = engine.emu_start(start, Some(stop), Some(timeout), Some(opts.max_steps));
    let reason = stop_reason(&outcome, engine.data(), opts.max_steps);
    let ok = reason == "exit" && outcome.is_ok();
    let error = match &outcome {
        Err(err) => Some(error_info(err)),
        Ok(_) => None,
    };
    let steps = engine.data().steps;
    let trace_truncated = engine.data().trace_truncated;
    let non_deterministic = engine.data().non_deterministic;
    let mut report = RunReport {
        ok,
        mode: "pe",
        image: Some(image),
        code: None,
        start: hex(start),
        until: hex(stop),
        stop_reason: reason,
        steps,
        regs: collect_regs(&engine),
        return_value: engine.reg_read(Register::Rax).ok().map(hex),
        trace: opts.trace.as_ref().map(|path| path.display().to_string()),
        trace_entries: engine.data().trace.len() as u64,
        trace_truncated,
        writes: engine.data().writes.len() as u64,
        reads: opts.reads.as_ref().map(|path| path.display().to_string()),
        read_entries: engine.data().reads.len() as u64,
        dump: opts.dump.as_ref().map(|path| path.display().to_string()),
        dump_start: None,
        imports_emulated: true,
        non_deterministic,
        error,
    };
    let trace_entries = std::mem::take(&mut engine.data_mut().trace);
    if let Some(path) = &opts.trace {
        write_trace(path, &trace_entries)?;
    }
    let read_entries = std::mem::take(&mut engine.data_mut().reads);
    if let Some(path) = &opts.reads {
        write_reads(path, &read_entries)?;
    }
    let write_entries = std::mem::take(&mut engine.data_mut().writes);
    if let Some(path) = &opts.writes {
        write_writes(path, &write_entries)?;
    }
    if let Some(path) = &opts.dump {
        let (dump_start, _end) =
            dump_memory(&engine, path, vmp_unpack::arch::BIT64.stack_base, rsp)?;
        report.dump_start = Some(dump_start);
    }
    let code = exit_code_for(&report);
    Ok((report, code))
}

fn run_code(opts: &Options) -> Result<(RunReport, u8), EmuError> {
    let code_path = opts.code.clone().unwrap_or_default();
    let base = opts
        .base
        .ok_or_else(|| EmuError::new("emu.arg", "--base is required with --code"))?;
    let code = std::fs::read(&code_path)
        .map_err(|e| EmuError::new("emu.io", format!("cannot read {code_path}: {e}")))?;
    if code.is_empty() {
        return Err(EmuError::new("emu.io", format!("{code_path} is empty")));
    }

    let mut engine = Engine::new(
        Mode::Bits64,
        State::new(opts.trace.is_some(), opts.watch_writes),
    );
    let page = 0x1000u64;
    let code_size = (code.len() as u64).div_ceil(page) * page;
    engine
        .mem_map(base, code_size, Permission::ALL)
        .map_err(|e| EmuError::new("emu.map", format!("cannot map code: {e}")))?;
    engine
        .mem_write(base, &code)
        .map_err(|e| EmuError::new("emu.map", format!("cannot write code: {e}")))?;

    let stack_size = opts.stack.max(CODE_STACK_MIN).div_ceil(page) * page;
    engine
        .mem_map(CODE_STACK_BASE, stack_size, Permission::READ | Permission::WRITE)
        .map_err(|e| EmuError::new("emu.map", format!("cannot map stack: {e}")))?;
    let rsp = CODE_STACK_BASE + stack_size - 0x1000;
    engine
        .reg_write(Register::Rsp, rsp)
        .map_err(|e| EmuError::new("emu.setup", format!("cannot set rsp: {e}")))?;
    engine
        .mem_write(rsp, &CODE_SENTINEL.to_le_bytes())
        .map_err(|e| EmuError::new("emu.setup", format!("cannot write sentinel: {e}")))?;
    for (name, value) in &opts.regs {
        let register = register_by_name(name)
            .ok_or_else(|| EmuError::new("emu.arg", format!("unknown register {name}")))?;
        engine
            .reg_write(register, *value)
            .map_err(|e| EmuError::new("emu.setup", format!("cannot set {name}: {e}")))?;
    }

    install_hooks(&mut engine, &opts.watch_regs, opts.reads.is_some());
    let stop = opts.until.unwrap_or(CODE_SENTINEL);
    engine.set_exits(&[stop]);
    let timeout = Duration::from_millis(opts.timeout_ms);
    let outcome = engine.emu_start(base, Some(stop), Some(timeout), Some(opts.max_steps));
    let reason = stop_reason(&outcome, engine.data(), opts.max_steps);
    let ok = reason == "exit" && outcome.is_ok();
    let error = match &outcome {
        Err(err) => Some(error_info(err)),
        Ok(_) => None,
    };
    let steps = engine.data().steps;
    let trace_truncated = engine.data().trace_truncated;
    let non_deterministic = engine.data().non_deterministic;
    let mut report = RunReport {
        ok,
        mode: "code",
        image: None,
        code: Some(code_path),
        start: hex(base),
        until: hex(stop),
        stop_reason: reason,
        steps,
        regs: collect_regs(&engine),
        return_value: engine.reg_read(Register::Rax).ok().map(hex),
        trace: opts.trace.as_ref().map(|path| path.display().to_string()),
        trace_entries: engine.data().trace.len() as u64,
        trace_truncated,
        writes: engine.data().writes.len() as u64,
        reads: opts.reads.as_ref().map(|path| path.display().to_string()),
        read_entries: engine.data().reads.len() as u64,
        dump: opts.dump.as_ref().map(|path| path.display().to_string()),
        dump_start: None,
        imports_emulated: false,
        non_deterministic,
        error,
    };
    let trace_entries = std::mem::take(&mut engine.data_mut().trace);
    if let Some(path) = &opts.trace {
        write_trace(path, &trace_entries)?;
    }
    let read_entries = std::mem::take(&mut engine.data_mut().reads);
    if let Some(path) = &opts.reads {
        write_reads(path, &read_entries)?;
    }
    let write_entries = std::mem::take(&mut engine.data_mut().writes);
    if let Some(path) = &opts.writes {
        write_writes(path, &write_entries)?;
    }
    if let Some(path) = &opts.dump {
        let (dump_start, _end) = dump_memory(&engine, path, CODE_STACK_BASE, rsp)?;
        report.dump_start = Some(dump_start);
    }
    let code = exit_code_for(&report);
    Ok((report, code))
}

fn exit_code_for(report: &RunReport) -> u8 {
    match report.stop_reason.as_str() {
        "exit" => 0,
        "unsupported" | "invalid" => 3,
        _ => 1,
    }
}

fn print_report(report: &RunReport, json: bool) {
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(text) => println!("{text}"),
            Err(err) => eprintln!("cannot serialize report: {err}"),
        }
        return;
    }
    println!(
        "mode {} start {} until {} -> {} after {} steps",
        report.mode, report.start, report.until, report.stop_reason, report.steps
    );
    if let Some(value) = &report.return_value {
        println!("rax = {value}");
    }
    if report.trace_entries > 0 {
        println!(
            "trace: {} entries{}",
            report.trace_entries,
            if report.trace_truncated { " (truncated)" } else { "" }
        );
    }
    if let Some(error) = &report.error {
        println!("error [{}] {}", error.code, error.message);
    }
    if report.non_deterministic {
        println!("note: cpuid/rdtsc were emulated deterministically (non_deterministic=true)");
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let first = match argv.first() {
        Some(value) => value.as_str(),
        None => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    if matches!(first, "--version" | "-V" | "version") {
        println!("xa-emu {VERSION}");
        return ExitCode::SUCCESS;
    }
    if first == "--capabilities" || first == "capabilities" {
        let pe = cfg!(feature = "pe");
        if argv.iter().any(|value| value == "--json") {
            println!("{{\"code\":true,\"pe\":{pe}}}");
        } else {
            println!("code=true pe={pe}");
        }
        return ExitCode::SUCCESS;
    }
    if matches!(first, "--help" | "-h" | "help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if first != "run" {
        eprintln!("unknown command {first}\n{USAGE}");
        return ExitCode::from(2);
    }

    let opts = match Options::parse(&argv[1..]) {
        Ok(opts) => opts,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    if opts.help {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }

    let outcome = if opts.image.is_some() {
        if cfg!(feature = "pe") {
            run_image(&opts)
        } else {
            Err(EmuError::new(
                "emu.pe_unavailable",
                "binary built without the `pe` feature; rebuild with `cargo build --release`",
            ))
        }
    } else {
        run_code(&opts)
    };

    match outcome {
        Ok((report, code)) => {
            print_report(&report, opts.json);
            ExitCode::from(code)
        }
        Err(error) => {
            let exit_code = error.exit_code();
            let report = RunReport {
                ok: false,
                mode: if opts.image.is_some() { "pe" } else { "code" },
                image: opts.image.clone(),
                code: opts.code.clone(),
                start: String::new(),
                until: String::new(),
                stop_reason: "error".to_string(),
                steps: 0,
                regs: BTreeMap::new(),
                return_value: None,
                trace: opts.trace.as_ref().map(|path| path.display().to_string()),
                trace_entries: 0,
                trace_truncated: false,
                writes: 0,
                reads: opts.reads.as_ref().map(|path| path.display().to_string()),
                read_entries: 0,
                dump: opts.dump.as_ref().map(|path| path.display().to_string()),
                dump_start: None,
                imports_emulated: false,
                non_deterministic: false,
                error: Some(ErrorInfo {
                    code: error.code.to_string(),
                    message: error.message,
                    address: None,
                    opcode: None,
                }),
            };
            print_report(&report, opts.json);
            ExitCode::from(exit_code)
        }
    }
}

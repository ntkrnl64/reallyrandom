use clap::{Parser, ValueEnum};
use indicatif::{ProgressBar, ProgressStyle};
use mouse_position::mouse_position::Mouse;
use sha2::{Digest, Sha512};
use sha3::Shake256;
use sha3::digest::{ExtendableOutput, XofReader};
use std::io::{self, Write};
use std::thread;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const SYMBOLS: &str = r##"!@#$%^&*()_+~`-={}|:"<>?[]\;',./"##;
const ASCII_PRINTABLE: &str = r##" !"#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\]^_`abcdefghijklmnopqrstuvwxyz{|}~"##;

#[derive(Copy, Clone, Debug, ValueEnum)]
enum AlphabetKind {
    /// A-Z a-z 0-9 - _   (URL-safe; 64 chars)
    Base64Url,
    /// A-Z a-z 0-9         (62 chars)
    Alnum,
    /// A-Z a-z              (52 chars)
    Alpha,
    /// 0-9 a-f              (16 chars)
    Hex,
    /// 0-9                  (10 chars)
    Digits,
    /// Just the symbol set
    Symbols,
    /// All printable ASCII (95 chars, includes space)
    Ascii,
}

impl AlphabetKind {
    fn chars(&self) -> &'static str {
        match self {
            Self::Base64Url => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_",
            Self::Alnum => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            Self::Alpha => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            Self::Hex => "0123456789abcdef",
            Self::Digits => "0123456789",
            Self::Symbols => SYMBOLS,
            Self::Ascii => ASCII_PRINTABLE,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "reallyrandom",
    version,
    about = "Generate cryptographically strong random strings, mixed with live user entropy."
)]
struct Args {
    /// Output length in characters.
    #[arg(short = 'l', long, default_value_t = 32)]
    length: usize,

    /// Built-in alphabet preset.
    #[arg(short = 'a', long, value_enum, default_value_t = AlphabetKind::Base64Url)]
    alphabet: AlphabetKind,

    /// Append the symbol set to the chosen alphabet.
    #[arg(short = 's', long)]
    symbols: bool,

    /// Replace the alphabet entirely with this string (overrides --alphabet/--symbols).
    #[arg(short = 'c', long, value_name = "CHARS")]
    custom: Option<String>,

    /// Mouse-sampling duration in seconds.
    #[arg(short = 't', long, default_value_t = 5)]
    duration: u64,

    /// Skip the mouse-sampling phase.
    #[arg(long)]
    no_mouse: bool,

    /// Skip the typed-text prompt.
    #[arg(long)]
    no_typed: bool,

    /// How many strings to generate.
    #[arg(short = 'n', long, default_value_t = 1)]
    count: usize,

    /// Stretching rounds — each round mixes fresh OS CSPRNG output and a
    /// fresh nanosecond timestamp into the seed (real entropy injection,
    /// not just iterated hashing). 0 disables stretching.
    #[arg(short = 'r', long, default_value_t = 10_000)]
    rounds: u32,

    /// Only print the strings on stdout — no prompts, progress bars, or
    /// stats. Implies `--no-mouse` and `--no-typed` so the run never blocks.
    #[arg(short = 'q', long)]
    quiet: bool,
}

fn build_alphabet(args: &Args) -> Vec<char> {
    let mut chars: Vec<char> = if let Some(custom) = &args.custom {
        custom.chars().collect()
    } else {
        let mut v: Vec<char> = args.alphabet.chars().chars().collect();
        if args.symbols {
            for c in SYMBOLS.chars() {
                if !v.contains(&c) {
                    v.push(c);
                }
            }
        }
        v
    };
    chars.sort_unstable();
    chars.dedup();
    chars
}

/// Cross-platform cursor position. Returns `None` on platforms / sessions
/// where it isn't available (e.g. Wayland without a portal, headless, CI).
fn cursor_pos() -> Option<(i32, i32)> {
    match Mouse::get_mouse_position() {
        Mouse::Position { x, y } => Some((x, y)),
        Mouse::Error => None,
    }
}

fn fill_os_rng(buf: &mut [u8]) {
    getrandom::getrandom(buf).expect("OS CSPRNG unavailable");
}

fn main() -> io::Result<()> {
    let mut args = Args::parse();
    // Quiet mode is for scripting — never block on interactive input.
    if args.quiet {
        args.no_mouse = true;
        args.no_typed = true;
    }
    let alphabet = build_alphabet(&args);

    if alphabet.len() < 2 {
        eprintln!("error: alphabet must contain at least 2 distinct characters");
        std::process::exit(2);
    }
    if alphabet.len() > 256 {
        eprintln!("error: alphabet larger than 256 characters is not supported");
        std::process::exit(2);
    }
    if args.length == 0 || args.count == 0 {
        eprintln!("error: --length and --count must be > 0");
        std::process::exit(2);
    }

    if !args.quiet {
        let bits_per_char = (alphabet.len() as f64).log2();
        let total_bits = bits_per_char * args.length as f64;
        eprintln!(
            "alphabet: {} chars (~{:.2} bits/char) -> ~{:.0} bits per output",
            alphabet.len(),
            bits_per_char,
            total_bits
        );
    }

    let prog_start = Instant::now();
    let mut hasher = Sha512::new();

    // Domain separator + parameters bind output to invocation parameters.
    hasher.update(b"reallyrandom-v2|");
    hasher.update(&(args.length as u64).to_le_bytes());
    hasher.update(&(args.count as u64).to_le_bytes());
    hasher.update(&(alphabet.len() as u64).to_le_bytes());
    for c in &alphabet {
        hasher.update(&(*c as u32).to_le_bytes());
    }

    // Layer 1: OS CSPRNG (BCryptGenRandom on Windows).
    let mut os_buf = [0u8; 64];
    fill_os_rng(&mut os_buf);
    hasher.update(b"OS1|");
    hasher.update(&os_buf);
    os_buf.zeroize();

    // Layer 2: process / ASLR / startup-instant entropy.
    hasher.update(b"PID|");
    hasher.update(&std::process::id().to_le_bytes());
    let stack_addr = &args as *const _ as usize;
    hasher.update(b"ASLR|");
    hasher.update(&stack_addr.to_le_bytes());
    let heap_addr = Box::into_raw(Box::new(0u8)) as usize;
    hasher.update(b"HEAP|");
    hasher.update(&heap_addr.to_le_bytes());
    // SAFETY: pointer was just produced by Box::into_raw and is unique.
    unsafe { drop(Box::from_raw(heap_addr as *mut u8)) };

    // Layer 3: live mouse + high-resolution timer samples, with periodic
    // OS-RNG re-injection so any predictable phase can't dominate the digest.
    if !args.no_mouse {
        let total_ms = args.duration * 1000;
        let pb = ProgressBar::new(total_ms);
        pb.set_style(
            ProgressStyle::with_template(
                "Move your mouse  [{bar:30.cyan/blue}] {percent:>3}% ({elapsed_precise})",
            )
            .expect("valid template")
            .progress_chars("=> "),
        );
        let start = Instant::now();
        let duration = Duration::from_secs(args.duration);
        let mut last: Option<(i32, i32)> = None;
        let mut total = 0u32;
        let mut unique = 0u32;
        let mut mouse_accessible = false;
        while start.elapsed() < duration {
            let pos = cursor_pos();
            let nanos = start.elapsed().as_nanos();
            // Always include high-resolution timing — works on every platform,
            // even when cursor position isn't available.
            hasher.update(b"T|");
            hasher.update(&nanos.to_le_bytes());
            if let Some((x, y)) = pos {
                mouse_accessible = true;
                hasher.update(b"M|");
                hasher.update(&x.to_le_bytes());
                hasher.update(&y.to_le_bytes());
                if last != Some((x, y)) {
                    unique += 1;
                    last = Some((x, y));
                }
            }
            total += 1;
            if total % 32 == 0 {
                let mut tiny = [0u8; 16];
                fill_os_rng(&mut tiny);
                hasher.update(b"OSr|");
                hasher.update(&tiny);
                tiny.zeroize();
            }
            pb.set_position(start.elapsed().as_millis() as u64);
            thread::sleep(Duration::from_millis(8));
        }
        pb.finish_and_clear();
        if !args.quiet {
            if !mouse_accessible {
                eprintln!(
                    "  collected {} timing samples (cursor position unavailable on this session)",
                    total
                );
            } else {
                eprintln!(
                    "  collected {} samples ({} unique cursor positions)",
                    total, unique
                );
                if unique < 2 {
                    eprintln!(
                        "  warning: cursor never moved — relying on OS CSPRNG and timing jitter only."
                    );
                }
            }
        }
    }

    // Layer 4: typed text + completion timestamp. Prompt is shown even in
    // quiet mode (on stderr) so the user knows the program is waiting.
    if !args.no_typed {
        eprint!("Type some random characters and press Enter: ");
        io::stderr().flush()?;
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        let typed_at = prog_start.elapsed().as_nanos();
        hasher.update(b"K|");
        hasher.update(line.as_bytes());
        hasher.update(&typed_at.to_le_bytes());
        line.zeroize();
    }

    // Layer 5: final OS CSPRNG draw, after every user-observable input.
    let mut os_buf2 = [0u8; 64];
    fill_os_rng(&mut os_buf2);
    hasher.update(b"OS2|");
    hasher.update(&os_buf2);
    os_buf2.zeroize();

    // Extract a 64-byte uniform seed (SHA-512).
    let digest = hasher.finalize();
    let mut seed = [0u8; 64];
    seed.copy_from_slice(&digest);

    // Stretching loop: each round mixes a fresh OS CSPRNG draw and a fresh
    // high-resolution timestamp into the seed. Unlike plain iterated hashing,
    // this *does* compound entropy because each round consumes new bytes from
    // the kernel CSPRNG and new sub-microsecond timing jitter.
    if args.rounds > 0 {
        let stretch_start = Instant::now();
        // Only show a bar when the loop is long enough to be perceptible.
        let pb = (args.rounds >= 100_000).then(|| {
            let pb = ProgressBar::new(args.rounds as u64);
            pb.set_style(
                ProgressStyle::with_template(
                    "Stretching seed  [{bar:30.cyan/blue}] {percent:>3}% ({pos}/{len})",
                )
                .expect("valid template")
                .progress_chars("=> "),
            );
            pb
        });
        let mut tiny = [0u8; 16];
        for i in 0..args.rounds {
            fill_os_rng(&mut tiny);
            let mut h = Sha512::new();
            h.update(b"reallyrandom-stretch|");
            h.update(&i.to_le_bytes());
            h.update(&seed);
            h.update(&tiny);
            h.update(&stretch_start.elapsed().as_nanos().to_le_bytes());
            seed.copy_from_slice(&h.finalize());
            if let Some(pb) = &pb
                && i.is_multiple_of(1024)
            {
                pb.set_position(i as u64);
            }
        }
        if let Some(pb) = pb {
            pb.finish_and_clear();
        }
        tiny.zeroize();
        if !args.quiet {
            eprintln!(
                "stretched seed through {} rounds in {:.2?}",
                args.rounds,
                stretch_start.elapsed()
            );
        }
    }

    // Expand the (now stretched) seed to an arbitrary-length CSPRNG stream
    // with SHAKE256 — extract-then-expand a la HKDF.
    let mut shake = Shake256::default();
    sha3::digest::Update::update(&mut shake, b"reallyrandom-XOF|");
    sha3::digest::Update::update(&mut shake, &seed);
    let mut reader = shake.finalize_xof();
    seed.zeroize();

    // Rejection sampling — eliminates modulo bias for non-power-of-2 alphabets.
    let n = alphabet.len() as u32;
    let mask = (n.next_power_of_two() - 1) as u32;
    let mut buf = [0u8; 1];
    let stdout = io::stdout();
    let mut out = stdout.lock();
    for _ in 0..args.count {
        let mut produced = 0usize;
        let mut s = String::with_capacity(args.length * 4);
        while produced < args.length {
            reader.read(&mut buf);
            let v = (buf[0] as u32) & mask;
            if v < n {
                s.push(alphabet[v as usize]);
                produced += 1;
            }
        }
        writeln!(out, "{}", s)?;
        s.zeroize();
    }
    Ok(())
}

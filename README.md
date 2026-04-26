# reallyrandom

A Rust CLI that generates cryptographically strong random strings, mixing the
OS CSPRNG with **live user entropy** (mouse movement, sub-microsecond timing
jitter, typed text) and a stretching loop that injects fresh kernel randomness
on every round.

## Why

`getrandom` alone is already cryptographically secure on every modern OS. This
tool exists for the cases where you want **defense in depth**: an extra
independent entropy source that the OS CSPRNG cannot observe, plus an
auditable, single-binary derivation that any reviewer can read end-to-end.

The output is **never weaker than the OS CSPRNG** — every other source is
mixed in via SHA-512, and SHA-512 cannot reduce entropy.

## Install / build

```bash
cargo build --release
./target/release/reallyrandom --help
```

Cross-platform: cursor sampling uses the `mouse_position` crate
(`GetCursorPos` on Windows, `CGEventSource` on macOS, X11 on Linux). On
sessions where cursor position isn't available (Wayland without a portal,
headless, CI), the mouse phase silently degrades to pure timing-jitter
samples — everything else still works.

Linux build prerequisite: `libxcb` / `libx11` development headers
(`libx11-dev` on Debian/Ubuntu, `libX11-devel` on Fedora). Not needed on
Windows or macOS.

## Usage

```bash
# Default: 32 base64url chars, 5s of mouse sampling, typed-text prompt,
# 10 000 stretching rounds.
reallyrandom

# 40-char password with the symbol set appended, 3 of them.
reallyrandom -l 40 -s -n 3

# Hex token, no interaction, quiet (just the string on stdout).
reallyrandom -a hex -l 64 --no-mouse --no-typed -q

# Custom alphabet.
reallyrandom -c "ACGT" -l 100 --no-mouse --no-typed -q

# Crank the stretching loop.
reallyrandom -r 1000000
```

### Options

| Flag | Default | Meaning |
|---|---|---|
| `-l, --length` | `32` | Output length in characters |
| `-n, --count` | `1` | How many strings to generate |
| `-a, --alphabet` | `base64-url` | `base64-url` / `alnum` / `alpha` / `hex` / `digits` / `symbols` / `ascii` |
| `-s, --symbols` | off | Append `` !@#$%^&*()_+~`-={}|:"<>?[]\;',./ `` to the chosen alphabet |
| `-c, --custom` | — | Replace the alphabet entirely (any unicode) |
| `-t, --duration` | `5` | Mouse-sampling duration in seconds |
| `--no-mouse` | off | Skip the mouse-sampling phase |
| `--no-typed` | off | Skip the typed-text prompt |
| `-r, --rounds` | `10000` | Stretching rounds (each round mixes fresh OS RNG + timestamp) |
| `-q, --quiet` | off | Only print the strings on stdout. Implies `--no-mouse` and `--no-typed` so the run never blocks. |

## How the entropy is mixed

Everything is absorbed into a single **SHA-512** instance with domain
separators between sources, then the digest is **stretched** with fresh
randomness, then **expanded** with **SHAKE256** as a CSPRNG stream:

```
SHA-512( params
       | OS_RNG_1  (64 bytes from getrandom / BCryptGenRandom)
       | PID, ASLR stack addr, heap addr
       | mouse samples × N    (cursor x,y + nanos timer per sample)
       | OS_RNG_periodic      (16 bytes re-injected every 32 mouse samples)
       | typed line + completion timestamp
       | OS_RNG_2  (64 bytes, drawn after every observable input)
       )
   ↓
seed (64 bytes)
   ↓ stretching loop, R rounds:
   ↓   seed = SHA-512( "stretch" | i | seed | fresh_OS_RNG | fresh_nanos )
   ↓
SHAKE256( "XOF" | seed )  →  rejection-sampled into the chosen alphabet
```

### Why each piece

- **OS CSPRNG (`getrandom`)** — baseline. Calls `BCryptGenRandom` on Windows.
  Drawn before user input, periodically during the mouse loop, and again
  after the typed-text prompt.
- **Mouse position + nanosecond timer** — `Instant` wraps
  `QueryPerformanceCounter`, so each sample carries sub-microsecond timing
  jitter on top of cursor coordinates.
- **Typed text + keystroke time** — high-variance human input plus the moment
  the Enter key landed.
- **PID / ASLR addresses** — cheap OS-randomization mix-in.
- **Stretching loop** — the part most people get wrong: plain iterated
  hashing does **not** add entropy. This loop calls `getrandom` *and* reads
  the high-resolution timer on every round, so each round actually consumes
  fresh kernel-CSPRNG output and fresh timing jitter. 10 000 rounds takes
  about 3 ms.
- **SHAKE256 expansion** — extract-then-expand (HKDF-style). Lets `--length`
  be arbitrarily large without truncation or repeated hashing tricks.
- **Rejection sampling** — uses a power-of-two mask per byte and rejects
  out-of-range values, eliminating modulo bias for non-power-of-two
  alphabets (e.g. 95-char ASCII).
- **`zeroize`** — wipes the seed buffer, both OS-RNG buffers, the typed
  line, the per-round entropy buffer, and each generated string after
  printing.

## Security caveats

- This is a **defense-in-depth supplement** to the OS CSPRNG. If your threat
  model is "the OS CSPRNG is backdoored," this tool helps; for everything
  else, plain `getrandom` is already enough.
- Mouse and timer samples leak through normal OS APIs; an attacker with code
  execution on the same machine can observe them. Treat the *user-entropy*
  contribution as defense against passive remote adversaries, not local ones.
- The typed-text prompt echoes to the terminal — don't paste anything you
  consider secret on its own.
- On Wayland / headless sessions cursor sampling is unavailable; the mouse
  phase falls back to timing-jitter only. The output is still safe (the OS
  CSPRNG floor still holds), it just loses one entropy source.

## License

GPL-3.0. See [LICENSE](LICENSE).

# KeyQuest V1.5

**KeyQuest** searches a specified private-key range for a match to a Bitcoin P2PKH address derived from a compressed public key, or to a raw hash160. It is intended for cryptographic puzzles such as the [1000 BTC Bitcoin Challenge](https://privatekeys.pw/puzzles/bitcoin-puzzle-tx). Hybrid and Random modes visit keys in different orders without repeating them during an uninterrupted scan. A search stops when it finds a match or exhausts the range.

![KeyQuest V1.5 Hybrid statistics](screenshots/keyquest-hybrid-v1.5.png)

*Hybrid search with demonstration data. Speed varies by machine.*

## Prerequisites

- Linux on an x86-64 CPU with AVX2, BMI2, ADX, and FMA. AVX512 is optional.
- A C++17 compiler with OpenMP support and GNU Make. On Debian or Ubuntu:

  ```bash
  sudo apt-get update
  sudo apt-get install build-essential
  ```

- For optional features: the `openssl` command for result encryption; `msmtp`
  or `sendmail` for email notifications; and `curl` to include the public IP
  address in those notifications. No OpenSSL development package is needed.

## Installation

Clone the repository and build the executable locally:

```bash
git clone https://github.com/Benjade/KeyQuest.git
cd KeyQuest
make
```

`make` produces a single `KeyQuest` executable in the project root. At runtime,
it selects AVX512F/BW/DQ/VL hashing when supported by both the CPU and operating
system; otherwise it uses AVX2, with SHA-NI where available. The default build
uses `CPU=native` for tuning but retains the AVX2 instruction baseline. Use
`make CPU=generic` to disable native tuning. Build on the target system for
library compatibility; no precompiled binary is distributed.

## Usage

Run the program and follow the interactive prompts:

```bash
./KeyQuest [-c] [-b <batchSize>] [-d]
```

| Option | Effect |
| --- | --- |
| `-c` | Load reusable settings from `config.txt` for a new search. |
| `-b <batchSize>` | Set the ECC batch size (default: `512`). |
| `-d` | Print every generated private key for debugging. Use only in controlled tests. |

`config.txt` is not shipped with the source. Choosing **Save configuration**
creates it locally with reusable input settings. Search progress is saved
separately in a checkpoint.

**Quick test (Puzzle 70):**

```bash
./KeyQuest
# When prompted, enter:
#   Address:  19YZECXj3SxEZMoUeJ1yiPsw8xANe7M7QR
#   Range:    349b84b6431a000000:349b84b6431affffff
#   Suffix:   6
```

For a new search, the menu collects the following settings. Select a saved
checkpoint first if you intend to resume a search.

1. **Encryption:** Choose whether to encrypt a found result. This requires the
   `openssl` command.

2. **Workers:** Choose the OpenMP worker count (default: the available logical
   processors).

3. **Target:** Enter a mainnet P2PKH address derived from a compressed public
   key (for example, `19YZECX...`) or a 40-digit hexadecimal hash160. P2SH addresses
   and addresses derived from uncompressed public keys are not supported.

4. **Range:** Enter an inclusive hexadecimal range as `<start>:<end>`. Keys
   must be valid secp256k1 private scalars, from `1` through the curve order
   minus one.

5. **Suffix length and mode:** Enter `0` for Random mode over the entire range.
   Any positive suffix length, including the full range width, selects Hybrid
   mode. Hybrid visits suffix chunks in a randomized order within each prefix.

6. **Worker progress:** Choose whether to display a sampled key for each worker.

7. **Saved settings and checkpoint name:** Optionally save the input settings
   to `config.txt` and assign a display name to this search's checkpoint.
   Saving settings does not save search progress.

The live display reports:

- Speed in millions of keys per second.
- Keys checked, valid keys in the range, suffix combinations (`16^n`), and percentage covered.
- Prefix rotation and completion counts, elapsed time, and an estimated time to complete the scan.
- An optional key sample from each worker's current batch.

The key ETA assumes a match exists and places it near the midpoint of the
remaining work; it does not predict where a key will actually appear. Workers
advance independently, so the displayed prefixes need not be sorted even
though their assignment is deterministic.

### Checkpoints and resume

Each search creates a unique `KeyQuest.checkpoint.<id>` in its working
directory. At startup, the menu lists saved searches by mode, range, and
progress. Enter a number to resume one, `Y` for the most recent, or `0`/`N` for
a new search. A new search never overwrites another checkpoint. The older
`KeyQuest.checkpoint` filename is also recognized.

A new search may have a display name of up to 120 UTF-8 bytes, including spaces
and accents. The name appears in the menu but does not determine the filename;
multiple searches may share a display name. Checkpoints created before names
were supported remain available.

A checkpoint stores the target, range, mode, batch size, randomized order, and
worker positions. Resume with the saved worker count; omit `-b` or use the
saved value. A different explicit batch size is rejected. If moving to another
machine, copy the checkpoint into the directory from which you run KeyQuest.

Press **Ctrl-C** to finish the current batches, save an exact restart point,
and leave the final statistics on screen. KeyQuest also saves periodically. An
abrupt termination may replay keys checked since the last saved point, but it
will not skip keys. A completed search or a saved match removes only its own
checkpoint. Only one KeyQuest process may use a working directory at a time;
use separate directories for simultaneous searches.

### Result and notifications

When a match is found, KeyQuest saves the private key first, then displays the
result directly below the final statistics. It appends the result to
`keyfound.txt`. With encryption enabled, the latest result is
`keyfound.txt.enc`; previous encrypted results are retained as numbered files.
If encryption is interrupted, keep any `keyfound.recovery.*` plaintext file
until the result is recovered.

![KeyQuest V1.5 result example](screenshots/keyquest-found-v1.5.png)

*Result shown with a public demonstration key.*

#### Email notifications

After saving and displaying a match, KeyQuest attempts to send an HTML email
with the private key, public key, WIF, and search statistics. Before building,
set `MAIL_TO` and `MAIL_FROM` in `KeyQuest.cpp` to valid email addresses;
`MAIL_FROM` should match the sender configured in your mail transport. The
default `MAIL_PROGRAM` is `msmtp -t`. Delivery requires a configured transport,
but a delivery failure does not discard the saved result. The email contains
the private key and WIF in plain text even when the local result file is
encrypted.

For `msmtp`, install the package and configure your SMTP account locally. For
example, on Debian or Ubuntu:

```bash
sudo apt-get install msmtp
```

Example `~/.msmtprc` (replace all placeholders with your provider's settings):

```text
defaults
auth           on
tls            on
tls_trust_file /etc/ssl/certs/ca-certificates.crt

account        default
host           smtp.example.com
port           587
user           your_username
password       your_password
from           your_email@example.com
```

Keep credentials in that local file, not in this repository. Restrict its
permissions with `chmod 600 ~/.msmtprc`, and test the transport separately:

```bash
printf 'To: you@example.com\nSubject: KeyQuest test\n\nTest\n' | msmtp -t
```

Alternatively, install and configure `sendmail` and set `MAIL_PROGRAM` in
`KeyQuest.cpp` to `/usr/sbin/sendmail -t` before building. The optional `curl`
command adds the public IP address to the email.

![KeyQuest V1.5 email notification preview](screenshots/keyquest-email-v1.5.png)

*KeyQuest V1.5 email notification preview.*

## Features

- **Hybrid search**: assigns prefixes to workers in a deterministic sequence and
  permutes each prefix's suffix chunks without replacement. Workers share
  chunks when there are fewer prefixes than workers.
- **Random search**: permutes chunks across the entire range without
  replacement and distributes them among workers.
- **Complete coverage**: keys within a chunk are sequential; each full ECC
  block covers `2 × batchSize` keys. An uninterrupted full scan checks every
  valid key once. Older Hybrid checkpoints retain their explored prefixes
  while the remaining prefixes enter the new schedule without overlap.
- **Multi-threaded**: leverages OpenMP with a configurable thread count.
- **Live statistics**: displays speed (Mkeys/s), progress percentage, total restarts, and per-thread status.
- **Email alerts**: high-priority HTML notification on key discovery.
- **Optional encryption**: AES-256-CBC encryption of result file with passphrase protection.
- **Config persistence**: save and reload settings via `config.txt` for repeatable runs.

## Optimizations

- **Automatic vector hashing**: AVX512F/BW/DQ/VL on supported systems, otherwise AVX2 with optional SHA-NI for SHA-256.
- **Batch EC operations**: precomputed point tables, batched field inversion, and direct output of computed points without temporary point copies.
- **Batched counters**: workers accumulate progress before updating the shared total.
- **Minimal allocations**: thread-local buffers and reuse to reduce latency.
- **Terminal UI**: a stats thread refreshes the alternate screen during a
  search; Ctrl-C leaves the final statistics on the normal screen.

## Third-Party Code

- **Elliptic-curve and support routines:** Jean-Luc Pons, from [VanitySearch](https://github.com/JeanLucPons/VanitySearch) and [BSGS](https://github.com/JeanLucPons/BSGS). `IntMod.cpp` also retains disabled `divstep62` reference code credited to Peter Dettman.
- **Vector hashing and P2PKH decoding:** Ivan M. (credited as CryptI in later source history). The [original AVX2 hash libraries](https://github.com/mangusss/AVX2-SHA256-and-RIPEMD160) provide the SHA-256 and RIPEMD-160 kernels; the AVX512 kernels adapt that implementation to 16 lanes. The earliest public commit located for the P2PKH decoder is signed CryptI.
- **SHA-NI SHA-256 kernel:** Alex Stapleton, from [cursed-jwt](https://github.com/public/cursed-jwt).

The MIT copyright and permission notices published under the names Ivan M., CryptI, and Alex Stapleton are reproduced below.

## Donation

If you find **KeyQuest** useful, consider support:

```
1Bitcoinfr7ZVB1cFVgLJJcweVt8JR2Z3o
```

## Changelog [1.5]

- One executable selects the AVX512 or AVX2 hash path at runtime; AVX512 source files are in the project root.
- Fixed the missing-key defect in both former AVX2 and AVX512 versions: suffixes are now covered without replacement, including lengths 3 to 6 and batch boundaries.
- Hybrid and Random cover the requested range without repeated keys in an uninterrupted run.
- Both modes save a checkpoint for an exact resume after Ctrl-C. A crash can replay work since the last periodic save without skipping keys.
- Separate checkpoint files preserve multiple paused searches, and Ctrl-C leaves the statistics visible.
- Progress, ETA and result display reflect the corrected search, with the found key saved before notifications.
- Hybrid searches now visit prefixes across the whole range early, including when resuming an older checkpoint. The per-thread display omits leading zero padding before the prefix.

## Changelog [1.3] – 2025-05-07

### Build system — `Makefile`
* **Portable flags**   `CPU`, `PROF`, `LTO` variables allow:
  * ISA selection (`generic`, `native`, `znver1`, …)  
  * debug / release / two‑pass **PGO** builds  
  * optional link‑time optimisation (`-flto=auto`)
* **Linker autodetect** &nbsp;(`mold → gold → bfd`) via&nbsp;``-fuse-ld``&nbsp;fixes the previous error.
* Dropped hard ``-fno-exceptions`` / ``-fno-rtti`` to restore normal exception handling.
* Common optimisation switches gathered in ``BASEFLAGS``.
* New helper targets: `dev`, full `pgo`, and `fix_rdtsc`.
* `clean` also removes profiling artefacts.

### Core code
* ``HASH_BATCH_SIZE`` **increased 8 → 16**.  
  SHA‑256 + RIPEMD‑160 path now feeds the AVX2 kernels in two consecutive 8‑wide waves, giving roughly **+8–10 %** throughput (model‑dependent).

## Changelog [1.2] – 2025-05-04

### New Features
- **Full-range key sampling**  
  Uniformly generate a 256-bit integer within `<start:end>` using `bigNumRandom()`, then offset by `startBN` to produce the private key.
- **Big-integer support**  
  - `bigNumCompare()` for precise comparison of arbitrary-length integers.  
  - `bigNumRandom()` for uniform random sampling below `sizeBN`.

### Improvements
- **Binary key initialization**  
  Construct a 32-byte `privBin[32]` from big-int limbs and invoke `batchKey.Set32Bytes(privBin)` instead of hex parsing.
- **RNG unification**  
  Removed OpenSSL; all randomness now provided by `std::mt19937_64`.
- **Code clarity & organization**  
  - Introduced `sizeBN` and `totalBits` to document range boundaries.  
  - Moved range parsing and validation ahead of thread setup.  
  - Removed obsolete flags (`g_altBufferUsed_display`) and streamlined configuration logic.

## Changelog [1.1] 2025-05-03

### 1. Configuration & Command-Line Interface

- **Dynamic batch size**  
  - **Old:** `POINTS_BATCH_SIZE` fixed at 512.  
  - **New:** `g_pointsBatchSize` defaults to 512 and can be overridden with `-b <batchSize>`.

- **Enhanced config loading**  
  - Retains `-c` to load `config.txt`, but now prompts more interactively for encryption, thread count, address, range and random-hex count, with an option to save.

- **Full-random mode support**  
  - **Old:** hybrid mode required `randomHexCount > 0`.  
  - **New:** entering `0` activates “full-random” suffix generation across the entire range (`g_fullRandomMode`).

---

### 2. Search Modes & Suffix Generation

- **Hybrid vs. full-random**  
  - New flag `g_fullRandomMode` automatically set when `randomHexCount == rangeLength`, allowing seamless switch between suffix-per-prefix and pure random.

- **Flexible suffix length**  
  - Suffix generation now handles any length up to the full range hex width.

---

### 3. Performance & Batching

- **Pre-computed ECC points**  
  - **Old:** always 512 pre-computed points.  
  - **New:** pre-computes exactly `g_pointsBatchSize` for better memory use and cache locality.

- **Adaptive hashing buffers**  
  - SHA256/RIPEMD-160 batches sized by `HASH_BATCH_SIZE` and `g_pointsBatchSize`, replacing giant static arrays with `std::array`/`std::vector`.

- **Modern alignment & containers**  
  - Uses `std::vector`, `std::array`, `alignas`, and `thread_local` for RNG, vector math, and batch buffers.

---

### 4. Display & Statistics

- **Unified summary box**  
  - Combines speed, total tested, total combos, percent progress, restarts, and elapsed time into one scrolling box.

- **Optional thread-progress view**  
  - Toggle per-thread key previews with `g_showThreadProgress`.

- **Reduced mutex contention**  
  - Throttles UI updates via `kREFRESH_DELAY` to minimize lock overhead.

---

### 5. Email & Encryption

- **Streamlined encryption prompt**  
  - If encryption is enabled in config, prompt for passphrase up front.

- **Same AES-256-CBC + PBKDF2 flow**  
  - Retains `openssl enc -aes-256-cbc -pbkdf2` but with cleaner file-cleanup logic.

- **HTML email template unchanged**  
  - Presentation and sending via `msmtp` or `sendmail` remain identical.

---

### 6. Code Modernization & Maintenance

- **Removed redundancies**  
  - Dropped oversized static buffers; replaced with STL algorithms (`std::fill_n`, `std::reverse`).

- **C++11+ idioms**  
  - Widespread use of `std::atomic`, `std::mutex`, `std::thread`, `std::ostringstream`, and range-based loops.

- **Improved input validation**  
  - Validates hex-range formatting, suffix count, and prompts user clearly on errors.

## Third-Party MIT Notices

The single executable uses SHA-NI for SHA-256 on the AVX2 path when CPUID
reports support. The AVX512 path uses its 16-lane SHA-256 implementation.
SHA-NI adds no dependency beyond the executable's normal runtimes.

`sha256_shani_mb.S` is adapted from the `cursed-jwt` four-stream SHA-NI kernel
(commit `3e56e616d702e3462d5183653e4e70ad03e82d22`). The following MIT
notice covers the AVX2 and AVX512 hash kernels, P2PKH decoder, and SHA-NI kernel.

MIT License

Copyright (c) 2024 Ivan M.
Copyright (c) 2025 CryptI
Copyright (c) 2026 Alex Stapleton

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

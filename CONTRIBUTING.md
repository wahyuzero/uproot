<!--
  This Source Code Form is subject to the terms of the Mozilla Public
  License, v. 2.0. If a copy of the MPL was not distributed with this
  file, You can obtain one at https://mozilla.org/MPL/2.0/.
-->

# Contributing to uProot

Thanks for helping improve `uProot`. Here are the short guidelines that keep builds clean across Android devices, Linux kernels, and all three architectures.

## Reporting Bugs

Good bug reports are easy to reproduce. Please include:

- Host details: `uname -a`, Android version (if on Termux), SoC/GPU, `getconf PAGESIZE`, and `./uproot --version`
- Guest distro and architecture (e.g. Alpine 3.21 `aarch64`, Debian 12)
- A minimal reproducer (using `--ephemeral` when possible so it does not depend on local rootfs state)
- Whether the issue still happens with `--no-fast-svc` (for core issues) or `--gpu=memfd` (for GPU issues)

## Device & Benchmark PRs

Tested hardware reports and `uproot-bench` results are always welcome:

- Put new host rows and full `uproot-bench --with-proot --syscall` tables in [docs/TESTED.md](docs/TESTED.md) (`## 1. Tested Hosts` and `## 3. Community Benchmarks`).
- Keep `README.md` concise; avoid adding new benchmark tables directly to `README.md`.
- Note clearly what was tested and what was not (for example, direct Turnip KGSL vs the `--gpu` sidecar).

## Code Pull Requests

- **Keep PRs focused:** stick to one bug fix or one cohesive feature per PR. Do not mix structural refactors with bug fixes or behavior changes.
- **State your test coverage:** mention the device, kernel, and distro you tested on, plus any paths left untested (*tested on X, untested on Y*).
- **Issue trailers:** use `Fixes #123` only when the fix has been verified on the target hardware/environment; otherwise use `Addresses #123` so the issue stays open for confirmation.
- **Attribution:** if a PR needs adjustments for cross-architecture or CI invariants before landing, original `Author:` / `Co-authored-by:` attribution is preserved.

### Core (`src/`) Guidelines

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the overall design.

- **Freestanding C11 + minimal assembly:** `src/` has zero runtime dependencies (no `libc`, NDK, or third-party libraries). Heavy features belong in out-of-process sidecars such as `gpu/`, not in `src/`.
- **Zero-warning 3-arch build:** verify locally before opening a PR (matches CI):
  ```sh
  for A in x86_64 armv7l aarch64; do make clean && make ARCH=$A; done
  ```
- **AArch64 binary invariants:** `0` NEON/FP instructions (`-mgeneral-regs-only`), `x28` stays reserved (`-ffixed-x28` for Go guests), `sigsys_handler` prologue frame `<= 168 B` (mark cold helpers `noinline` and keep large buffers off its stack), `0` `RWE` `PT_LOAD` segments (`W^X`), `p_align == 0x10000` (`64 KB`), and `0` `PT_INTERP`/`PT_DYNAMIC`.
- **ABI v3 compatibility:** keep `ulexec_config_t` layout intact (`sizeof(ulexec_config_t) == 19036`, `offsetof(ulexec_config_t, upper_dir) == 18524`, `ULEXEC_MAGIC == 0x554C4558U`).
- **Runtime probing, no hardcoding:** never branch on phone model, OEM, SoC name, or kernel version (`if (kernel >= 5.10)` breaks Android seccomp environments). Probe capabilities at runtime (`AT_PAGESZ`, `getrlimit`, `errno`, `dlopen`, extension queries) and degrade cleanly (*Try-Native -> Fallback*) without breaking older devices.

### Sidecar (`gpu/`) Guidelines

- Keep sidecars strictly out-of-process; never import GPU or NDK headers into `src/`.
- Build with `-Wall -Wextra -Werror` (`0` warnings), keep `0` `strcpy` calls, and run:
  ```sh
  make -C gpu test
  ```
- Preserve guest ICD ABI compatibility: `glibc <= GLIBC_2.34`, `musl` `DT_NEEDED=[libc.so]`, and `bionic` `DT_NEEDED=[libdl.so, libc.so]`.

## Licensing (Clean-Room MPL-2.0)

- `uProot` is licensed under the [Mozilla Public License 2.0](LICENSE).
- Add the `MPL-2.0` license header to every new file.
- Keep all contributions clean-room: do not copy code from GPL, LGPL, or AGPL projects.

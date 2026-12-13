# Contributing

## Contribution model

The repository accepts changes through pull requests.

- External contributors fork the repository, create a branch in the fork, push
  the branch, and open a pull request against `main`.
- Repository collaborators create a branch in this repository, push the
  branch, and open a pull request against `main`.
- Direct pushes, force pushes, and deletion of `main` are not part of the
  contribution workflow.
- The repository owner reviews and merges accepted pull requests.

GitHub lists an author as a repository contributor after a commit attributed
to that author is merged into the default branch. Repository write access is
not required for contributor attribution.

## Engineering scope

Accepted changes must preserve the telemetry-only security boundary described
in [SECURITY.md](SECURITY.md). The current project does not accept changes
that:

- expose arbitrary kernel or process-memory access;
- patch kernel or user memory;
- hook kernel dispatch tables, interrupts, or executable code;
- hide processes, modules, drivers, handles, files, or registry entries;
- terminate, suspend, or block processes from the kernel driver;
- add account-enforcement policy to the collector;
- add production signing credentials or private keys.

Changes outside this boundary require a separate design proposal, threat
model, protocol review, and maintainer approval before implementation.

## Branches and commits

Create branches from the current `main` branch:

```bash
git switch main
git pull --ff-only origin main
git switch -c <type>/<short-description>
```

Use one of these branch prefixes:

- `feat/` for a new capability;
- `fix/` for a defect correction;
- `test/` for test coverage;
- `docs/` for technical documentation;
- `build/` for build and CI changes;
- `refactor/` for behavior-preserving code changes.

Keep each commit buildable and limited to one technical purpose. Use the
commit form `<type>(<scope>): <summary>`, for example:

```text
fix(protocol): reject truncated event batches
```

Do not rewrite a shared branch after another contributor has based work on it.

## Build and test requirements

User-mode changes must pass:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Changes affecting pointer width, structure layout, process enumeration, or
Windows API use must also pass the Win32 build:

```powershell
cmake -S . -B build-win32 -A Win32
cmake --build build-win32 --config Release
ctest --test-dir build-win32 -C Release --output-on-failure
```

Portable-core changes must pass with AddressSanitizer and
UndefinedBehaviorSanitizer on a supported Clang or GCC environment.

### Test policy

New functionality and every bug fix must come with automated tests in the same
pull request: a CTest case for C code, or a `unittest` case for the Python
tools. A bug fix adds a test that fails without the fix. Behavior that can only
be checked on real hardware, such as a kernel driver load, is documented with
the manual validation steps and their output instead. Reviewers do not merge a
change that removes coverage without explaining why.

### Fuzzing

`fuzz/` holds libFuzzer targets for the portable parsers that read hostile
input: `fuzz_json_escape` (JSON escaping and UTF-8 repair),
`fuzz_range_index` (module range index and PE integrity mask, checked against
a brute-force model), `fuzz_pe` (PE parsing, section materialization,
relocation and import masking), `fuzz_manifest_envelope` (signed
`ac-manifest-v2` parsing; the harness signs each input with a test key so
the body parser is reached, and also parses it as a lone entry line to check
the `size=`/`path=` grammar and its canonical re-rendering) and `fuzz_ed25519` (signature verification).
Each asserts invariants beyond memory safety and aborts when one fails.

ClusterFuzzLite runs them on every pull request that touches `src/`, `fuzz/`
or `.clusterfuzzlite/` for five minutes (`cflite-pr`, AddressSanitizer), and
weekly for an hour per sanitizer (`cflite-batch`, AddressSanitizer and
UndefinedBehaviorSanitizer). A crash input is attached to the failed run.

Build them locally with LLVM Clang (Linux, or Homebrew `llvm` on macOS):

```sh
cmake -S . -B build-fuzz -DAC_BUILD_FUZZERS=ON -DCMAKE_C_COMPILER=clang
cmake --build build-fuzz --target fuzzers
./build-fuzz/fuzz/fuzz_pe -max_total_time=60 fuzz/corpus/fuzz_pe
ctest --test-dir build-fuzz -L fuzz    # replay every seed corpus
```

`AC_BUILD_FUZZERS` is `OFF` by default and adds the `fuzz.*` CTest entries
only when enabled. Apple clang and GCC have no libFuzzer, so with them the
targets link `fuzz/standalone_main.c` instead: it replays the files and
directories it is given and then `-runs=N` random mutations of them under
AddressSanitizer and UndefinedBehaviorSanitizer, without coverage guidance.
Pass a crash file to either build to reproduce it. When a harness finds a
bug, add the minimized input to `fuzz/corpus/<target>/` with the fix.

Kernel-driver changes must include:

- the Visual Studio, Windows SDK, and WDK versions used;
- a successful Release x64 WDK build;
- relevant `InfVerif`, static-analysis, or Driver Verifier output;
- IRQL, allocation-lifetime, callback-unload, and IOCTL-validation analysis;
- no new pageable operation in a callback path unless the callback contract
  explicitly permits it.

Protocol changes must update the driver, collector, compile-time ABI
assertions, protocol version when compatibility changes, event schema,
integration documentation, and malformed-input tests in the same pull
request.

## Pull request requirements

Every pull request must:

1. describe the technical problem and implementation;
2. identify the affected component and public contract;
3. link the relevant issue when one exists;
4. include reproducible validation commands and results;
5. update technical documentation for interface or behavior changes;
6. preserve warning-free builds with warnings treated as errors;
7. pass all required GitHub Actions checks;
8. receive approval from the code owner before merge.

The maintainer may request splitting a pull request when independent changes
cannot be reviewed or reverted separately.

## Code formatting

This repository uses EditorConfig to maintain consistent formatting across editors. Please ensure your editor supports and respects the repository's .editorconfig file.

## Issue selection

Issues labeled
[`good first issue`](https://github.com/amandykovxd/anticheat/labels/good%20first%20issue)
contain bounded tasks suitable for a first contribution. Issues labeled
[`help wanted`](https://github.com/amandykovxd/anticheat/labels/help%20wanted)
identify work for which external implementation is requested.

Comment on an issue before implementation when the work changes the kernel
driver, shared protocol, event schema, or integration contract.

## Security reports

Do not open a public issue for a vulnerability that could cause kernel memory
corruption, unauthorized device access, callback unload races, or IOCTL
validation bypass. Use a private GitHub security advisory as specified in
[SECURITY.md](SECURITY.md).

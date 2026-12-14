# Contributing

## Proposing a change

The repository accepts changes through pull requests against `main`.

- External contributors fork the repository, push a branch to the fork, and
  open a pull request.
- Repository collaborators push a branch to this repository and open a pull
  request.
- Direct pushes, force pushes, and deletion of `main` are not part of the
  workflow. The repository owner reviews and merges accepted pull requests.

Comment on an issue before implementation when the work changes the kernel
driver, shared protocol, event schema, or integration contract.

## Engineering scope

Accepted changes must preserve the telemetry-only boundary described in the
[security model](docs/security-model.md). The project does not accept changes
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

Create branches from the current `main` with one of the prefixes `feat/`,
`fix/`, `test/`, `docs/`, `build/`, or `refactor/`:

```bash
git switch main
git pull --ff-only origin main
git switch -c <type>/<short-description>
```

Keep each commit buildable and limited to one technical purpose. Use the
commit form `<type>(<scope>): <summary>`, for example
`fix(protocol): reject truncated event batches`. Do not rewrite a shared
branch after another contributor has based work on it.

## Build and test

User-mode changes must pass the x64 build:

```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Changes affecting pointer width, structure layout, process enumeration, or
Windows API use must also pass the same commands with `-A Win32`.
Portable-core changes must pass with AddressSanitizer and
UndefinedBehaviorSanitizer on a supported Clang or GCC environment. macOS and
Linux builds, the driver build, and fuzzing are described in
[docs/building.md](docs/building.md) and [docs/testing.md](docs/testing.md).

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

## Test policy

New functionality and every bug fix must come with automated tests in the same
pull request: a CTest case for C code, or a `unittest` case for the Python
tools. A bug fix adds a test that fails without the fix. Behavior that can only
be checked on real hardware, such as a kernel driver load, is documented with
the manual validation steps and their output instead. Reviewers do not merge a
change that removes coverage without explaining why.

When a fuzz harness finds a bug, add the minimized input to
`fuzz/corpus/<target>/` with the fix ([Fuzzing](docs/testing.md#fuzzing)).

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

The repository's [`.editorconfig`](.editorconfig) sets the formatting rules:
UTF-8, LF line endings, a final newline, and spaces (4 for C, Python and
CMake; 2 for YAML and JSON), with tabs for Godot scripts and the Unreal
plugin. Make sure your editor applies it.

`indent_size` governs block indentation only. Keep the existing alignment of
block comments (` * ` under the opening `/*`) and of wrapped expressions and
argument lists; don't re-indent them to a multiple of 4. If you run
[editorconfig-checker](https://github.com/editorconfig-checker/editorconfig-checker),
disable its indentation-size check (`--disable-indent-size`), which reports
those aligned lines as errors. Don't send whole-tree reformatting PRs; fix
formatting in the lines you change.

## Issue selection

Issues labeled
[`good first issue`](https://github.com/amandykovxd/anticheat/labels/good%20first%20issue)
contain bounded tasks suitable for a first contribution. Issues labeled
[`help wanted`](https://github.com/amandykovxd/anticheat/labels/help%20wanted)
identify work for which external implementation is requested.

## Security reports

Do not open a public issue for a vulnerability. Report it privately as
described in [SECURITY.md](SECURITY.md).

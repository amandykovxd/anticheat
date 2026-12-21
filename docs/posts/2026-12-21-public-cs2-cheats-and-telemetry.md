---
layout: default
title: "Six public CS2 cheats: what they leave behind and what my collector records"
description: "A static read of six public Counter-Strike 2 cheat repositories, grouped by technique, mapped to the events this anti-cheat emits, and to the gaps it does not cover."
date: 2026-12-21
---

# Six public CS2 cheats: what they leave behind and what my collector records

21 December 2026

I read the source of six public Counter-Strike 2 cheats at pinned revisions
and asked one question for each: if this ran next to the game, which event
would my collector write, and what would it miss? This post is the answer,
grouped by technique rather than by project.

The project is an open-source, telemetry-first anti-cheat: a Windows
user-mode collector, an optional kernel driver that reports callbacks, a Linux
procfs sensor, and a reference receiver that verifies the logs and runs
correlation rules on the server. It does not block, kill or ban anything. The
detection events below carry a `verdict` of `signal_only` or
`telemetry_only`, and the client takes no action on any of them.

## Contents

- [Ground rules](#ground-rules)
- [The six repositories](#the-six-repositories)
- [Internal DLLs: manual mapping, VMT copies and trampolines](#internal-dlls-manual-mapping-vmt-copies-and-trampolines)
- [External user-mode clients: handles, an overlay and synthetic input](#external-user-mode-clients-handles-an-overlay-and-synthetic-input)
- [External clients backed by a kernel driver](#external-clients-backed-by-a-kernel-driver)
- [Linux: process_vm_readv and uinput](#linux-process_vm_readv-and-uinput)
- [The repository with nothing to analyse](#the-repository-with-nothing-to-analyse)
- [Limits, stated plainly](#limits-stated-plainly)
- [Why telemetry still helps](#why-telemetry-still-helps)

## Ground rules

This is defensive work, and I kept it that way:

- No cheat was built or run. Everything below comes from reading source.
- No offsets, signatures, bypass steps or cheat code appear here. I name
  techniques and a few identifiers, nothing a reader could compile.
- Every statement about my collector points at an event name you can grep
  for in the repository. The table at the end gives file and line.

The full notes are in
[public-cs2-cheat-analysis.md](../public-cs2-cheat-analysis.html) and, for a
seventh project with a kernel mapper,
[dragonburn-threat-analysis.md](../dragonburn-threat-analysis.html).

## The six repositories

| Project | Revision | How it reaches game memory | How it draws and aims |
| --- | --- | --- | --- |
| [Osiris](https://github.com/danielkrupinski/Osiris/tree/f314a97592a8176912a9dd9741846b97601a0622) | `f314a97` | DLL in the game process, through a loader or a manual map | Panorama, a replaced SDL callback, a copied VMT |
| [cs2-sdk](https://github.com/bruhmoment21/cs2-sdk/tree/a19f4a5cce937539c865e59596e5471e38568ed7) | `a19f4a5` | DLL in the game process | funchook trampolines, DX11/Vulkan, SDL, WndProc |
| [CS2_External](https://github.com/TKazer/CS2_External/tree/b7e3b41687ce6ba798975741d9a9755249d1b65c) | `b7e3b41` | `OpenProcess`, then ReadProcessMemory and WriteProcessMemory | D3D11 overlay, synthetic mouse input |
| [Valthrun CS2](https://github.com/Valthrun/valthrun-cs2/tree/ac08b2d70659f36699b157e100efa4cef365ac52) | `ac08b2d` | External client that talks to a kernel interface | Capture-excluded overlay, input from the kernel side |
| [deadlocked](https://github.com/avitran0/deadlocked/tree/1c5bbb22698f8ff80e71c44b76ea92058fb989b9) | `1c5bbb2` | Linux `process_vm_readv`/`writev` and procfs | X11 overlay, `/dev/uinput` |
| [WilonityLoader](https://github.com/WilonityDev/WilonityLoader/tree/746ed119aa5af48ef371e220e178f3ee539cd764) | `746ed11` | Cannot tell from the repository | Only generic runtime DLLs are committed |

Repository and file names are versioned indicators. They change with a rename,
so nothing below relies on them except where I say so.

## Internal DLLs: manual mapping, VMT copies and trampolines

**What the source does.** Osiris starts from `DllMain`, swaps one SDL function
pointer for its own, and points a view-render object at a copy of its virtual
method table. The original VMT and the game's code stay untouched; only
writable data changes. cs2-sdk starts an initialisation thread and installs
inline trampoline hooks with funchook, and it also replaces the window
procedure.

**What that leaves behind.** It depends on how the DLL gets in:

- Loaded through the normal loader, the DLL appears in the module list.
- Manually mapped, it lives in private executable memory that no
  loader-visible module covers.
- A trampoline hook writes a jump into a function's code section and needs
  executable memory somewhere for the trampoline itself.
- A copied VMT is a table in heap memory that an object now points to.

**What the collector records.**

| Artifact | Event and reason |
| --- | --- |
| Manually mapped image | `suspicious_executable_region`, reason `private_executable` or `private_writable_executable` (`medium`); `high` when the bounded probe finds a PE header. `image_not_in_loader_list` and `mapped_executable_outside_module` cover image and file mappings missing from the loader list. |
| Inline trampoline in a module's code | `module_section_modified`: the collector rebuilds the expected section bytes from the file on disk, applies relocations and import normalisation, and compares 4 KiB blocks by SHA-256. `import_table_hook` and `export_table_hook` cover IAT and EAT redirection. |
| Copied VMT | `vtable_storage_outside_loader_modules` when the object's table pointer leaves module ranges; `vtable_entry_outside_loader_modules` when an entry points outside them. |
| Replaced callback pointer | `dispatch_pointer_outside_loader_modules`. |
| Replaced window procedure | `target_wndproc_outside_loader_modules`. |
| Thread started from mapped code | `kernel_thread_start_unlinked`, reason `thread_start_outside_loader_modules`, when the driver is loaded. |
| DLL loaded the normal way | `module_outside_allowed_roots` (`low`) by directory, and `module_manifest_violation` with reason `module_not_in_manifest` or `manifest_hash_mismatch` when a pinned manifest is configured. |

**What it does not cover.**

- The VMT and callback checks are not a scan of all writable memory. They
  run only on slots the integrator lists with `--watch-pointer` and
  `--watch-vtable` for a given game build. An unlisted pointer is invisible.
- "Outside loader modules" means outside every module in the list. If the DLL
  was loaded normally, its hooks point inside a listed module and the
  dispatch checks stay quiet. The manifest is what catches that case, so
  running without one leaves a cheap gap. The adversarial analysis names
  "copy the payload into the game folder and load it normally" as the
  cheapest bypass in the system.
- Integrity checking walks modules round-robin within a byte budget. A hook
  that is installed and removed between two checks of the same module is not
  seen.
- Erasing the PE header after mapping drops the region to `medium` and makes
  it look like JIT output.
- Anything injected before the collector attaches looks like a normal module
  unless it fails another check. That item is still marked open.

## External user-mode clients: handles, an overlay and synthetic input

**What the source does.** CS2_External opens the game with broad access
rights, reads state with ReadProcessMemory, writes with WriteProcessMemory,
draws through a topmost transparent D3D11 window, and sends synthetic mouse
input.

**What that leaves behind.** A handle to the game process with VM read and
write rights, owned by an unrelated process. A window that covers the game,
ignores clicks and, in this case, asks not to appear in screen captures.

**What the collector records.**

| Artifact | Event |
| --- | --- |
| Handle opened or duplicated to the game | `kernel_process_handle_requested` from the driver's Object Manager callback, with requestor PID and path, requested and granted access, and whether it was a duplicate. Severity is `high` when the mask includes VM write, VM operation, thread creation, handle duplication, terminate or suspend; `medium` for read-only access. |
| Overlay window | `external_overlay_candidate` (`medium`): topmost, transparent, at least 85% overlap with the game window, a layered or no-activate style, and either a UIAccess token or capture exclusion. |

**What it does not cover.**

- The handle event needs the driver. Without it there is nothing.
- The callback observes. It does not strip access rights or deny the handle.
- Synthetic mouse input is not attributed locally. Windows has no documented
  passive API that tells you which process produced a packet in the input
  stack. That has to come from server-side statistics on aim and movement.
- Writes to game data are not code changes. A WriteProcessMemory that flips a
  value does not touch an executable section, so the integrity check does not
  apply. The game server has to validate state.
- Accessibility tools and streaming overlays can match the overlay rule. That
  is why it stays `medium` and is never enough on its own.

## External clients backed by a kernel driver

**What the source does.** Valthrun's client reads game state through a kernel
interface instead of a process handle. The device it talks to is a native
Object Manager device, so a DOS symbolic link is not required. The overlay is
excluded from capture, and input comes from the kernel side.

DragonBurn, covered in its own analysis, goes further: it tries to disable
vulnerable-driver blocking and virtualization-based protections, uses a signed
but vulnerable Intel driver as a read/write primitive, manually maps a second
driver, and removes traces from driver-load tracking.

**What that leaves behind.** No handle to the game at all. What remains is
indirect: a device name, a driver image, weakened system security settings,
and the same overlay as before.

**What the collector records.**

| Artifact | Event |
| --- | --- |
| Known device names | `known_threat_indicator_observed`, category `native_device` or `dos_device`. The collector inventories both the `QueryDosDeviceW` names and the native `\Device` directory, because Valthrun does not need a DOS link. |
| Drivers already loaded at start | `loaded_kernel_driver_observed` from a PSAPI snapshot. |
| Drivers loaded later through the loader | `kernel_system_image_loaded` from the image-load callback. |
| Driver not in the pinned manifest | `kernel_driver_manifest_violation`, reason `driver_not_in_manifest` or `manifest_hash_mismatch`. |
| Weakened protections | `kernel_attack_surface_posture` from registry values (`high` when the vulnerable-driver blocklist is explicitly off); `kernel_runtime_trust_posture` for Secure Boot, Code Integrity, HVCI, test-signing and debug mode, with `--require-secure-kernel` to fail closed. |
| Overlay | `external_overlay_candidate`, as above. |

The device-name indicators are deliberately short: three names in
`src/threat_sensor.c` (the DragonBurn device, the Intel `Nal` device at
`medium`, and Valthrun's device). They identify a known revision. A rename
defeats them, so they are one input among several.

**What it does not cover.** This is where an honest list gets long.

- A manually mapped driver does not trigger the image-load callback.
- A driver mapped before my driver registers the target is not replayed.
- A hostile driver at ring 0 can hide devices, processes, windows and registry
  values from the user-mode collector, and can tamper with my driver's
  reports too. The posture event is labelled `source_trust`
  `untrusted_user_mode` for that reason.
- Reads done by some other driver never pass through a process-handle
  callback, so `kernel_process_handle_requested` has nothing to report.
- Kernel-side input injection is not attributed locally.

Against this class the local machine cannot be the judge. What it can do is
report the conditions that make the attack possible (blocklist off, HVCI off,
test signing on, unknown driver, unknown device) and let the server refuse a
session that does not meet policy.

## Linux: process_vm_readv and uinput

**What the source does.** deadlocked reads game memory with
`process_vm_readv`, can write with `process_vm_writev`, opens procfs memory,
creates a virtual input device through `/dev/uinput`, and draws an
always-on-top X11 overlay.

**What the collector records.**

| Artifact | Event |
| --- | --- |
| Another process holding the game's `/proc/<pid>/mem` open | `linux_foreign_target_mem_open` (`high`). |
| A process holding `/dev/uinput` open | `linux_uinput_owner_observed` (`medium`). |
| A tracer attached to the game | `linux_target_traced`. |
| Anonymous or unexpected executable mappings in the game | `linux_suspicious_executable_mapping`. |
| `process_vm_readv`/`writev` calls aimed at the game | `linux_process_vm_access_observed` from Linux Audit records; a successful write is `high`, reads and failed attempts are `medium`. |
| No audit source | `linux_kernel_audit_unavailable`. |

**What it does not cover.**

- procfs alone cannot see who calls `process_vm_readv`. The audit event
  depends on rules the integrator installs
  (`tools/install_linux_audit_rules.sh`). Without them the collector says so
  with `linux_kernel_audit_unavailable` instead of staying silent.
- Holding `/dev/uinput` open is normal for input remappers and controller
  software. The event says a virtual input device exists, not that it aims.
- The Linux sensor has no overlay classifier. The X11 overlay is not observed.

## The repository with nothing to analyse

WilonityLoader at `746ed11` contains no loader executable, driver, installer
or implementation source. What it does contain is FFmpeg, EGL/GLES, ICU and
shader compiler DLLs, which ship with many legitimate programs. Blocking those
names would flag half the machines with a browser. I added no indicator. An
analysis would need the distributed binary, its signature metadata, and its
behaviour at install time.

## Limits, stated plainly

The design has properties a reader should weigh before trusting any of the
tables above.

**The code is public.** A cheat author can read every rule, threshold and
indicator. The 85% overlap threshold, the watched-slot model and the
round-robin integrity budget are all in the source. I accept that: the checks
are meant to make the cheap techniques costly, and a closed implementation
would only delay the reading.

**It is user-mode first.** The collector runs at the same privilege as the
thing it watches. An injector at that level can hook the scan APIs, and a
patched collector is the dominant attack. Collector self-attestation with a
server nonce exists, but it does not make the local process trustworthy.

**The driver is unsigned today.** The GitHub-hosted build is explicitly
unsigned and not a deployment artifact. A Partner Center submission workflow
exists, but until a Microsoft-signed package comes back, the kernel events in
this post are what you get on a test-signed lab machine, not on a player's PC.

**It is telemetry, not enforcement.** Nothing here removes a handle, unloads a
module or ends a process. Every detection event is a signal for a server to
weigh.

## Why telemetry still helps

If a cheat author can read the code and a kernel attacker can lie to it, what
is the point? Three things.

**The cheap paths get expensive.** An internal cheat that loads normally and
patches game code shows up as `module_section_modified`, with the RVA and both
digests. To avoid it, the author has to move to data-pointer hooks, which the
watch list partly covers, or hook only between checks, which means the hook
is absent part of the time. A public external tool shows up as a dangerous
handle plus an overlay. Each step down the list costs the author more work and
leaves fewer tools that work unchanged.

**Weak signals add up on the server.** None of the events above should ban
anyone alone. The receiver keeps every verified event, and a correlation rule
fires only when all of its required events appear in the same session within
a window. A rule that needs a `high` `kernel_process_handle_requested` and an
`external_overlay_candidate` in one session is far stronger than either event.
Rules start in `audit_only` and can be promoted only after a reviewed sample
size and false-positive rate. The policy in the analysis lists six independent
sources to combine: dangerous handle access, a capture-excluded overlay, an
unknown driver or device, dispatch targets outside loader modules, manifest
violations, and server-side state or input that breaks the game's rules.

**Missing evidence is evidence.** The log is hash-chained and anchored to the
receiver. A collector that stops, a chain that breaks, a kernel queue that
drops events, or a driver that is absent when policy requires it: the
integration requirements say to treat each of these as an incomplete session.
A kernel attacker can blind the endpoint, but doing so
without leaving a gap in a remotely anchored chain is a harder problem than
reading memory.

If you work on detection or on the other side of it and see a mapping here
that is wrong, open an issue. I would rather fix the table than defend it.

## Event reference

Every event and reason named in this post, and the file that emits it,
as of commit `0de372e`.

| Event or reason | Emitted in |
| --- | --- |
| `suspicious_executable_region` | `src/scanner.c` |
| `private_executable`, `private_writable_executable` | `src/scanner.c` |
| `image_not_in_loader_list`, `mapped_executable_outside_module` | `src/scanner.c` |
| `module_outside_allowed_roots` | `src/scanner.c` |
| `dispatch_pointer_outside_loader_modules` | `src/scanner.c` |
| `vtable_storage_outside_loader_modules`, `vtable_entry_outside_loader_modules` | `src/scanner.c` |
| `module_section_modified`, `import_table_hook`, `export_table_hook` | `src/integrity.c` |
| `module_manifest_violation` | `src/integrity.c` |
| `module_not_in_manifest`, `driver_not_in_manifest` | `src/manifest.c` |
| `target_wndproc_outside_loader_modules` | `src/threat_sensor.c` |
| `external_overlay_candidate` | `src/threat_sensor.c` |
| `known_threat_indicator_observed`, `native_device`, `dos_device` | `src/threat_sensor.c` |
| `loaded_kernel_driver_observed`, `kernel_driver_manifest_violation` | `src/threat_sensor.c` |
| `kernel_attack_surface_posture`, `kernel_runtime_trust_posture` | `src/threat_sensor.c` |
| `kernel_process_handle_requested`, `kernel_system_image_loaded` | `src/kernel_client.c` |
| `kernel_thread_start_unlinked`, `thread_start_outside_loader_modules` | `src/kernel_client.c` |
| `linux_*` events | `src/linux_main.c` |

The field-level contract for each event is in
[event-schema.md](../event-schema.html). Known evasions are listed by attacker
cost in [adversarial-analysis.md](../adversarial-analysis.html).

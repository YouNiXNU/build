<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 The YouNiXNU Project -->

# YouNiXNU Configuration and CLI Reference

`build/bin/uni` validates every configuration file against `schema_version = 1`. Unknown keys, type mismatches, non-finite floats, leading or trailing whitespace, absolute paths (`/` or `~`), `.` or `..` segments, symlink escapes outside the workspace root, reserved built-in variable overrides (`TARGET_*`, `UNI_*`, `OUT_DIR`, `DEVICE_DIR`, `PLATFORM_DIR`, `RELEASE_ELIGIBLE`), and forbidden variant overrides fail immediately.

## Discovery Layout

| Artifact | Workspace Paths |
| --- | --- |
| Devices and products | `device/<vendor>/<codename>/{device.toml,BoardConfig.toml,products.toml}` |
| OS profiles | `profiles/os/<release>.toml`, `.repo/manifests/profiles/os/<release>.toml` (override via `UNI_OS_PROFILE_DIRS`) |
| Global variants | `build/profiles/variants/<name>.toml`, `profiles/variants/<name>.toml`, `.repo/manifests/profiles/variants/<name>.toml` |
| Device variants | `device/<vendor>/<codename>/variants/<name>.toml` |
| Local variants | `.uni/local/variants/<name>.toml` (untracked, never release-eligible) |
| Release policy | `.repo/manifests/release-policy.toml` (override via `UNI_RELEASE_POLICY`) |
| Capabilities | `build/capabilities.toml` |
| Equivalence baselines | Passed via `--baseline` / `--l2-baseline` (optional `.repo/manifests/baselines/`) |

- **Containment**: All configured workspace paths resolve inside the workspace root. `m clean` refuses symlinked `out/` or target directories. `envsetup.sh` supports a symlinked `build/` directory when its logical parent contains `.repo/` or `device/`.
- **Timeouts**: `dtc`, `devicetree.generate`, `git`, and `patch` default to `120s` (override via `UNI_SUBPROCESS_TIMEOUT`). Optional compile timeout is set via `UNI_BUILD_TIMEOUT`.

## Target Syntax and Output Layout

- Format: `<product>-<release>-<variant>`
- Identifiers (`<product>`, `<release>`, `<variant_name>`): `[a-z0-9_]+`.
- `<variant>` accepts `<name>` or `<namespace>:<name>` where `<namespace>` is `global`, `device`, or `local`. Omitting `<namespace>` fails when more than one namespace defines `<name>`.
- Output root: `out/<product>-<release>/<namespace>__<name>/`
  - `manifests/`: `provenance.json`, `effective-config.json`, `artifact-manifest.json`, and `equivalence-report.json`.
  - `logs/`: plain uncolored `uni-output_<timestamp>.<pid>.log` files (rotated, keeping the 8 newest).
  - `dtb/`: `hardware.dtb`, `device-tree.adt`, `device-tree.normalized.adt`.
  - `kernel/`: isolated `src/`, `obj/`, `logs/`, `legacy-tree/`, `legacy-device/`, and `empty-patches.list`.
  - `package/`: isolated `legacy-tree/`, `legacy-device/`, `edk2/`, `uefi/`, `firmware-cache/`, `unixnu-out/`, `logs/`, and final outputs (`boot-<ram>.img`, `payload.img`, `data.dbr`, `kernel.macho`, `package.manifest.json`).
- `m clean` removes only `out/<product>-<release>/<namespace>__<name>/` (including `legacy-tree/`, `legacy-device/`, and `package/`). Shared `out/ipsw/` (or `UNI_IPSW_CACHE_DIR`) and `out/.locks/` are retained across cleans.

## CLI and Logging

```sh
source build/envsetup.sh
lunch <product>-<release>-<variant>
m [-j <N>] [-q|-v] [--no-color] [--unique-chip-id <HEX>] [package-opts] [userdata-opts] <nothing|dtb|kernel-prep|kernel|package|bootimage|userdata|clean> [...]
```

| Flag or Env | Behavior |
| --- | --- |
| `-j <N>`, `--jobs <N>`, `UNI_JOBS`, `JOBS` | Parallel build job count (strict positive integer `>= 1`). Accepted before or after goals in `m` / `uni build`. |
| `-q`, `--quiet` | Suppress non-essential `[INFO]` / `[STEP]` output. |
| `-v`, `--verbose` | Emit additional diagnostic `[INFO]` lines. |
| `--no-color`, `NO_COLOR`, `TERM=dumb` | Disable ANSI escape codes. Color is also disabled automatically on non-TTY streams, in saved log files, and on machine-readable output (`lunch --shell-env`, `lunch --list`, `get_build_var`). |
| `--ram <8gb\|12gb\|16gb\|all>` | Select UEFI RAM target(s) for `m package` / `m bootimage` (defaults to `package.default_ram`). |
| `--data-gib <N>`, `UNIXNU_DATA_GIB` | Data volume size in GiB for `--init-data` (defaults to `package.default_data_gib`). |
| `--gpu-backend <native\|m2v>`, `UNIXNU_GPU_BACKEND` | Metal GPU backend for `m package` (defaults to `package.gpu_backend`). |
| `--unique-chip-id <HEX>`, `UNIXNU_UNIQUE_CHIP_ID` | Non-zero hex platform seed supplied at invocation time (never committed in TOML). |
| `--init-data` / `--no-init-data` | Create a first-install Data seed (`data.dbr`) from the OS IPSW image (requires primed `sudo -n` or root; mutually exclusive with `--data-ramdisk`). |
| `--data-ramdisk <FILE>` | Reuse an existing preserved Data seed (`data.dbr`). |
| `--skip-extract` / `--no-skip-extract` | Toggle proprietary firmware extraction during `m package`. |
| `--skip-setup` / `--no-skip-setup` | Toggle marking Setup Assistant done in the Data seed. |
| `--auto-login` / `--no-auto-login` | Toggle automatic login for `--user-stdin` accounts. |
| `--boot-menu-timeout <SEC>` | Override DarwinBoot menu timeout in seconds (`>= 0`; defaults to `package.boot_menu_timeout`). |
| `--boot-menu-theme <default\|oc-like\|grub>`, `UNIXNU_BOOT_MENU_THEME` | Select DarwinBoot menu theme (defaults to `package.boot_menu_theme`). |
| `--usb-debug` / `--no-usb-debug`, `UNI_USB_DEBUG=1\|0` | Toggle opt-in USB debug console hooks in `m kernel` and payload boot-arg swap in `m package` (defaults to `usb_debug.default_enabled`, off by default). |
| `--user-stdin` | Read `{"name", "password", "real_name"?}` JSON from `stdin` for `--init-data`. Never placed in `argv`, env, logs, manifests, or temp files. Prime `sudo` separately (`sudo -S -p '' -v`) before piping JSON. |
| `--dry-run`, `UNI_LEGACY_PACKAGE_DRY_RUN=1` | Plan and validate `m package` offline without `sudo` or source mutation, writing `out/.../package/logs/package-plan.json`. |

Log tags follow `[TAG] message`:

| Tag | Stream | Color |
| --- | --- | --- |
| `[INFO]`, `[STEP]` | `stdout` | Bright blue (`\033[94m`) |
| `[PASS]`, `[OK]` | `stdout` | Green (`\033[32m`) |
| `[WARN]` | `stderr` | Orange (`\033[38;5;208m`, 16-color fallback `\033[33m`) |
| `[ERROR]`, `[FAILED]` | `stderr` | Red (`\033[31m`) |

## `device.toml`

Located at `device/<vendor>/<codename>/device.toml`.

### `[device]`

| Key | Type | Meaning |
| --- | --- | --- |
| `codename` | string | Required `[a-z0-9_]+`; must match directory name. |
| `vendor` | string | Required `[a-z0-9_]+`; must match parent vendor directory. |
| `soc` | string | Required SoC identifier. |
| `arch` | string | Required architecture string. |
| `page_size` | integer | Optional positive page size in bytes (`4096` or `16384`). |
| `platform_path` | rel path | Optional SoC platform repository path in workspace. |
| `display_name` | string | Optional human-readable device name. |

Optional tables: `[hardware]` (`min_cpu_freq_khz`, `max_cpu_freq_khz`, `thermal_limits`, `dts_entry`, `dts_include_dirs`, `adt_generator`, `adt_inputs`, `constraints`), `[components]` (`board`, `platform`), and `[provenance]` (`license_status`, `upstream_origin`, `notes`).

## `BoardConfig.toml`

Located at `device/<vendor>/<codename>/BoardConfig.toml`.

### `[board]`

| Key | Type | Meaning |
| --- | --- | --- |
| `boot_chain` | string | Optional boot chain identifier. |
| `image_format` | string | Optional boot image format. |
| `alignment_bytes` | integer | Optional positive alignment in bytes. |
| `boot_args` | list of string | Optional kernel boot arguments. |
| `text_fixups` | list of string | Optional `<target>,<hex_offset>,<hex_old>,<hex_new>` fixups (matching byte lengths, under 160 chars). |
| `defconfig` | string | Optional defconfig filename (resolved under `<device_dir>/configs/` or workspace). |
| `config_fragments` | list of rel path | Optional Kconfig fragment files applied before `defconfig`. |
| `partition_layout` | table | Optional scalar partition geometry (forbidden in variants). |

### `[kernel]`

| Key | Type | Meaning |
| --- | --- | --- |
| `source_path` | rel path | Optional kernel source repository path (default `kernel/common`). |
| `configuration` | string | Optional kernel configuration validated against `build/capabilities.toml`. |
| `make_args` | list of string | Optional `KEY=VALUE` make arguments. |
| `extra_cflags` | list of string | Optional compiler flags forwarded as `XNU_EXTRA_CFLAGS`. |
| `arm64_link_addr` | string | Optional kernel link address. |
| `arm64_plkseg_addr` | string | Optional prelink segment address. |
| `large_memory_define` | string | Optional memory define flag. |
| `driverkit_tag` | string | Optional upstream DriverKit header tag. |
| `trustcache_tag` | string | Optional upstream TrustCache header tag. |
| `target_arch` | string | Optional target architecture override. |
| `build_entry` | rel path | Optional executable build entrypoint invoked by `m kernel`. |
| `required_tools` | list of string | Optional host tool override (defaults to `capabilities.toml`). |
| `legacy_adapter` | table | Optional declarative adapter configuration (see below). |

### `[dtb]`, `[components]`, `[prelink]`, and `[vars]`

- `[dtb]`: `dts`, `include_dirs`, `adt_tool`, `adt_pipeline`, `adt_config`, `adt_args`, `required_inputs`, `normalizations`.
- `[components]`: `embedded_components` map.
- `[prelink]`: `tool`, `kernel`, `slide`, `early_security_init`, `roots`, `kernelcache_sha256`, `extra_args`, `regression_policy`.
- `[vars]`: scalar map (`string`, `int`, `bool`) excluding reserved built-in variable names.

## `products.toml`

Located at `device/<vendor>/<codename>/products.toml`. Declares one or more `[[product]]` tables with required keys `name` (`[a-z0-9_]+`), `supported_releases`, and `allowed_base_variants` (`<ns>:<name>`, never `local:`).

Optional fields mirror `BoardConfig.toml` plus `patch_series`, `soc_patch_series`, `os_patch_series`, `patch_series_list`, `baseline`, `build_entry`, `legacy_adapter`, `prelink`, `package`, `userdata`, `usb_debug`, and per-release override tables `[product.releases.<release>]`.

### Minimal New-Device `products.toml` Template

A new device port only needs the required keys below in `products.toml`. Keep board-shared defaults in `BoardConfig.toml`, and keep OS-specific sections (`prelink`, `legacy_adapter`, `package`, `userdata`, `usb_debug`) scoped under `[product.releases.<release_id>.*]` so a device targeting multiple OS families never inherits settings across OS releases:

```toml
schema_version = 1

[[product]]
# Required keys (enforced by uni/schema.py validate_products)
name = "uni_<codename>"
supported_releases = ["<release_id>"]
allowed_base_variants = ["global:reference"]

# Optional product-level fields (all optional; inherit from BoardConfig.toml if omitted)
device = "<codename>"
defconfig = "<codename>_defconfig"
kernel_configuration = "DEVELOPMENT"
patch_series = "patches/<xnu_gen>/series.toml"

# Optional per-release table (all keys inside are optional; <release_id> must be in supported_releases)
[product.releases.<release_id>]
dts = "dts/<codename>.dts"
```

- **Required in `products.toml`**: `schema_version` (`1`), `[[product]]` (non-empty), and per-product `name`, `supported_releases`, and `allowed_base_variants`.
- **Optional product / per-release fields**: `device`, `defconfig`, `config_fragments`, `components`, `embedded_components`, `archive_order`, `boot_args`, `text_fixups`, `make_args`, `extra_cflags`, `arm64_link_addr`, `arm64_plkseg_addr`, `large_memory_define`, `driverkit_tag`, `trustcache_tag`, `kernel_configuration`, `patch_series`, `soc_patch_series`, `os_patch_series`, `patch_series_list`, `dts`, `include_dirs`, `adt_tool`, `adt_pipeline`, `adt_config`, `adt_args`, `required_inputs`, `normalizations`, `required_tools`, `build_entry`, `baseline`, `vars`, and release-scoped tables `[product.releases.<release_id>.{legacy_adapter,prelink,package,userdata,usb_debug}]`.
- **Scoping rule for multi-OS devices**: Place only board-wide hardware/build defaults in `BoardConfig.toml`; keep OS-specific `prelink`, `legacy_adapter`, `package`, `userdata`, and `usb_debug` tables under `[product.releases.<release_id>.*]` so separate OS releases stay isolated.

## OS Profile (`<release>.toml`)

Located at `profiles/os/<release>.toml` or `.repo/manifests/profiles/os/<release>.toml`.

- `[os]`: required `id` (matches filename stem), `family`, `version`, `xnu_generation`; optional `build`, `abi_version`, `xnu_upstream_tag`, `display_name`.
- `[kernel]`: optional `default_configuration`, `make_args`, `extra_cflags`, `arm64_link_addr`, `arm64_plkseg_addr`, `large_memory_define`, `driverkit_tag`, `trustcache_tag`, `boot_args`, `text_fixups`, `config_fragments`, `patch_series`.
- `[components]`: optional `required`, `archive_order`.
- `[external_inputs]`: optional `required`, `notes`.
- `[vars]`: optional scalar map.

## Variants (`<name>.toml`)

Located in global, device, or `.uni/local/variants/` directories.

- Single inheritance uses explicit `extends = "<namespace>:<name>"`: `global` extends `global:*` only; `device` extends `global:*` or same-device `device:*`; `local` extends any visible variant.
- Cycles, cross-device references, implicit shadowing, and variants outside `product.allowed_base_variants` fail resolution.
- Forbidden sections and fields: `[hardware]`, `[partitions]`, `[board]`, `[device]`, `[toolchain]`, reserved `[vars]` names, and `release_eligible`.
- List edits require explicit `{ add = [...], remove = [...], replace = [...] }` tables (`replace` cannot combine with `add` or `remove`).
- Overriding an existing scalar value requires listing its dotted path in `[override].fields`.

## Patch Series (`series.toml`)

Default stage order: `soc_patch_series` (`soc`) -> `os_patch_series` (`os`) -> `patch_series` (`device`). Patches apply strictly to the isolated copy `out/<product>-<release>/<ns>__<name>/kernel/src/` via isolated `git apply` (`GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `core.autocrlf=false`, `core.eol=lf`, `core.fileMode=true`, `core.symlinks=true`).

- `device` scope requires declarative `series.toml` (plain-text `series` is rejected).
- `soc` and `os` scopes accept `series.toml` (with optional `patch_root` and per-entry `root`) or read-only mirrored plain-text `series` files.

## Release Policy (`release-policy.toml`)

Located at `.repo/manifests/release-policy.toml` (override via `UNI_RELEASE_POLICY`).

```toml
schema_version = 1

[policy]
allowed_targets = []
require_clean_worktree = true
require_manifest_pins = true
require_no_policy_override = true
notes = "Default deny policy"
```

## Legacy Kernel Adapter (`[kernel.legacy_adapter]`)

When `kernel.build_entry = "build/bin/uni-legacy-kernel"`, the adapter reads `[kernel.legacy_adapter]` (merged across `BoardConfig.toml`, `[[product]]`, and `[product.releases.<release>]`) and builds inside `out/<product>-<release>/<ns>__<name>/kernel/legacy-tree/` without modifying workspace source repositories or `kernel/src/`.

### Subprocess Environment Contract

`m kernel` exports `UNI_TOP`, `UNI_TARGET`, `UNI_KERNEL_SRC`, `UNI_KERNEL_OUT`, `UNI_KERNEL_OBJ`, `UNI_KERNEL_LOGS`, `UNI_EFFECTIVE_CONFIG`, `UNI_ARTIFACT_MANIFEST`, `UNI_KERNEL_CONFIGURATION`, `UNI_PYTHON`, `UNI_JOBS`, `JOBS`, `PYTHONDONTWRITEBYTECODE=1`, and `UNIXNU_SKIP_PATCHES=1`. The adapter also sets `LC_ALL=C`, `ZERO_AR_DATE=1`, `UNIXNU_PATCH_LIST=<out_dir>/kernel/empty-patches.list` (skipping legacy patch loops), scrubs inherited caller `XNU_*` variables, and pins `XNU_BOOTSTRAP=0` and `XNU_BOOT_PROGRESS=0` outside `bootstrap_env`.

### Adapter Schema Keys

| Key | Type | Meaning |
| --- | --- | --- |
| `legacy_scripts_root` | rel path | Required script root copied into `legacy-tree/scripts/`. |
| `script_overlays` | list of rel path | Optional script overlays copied in order over `legacy-tree/scripts/`. |
| `symlink_dir_contents` | table | Maps `<legacy_dir>` to workspace source dirs whose children are symlinked into a real directory inside `legacy-tree/`. |
| `device_symlink_dir_contents` | table | Optional overlay map staging `out/.../kernel/legacy-device/` as `UNIXNU_DEVICE`. |
| `cow_dir_entries` | list of rel path | Workspace directories CoW-cloned into `legacy-tree/` excluding `.git` entries (stamped by worktree fingerprint and shared into `legacy-device/`) so writable build outputs never dirty source repositories or `.repo` metadata. |
| `driver_patches` | table | Optional map `<dest_rel_in_legacy_tree> = ["<patch_rel>", ...]` applied in order to the disposable CoW copy inside `legacy-tree/` via isolated non-git `git apply` (requires `<dest_rel>` to be in `cow_dir_entries`; included in CoW stamps and `.legacy-build-fingerprint.json`). |
| `symlink_maps` | table | Maps `<legacy_rel_dest>` to `<workspace_rel_src>` symlinks inside `legacy-tree/`. |
| `xnu_work_rel` | rel path | Optional XNU work path inside `legacy-tree/` (default `.cache/xnu-work`). |
| `device_dir_rel` | rel path | Optional workspace path used as `UNIXNU_DEVICE` base. |
| `os_profile_rel` | rel path | Optional OS profile path exported as `UNIXNU_OS_PROFILE`. |
| `bootstrap_command` | list of string | Optional bootstrap command. |
| `bootstrap_env` | table | Optional bootstrap-only environment variables. |
| `bootstrap_required_outputs` | list of rel path | Files that must all exist to tolerate a non-zero bootstrap exit. |
| `bootstrap_required_any_of` | list of list of rel path | Groups where at least one file per group must exist on non-zero bootstrap exit. |
| `pre_archive_scripts` | list of string | Optional commands run after bootstrap and before `archives`. |
| `archives` | list of string | Optional ordered archive commands (defaults to `components.archive_order`). |
| `link_command` | list of string | Optional final kernel link command. |
| `raw_kernel_output` | rel path | Required raw kernel output path inside `legacy-tree/`, copied to `kernel/obj/`. |
| `prelink_enabled` | bool | Optional toggle (defaults to `true` when `prelink.tool` is set). |
| `ipsw` | table | Optional partial HTTP Range KernelCache config (`url`, `build`, `product`, `version`, `device_class`, `chip_id`, `board_id`, `kernelcache_sha256`, `jobs`). |
| `env` | table | Optional extra environment variables for all steps. |

- **Placeholder expansion**: `{tree}` and `{top}` expand in `env`, `bootstrap_env`, and `XNU_*` string values parsed from defconfig or fragments (not inside command arrays; `component:<ID>` recipes expand `{tree}`, `{component}`, `{out}`).
- **Build invalidation**: `.legacy-build-fingerprint.json` inside `legacy-tree/.cache/` hashes `source_tree_sha256`, `XNU_*` variables, `env`, `archive_steps`, `scripts_digest`, `prelink`, `active_page_size`, `extra_cflags`, and `make_args`. Any change wipes stale `build/xnu/ios-obj` objects and `.xnu-*-headers` / `.owner-data-mount-mode` stamps before compiling.
- **Dry run**: `--dry-run` or `UNI_LEGACY_ADAPTER_DRY_RUN=1` assembles `legacy-tree/`, validates paths and scripts, writes `out/.../kernel/logs/legacy-adapter-plan.json`, and records `status = "dry_run"` in `artifact-manifest.json`.

## Declarative Packaging (`[package]` / `[product.releases.<release>.package]`)

`m package` (alias `m bootimage`) invokes `package.tool_entry` (default `build/bin/uni-legacy-package`) strictly across a subprocess boundary. All writable work stays inside `out/<product>-<release>/<ns>__<name>/package/` with `.git` stripped from CoW copies so workspace repositories stay clean under `git status --ignored`. Credential or identity keys (`*password*`, `*secret*`, `*token*`, `UNIXNU_LAB_USER`, `UNIXNU_LAB_PASSWORD`, `UNIXNU_UNIQUE_CHIP_ID`) are rejected in TOML.

| Key | Type | Meaning |
| --- | --- | --- |
| `tool_entry` | rel path | Subprocess package runner (default `build/bin/uni-legacy-package`). |
| `legacy_root`, `device_dir_rel` | rel path | Workspace paths to legacy root and device tree. |
| `os_arg`, `os_profile_rel` | string / rel path | Legacy `--os` selector and profile path. |
| `gpu_backend` | string | Default GPU backend (`native` or `m2v`). |
| `default_ram`, `allowed_ram_targets` | string / list | Default RAM label (e.g. `8gb`) and allowed RAM targets (`all` expands to all). |
| `ram_define_key`, `ram_define_format` | string | Firmware define key and format template (default `{ram_gb}`). |
| `data_gib_env`, `default_data_gib` | string / pos int | Env key (default `UNIXNU_DATA_GIB`) and default Data seed size in GiB. |
| `volume_uuid_var`, `data_seed_tool` | string / rel path | Config key providing Data volume UUID and seed generator script path. |
| `skip_setup`, `auto_login`, `skip_extract`, `allow_missing_firmware` | bool | Default toggles overridable via CLI flags. |
| `extract_files_script`, `pre_extract_scripts` | string / list | Optional proprietary extraction and pre-extract scripts. |
| `uefi_repo`, `uefi_submodules` | rel path / table | UEFI repo and flat submodule map CoW-staged into `package/uefi/`. |
| `edk2_repo`, `edk2_submodules` | rel path / table | EDK II repo and flat submodule map CoW-staged into `package/edk2/`. |
| `nativemetal_repo`, `cow_dirs` | rel path / list | Writable driver/plugin repos CoW-cloned into `package/legacy-tree/` without `.git`. |
| `local_modules` | table | Optional `<kind>:<name> = <ws_rel>` overrides forwarded via `--local-module` (SoC `platform_path`, `edk2`, and `legacy-tree/` `drivers`/`kits`/`patches`/`package`/`refer` are auto-wired). |
| `symlink_maps`, `device_symlink_dir_contents` | table | Additional symlinks merged into `package/legacy-tree/` and `package/legacy-device/`. |
| `volume`, `size_mib`, `max_image_bytes`, `ramdisk_max_bytes`, `ramdisk_compression`, `embed_ramdisk_in_kernel`, `header_version` | scalar | Declarative payload FAT and boot image parameters. |
| `uefi_dsc`, `uefi_config`, `uefi_fd_template`, `uefi_target`, `uefi_defines`, `firmware_preflight`, `firmware_patches`, `firmware_packages` | scalar / list / table | Declarative UEFI firmware build and preflight specification. |
| `runtime`, `install`, `extra_env`, `required_tools` | table / list | Declarative runtime/install metadata, non-secret env vars, and host tool prerequisites. |
| `boot_menu_timeout`, `boot_menu_theme` | int (`>= 0`) / string | Optional DarwinBoot menu timeout (patched into staged `legacy-device/board.toml`) and theme (`default`, `oc-like`, or `grub`, forwarded via `UNIXNU_BOOT_MENU_THEME` / `--boot-menu-theme`). |

- **Disk-budget order**: `firmware_preflight` executes before `ipsw fetch OS` and `data-seed` so large vendor archives are extracted and deleted before decrypting the OS disk image. `package/unixnu-out/ipsw` symlinks to shared `out/ipsw/`.
- **Account and `sudo` discipline**: `--user-stdin` validates `{"name", "password", "real_name"?}` JSON in memory and pipes it strictly to `stdin` of `data_seed_tool` after verifying `sudo -n true` (or root). Passwords never appear in `argv`, environment variables, logs, manifests, or temp files.

## L1-L4 Equivalence Verification (`uni verify equivalence`)

```sh
uni verify equivalence --target <product>-<release>-<variant> \
    [--baseline <path>] [--l2-baseline <path>] [--l2-stage <stage>] \
    [--l4-baseline <kernel.macho>] [--l4-raw-baseline <mach.unstripped>] \
    [--levels l1,l2,l3,l4] [--allow-dev] [--report <path>] [--allow-external-report]
```

- **Live binding and disk re-hashing**: Re-resolves live workspace config and Git state under the per-target lock, verifies `artifact-manifest.json` bindings, and re-hashes `hardware.dtb`, `device-tree.adt`, `device-tree.normalized.adt`, `kernel/src/`, and `kernel/obj/` artifacts on disk.
- **Formal acceptance gate**: Rejects missing manifest repos, dirty or ignored or empty-dir worktrees, unpinned repos, `local_manifests` overrides of `default.xml` projects, unmanifested root `profiles/` files, `UNI_ADT_UNIQUE_CHIP_ID`, `UNI_RELEASE_POLICY`, `UNI_KERNELCACHE`, `UNI_IPSW`, `UNI_LEGACY_ADAPTER_DRY_RUN`, and `local:` variants unless `--allow-dev` is passed.
- **L2 digest (`uni-l2-v1`)**: Walks `kernel/src/` without following symlinks, excluding `.git` entries, recording POSIX path, type, executable bit (`mode & 0o111`, intentionally normalizing non-exec bits), file SHA-256, or symlink target.
- **L3 digest**: Compares `hardware.dtb` SHA-256, normalized ADT SHA-256, node count, sorted node paths, `/device-tree/chosen` properties, total property count, and exact `normalizations_applied` list.
- **L4 Mach-O comparison**: Pure-Python 64-bit little-endian Mach-O parser verifying `MH_MAGIC_64`, header fields and flags, `LC_SEGMENT_64` layout and section details, entrypoints (`LC_MAIN` / `LC_UNIXTHREAD`), `LC_SYMTAB` runtime symbols (filtering `N_STAB` debug paths; optional when both sides are prelinked `MH_FILESET`), and `__PRELINK_INFO` XML plist `CFBundleIdentifier` sets. Reports `byte_identical`, `structural_equivalent`, or `diff` with first mismatch and records external baselines as `<external>/<basename>` plus SHA-256.

---

## Declarative Userdata Schema (`[userdata]` / `[product.releases.<rel>.userdata]`)

Optional `[userdata]` tables in `BoardConfig.toml`, `[[product]]`, and `[product.releases.<rel>]` configure `m userdata` (`uni build userdata`) strictly across a subprocess boundary. Layers merge in order (`BoardConfig.toml` -> `[[product]]` -> `[product.releases.<rel>]`), with nested maps merging by key and scalars/lists overriding. Secret/credential keys are rejected in declarative TOML.

```toml
[product.releases.<release>.userdata]
tool_entry = "build/bin/uni-legacy-userdata"
legacy_root = "external/unixnu"
device_dir_rel = "external/<device_repo>"
os_arg = "<os_profile_arg>"
default_partition_gib = 112
reserve_mib = 1024
guard_blocks = 1024
compress = false

[[product.releases.<release>.userdata.objects]]
name = "OS.vroot"
ipsw_member = "OS"
manifest_header_rel = "scripts/policies/<os_profile>/OS/manifest.header.bin"
```

- **Supported keys**: `tool_entry`, `legacy_root`, `device_dir_rel`, `os_arg`, `os_profile_rel`, `default_partition_gib` (positive int), `reserve_mib` (positive int, default `1024`), `guard_blocks` (positive int, default `1024`), `compress` (bool, default `false`), `objects` (array of up to 4 `{ name, ipsw_member, manifest_header_rel }` tables), `local_modules`, `symlink_maps`, `cow_dirs`, `device_symlink_dir_contents`, `extra_env`, and `required_tools`.
- **Key-independent VerifiedRoot hash tables**: For each entry in `objects`, `uni-legacy-userdata` resolves the decrypted IPSW disk image (reusing cached plain `.dmg` + `.dmg.json` + `.dmg.aea.json` sidecars under shared `out/ipsw/`), computes per-4KiB-block SHA-256 `hashes.bin`, and verifies `image_sha256 == manifest.header.bin[56:88]` and `sha256(hashes.bin) == manifest.header.bin[88:120]` without private keys or policy re-signing.
- **CLI flags (`m userdata`)**: `--partition-gib <N>`, `--compress` / `--no-compress` (`zstd -T0 -3 --sparse`), `--delete-aea-after` (deletes `.dmg.aea` after `.dmg` + `.dmg.json` + `.dmg.aea.json` verification while preserving `.json` sidecars), `--delete-decrypted-after`, `--dry-run`, and `-j <N>`.
- **Published outputs (`out/<product>-<release>/<ns>__<name>/userdata/`)**: `userdata-root.img`, `userdata-root.img.zst` (when compressed), sanitized `userdata-root.json` (including `max_data_gib` partition budget), `SHA256SUMS`, and `logs/userdata-plan.json`.

---

## Opt-In USB Debug Schema (`[usb_debug]` / `[product.releases.<rel>.usb_debug]`)

Optional `[usb_debug]` tables configure opt-in USB debug console hooks (`--usb-debug` / `UNI_USB_DEBUG=1`, default off). When disabled, no kernel patches, extra CFLAGS, archive builds, or payload boot-arg swaps run.

| Key | Type | Meaning |
| --- | --- | --- |
| `default_enabled` | bool | Default toggle state (default `false`). |
| `src_rel`, `include_rel` | rel path | External USB debug source repo path and header subdir (default `include`). |
| `patches` | list of rel path | Patches applied to isolated `legacy-tree/.cache/xnu-work` when enabled. |
| `tree_patches` | table | `<legacy_tree_dest_rel> = ["<patch_rel>", ...]` CoW-applied inside `legacy-tree/` only when enabled. |
| `extra_cflags` | list of string | Extra compiler flags injected into `XNU_EXTRA_CFLAGS` (default `["-DXNU_QCOM_USB_DEBUG=1"]`; `-I<src>/<include_rel>` appended while preserving existing/default flags). |
| `archive_script`, `glue_source`, `compile_record_rel`, `archive_output` | rel path | Archive builder script (invoked between `bootstrap` and `link_command`), optional glue source, clang compile-record path, and output archive appended via `-Wl,-force_load` to `XNU_EXTRA_LD_ARCHIVES`. |
| `boot_arg_remove`, `boot_arg_add`, `max_cmdline_bytes` | list / pos int | Payload boot arguments removed/added in staged `legacy-device/board.toml` when enabled (enforcing strict `< max_cmdline_bytes`, default `1000`, and rejecting remaining conflicting keys). |

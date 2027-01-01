# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 The YouNiXNU Project
#
# YouNiXNU shell environment setup (Bash and Zsh compatible).
# Usage: source build/envsetup.sh
#
# Shell-local state ONLY (UNI_* variables). Never writes a global active-target file.

_uni_strip_path_entry() {
    local target_entry="$1"
    local cur_path="${PATH:-}"
    local result=""
    local remaining="${cur_path}"
    local seg=""
    while [ -n "${remaining}" ]; do
        case "${remaining}" in
            *:*)
                seg="${remaining%%:*}"
                remaining="${remaining#*:}"
                ;;
            *)
                seg="${remaining}"
                remaining=""
                ;;
        esac
        if [ "${seg}" = "${target_entry}" ]; then
            continue
        fi
        if [ -n "${result}" ]; then
            result="${result}:${seg}"
        else
            result="${seg}"
        fi
    done
    PATH="${result}"
    export PATH
}

_uni_err_color_enabled() {
    if [ "${NO_COLOR+set}" = "set" ]; then
        return 1
    fi
    case "${TERM:-}" in
        ""|dumb) return 1 ;;
    esac
    [ -t 2 ]
}

_uni_err() {
    if _uni_err_color_enabled; then
        printf '\033[31m[ERROR] %s\033[0m\n' "$*" >&2
    else
        printf '[ERROR] %s\n' "$*" >&2
    fi
}

_uni_find_python() {
    local cand=""
    local path_py=""
    path_py="$(command -v python3 2>/dev/null || true)"
    for cand in "${UNI_PYTHON:-}" "${path_py}" "/usr/local/bin/python3" "/opt/homebrew/bin/python3"; do
        [ -n "${cand}" ] || continue
        [ -x "${cand}" ] || continue
        if "${cand}" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1; then
            UNI_PYTHON="${cand}"
            export UNI_PYTHON
            return 0
        fi
    done
    _uni_err "envsetup.sh: Python 3.11+ is required (set UNI_PYTHON or install Python 3.11+)"
    return 1
}

_uni_run_cli() {
    if [ -n "${UNI_PYTHON:-}" ] && [ -x "${UNI_PYTHON}" ]; then
        "${UNI_PYTHON}" -B "${UNI_TOP}/build/bin/uni" "$@"
    else
        "${UNI_TOP}/build/bin/uni" "$@"
    fi
}

_uni_init_envsetup() {
    local script_path=""
    if [ -n "${BASH_VERSION:-}" ]; then
        script_path="${BASH_SOURCE[0]}"
    elif [ -n "${ZSH_VERSION:-}" ]; then
        script_path="${(%):-%x}"
    else
        echo "envsetup.sh: unsupported shell (requires bash or zsh)" >&2
        return 1
    fi

    if [ -z "${script_path}" ]; then
        echo "envsetup.sh: unable to resolve script path" >&2
        return 1
    fi

    local raw_dir=""
    case "${script_path}" in
        */*) raw_dir="${script_path%/*}" ;;
        *) raw_dir="." ;;
    esac
    [ -n "${raw_dir}" ] || raw_dir="/"

    local top_dir=""
    local logical_dir=""
    local logical_top=""
    logical_dir="$(cd -L -- "${raw_dir}" 2>/dev/null && pwd -L)" || logical_dir=""
    if [ -n "${logical_dir}" ]; then
        logical_top="$(cd -L -- "${logical_dir}/.." 2>/dev/null && pwd -L)" || logical_top=""
    fi

    # Prefer logical workspace root if build/ is a symlink inside a real workspace
    if [ -n "${logical_top}" ] && [ -x "${logical_top}/build/bin/uni" ] && \
       { [ -d "${logical_top}/.repo" ] || [ -d "${logical_top}/device" ]; }; then
        top_dir="${logical_top}"
    else
        local script_dir=""
        script_dir="$(cd -P -- "${raw_dir}" 2>/dev/null && pwd -P)" || {
            echo "envsetup.sh: unable to resolve build directory" >&2
            return 1
        }
        top_dir="$(cd -P -- "${script_dir}/.." 2>/dev/null && pwd -P)" || {
            echo "envsetup.sh: unable to resolve workspace root" >&2
            return 1
        }
    fi

    if [ ! -x "${top_dir}/build/bin/uni" ]; then
        echo "envsetup.sh: missing executable '${top_dir}/build/bin/uni'" >&2
        return 1
    fi

    _uni_find_python || return 1

    if [ -n "${UNI_TOP:-}" ] && [ "${UNI_TOP}" != "${top_dir}" ]; then
        _uni_strip_path_entry "${UNI_TOP}/build/bin"
    fi

    export UNI_TOP="${top_dir}"
    case ":${PATH:-}:" in
        *":${UNI_TOP}/build/bin:"*) ;;
        *)
            if [ -n "${PATH:-}" ]; then
                export PATH="${UNI_TOP}/build/bin:${PATH}"
            else
                export PATH="${UNI_TOP}/build/bin"
            fi
            ;;
    esac
    return 0
}

_uni_require_target() {
    if [ -z "${UNI_TOP:-}" ]; then
        echo "$1: UNI_TOP is not set. Run 'source build/envsetup.sh' first." >&2
        return 1
    fi
    if [ -z "${UNI_TARGET:-}" ]; then
        echo "$1: no target selected in this shell. Run 'lunch <product>-<release>-<variant>' first." >&2
        return 1
    fi
    return 0
}

croot() {
    if [ -z "${UNI_TOP:-}" ] || [ ! -d "${UNI_TOP}" ]; then
        echo "croot: UNI_TOP is not set. Run 'source build/envsetup.sh' first." >&2
        return 1
    fi
    cd "${UNI_TOP}" || return 1
}

lunch() {
    if [ -z "${UNI_TOP:-}" ]; then
        echo "lunch: UNI_TOP is not set. Run 'source build/envsetup.sh' first." >&2
        return 1
    fi

    if [ $# -eq 0 ]; then
        _uni_run_cli lunch --top "${UNI_TOP}" --list
        return $?
    fi

    if [ $# -eq 1 ]; then
        case "$1" in
            --list)
                _uni_run_cli lunch --top "${UNI_TOP}" --list
                return $?
                ;;
            -h|--help)
                echo "Usage: lunch [<product>-<release>-<variant> | --list]"
                return 0
                ;;
            -*)
                echo "lunch: unknown option '$1'. Usage: lunch [<product>-<release>-<variant> | --list]" >&2
                return 2
                ;;
        esac
    else
        echo "Usage: lunch [<product>-<release>-<variant> | --list]" >&2
        return 2
    fi

    local env_script rc pc_rc
    env_script="$(_uni_run_cli lunch --top "${UNI_TOP}" --shell-env -- "$1")"
    rc=$?
    if [ ${rc} -ne 0 ]; then
        # Preserve previous valid shell environment unchanged on failure
        return ${rc}
    fi

    # Snapshot prior UNI_TARGET* vars so printconfig failure rolls back cleanly
    local _prev_has_target=0
    if [ "${UNI_TARGET+set}" = "set" ]; then _prev_has_target=1; fi
    local _prev_target="${UNI_TARGET:-}"
    local _prev_product="${UNI_TARGET_PRODUCT:-}"
    local _prev_release="${UNI_TARGET_RELEASE:-}"
    local _prev_variant="${UNI_TARGET_VARIANT:-}"
    local _prev_vns="${UNI_TARGET_VARIANT_NS:-}"
    local _prev_vname="${UNI_TARGET_VARIANT_NAME:-}"
    local _prev_device="${UNI_TARGET_DEVICE:-}"
    local _prev_vendor="${UNI_TARGET_VENDOR:-}"
    local _prev_soc="${UNI_TARGET_SOC:-}"
    local _prev_outdir="${UNI_TARGET_OUT_DIR:-}"

    eval "${env_script}"
    _uni_run_cli printconfig --top "${UNI_TOP}" --target "${UNI_TARGET}"
    pc_rc=$?
    if [ ${pc_rc} -ne 0 ]; then
        if [ ${_prev_has_target} -eq 1 ]; then
            export UNI_TARGET="${_prev_target}"
            export UNI_TARGET_PRODUCT="${_prev_product}"
            export UNI_TARGET_RELEASE="${_prev_release}"
            export UNI_TARGET_VARIANT="${_prev_variant}"
            export UNI_TARGET_VARIANT_NS="${_prev_vns}"
            export UNI_TARGET_VARIANT_NAME="${_prev_vname}"
            export UNI_TARGET_DEVICE="${_prev_device}"
            export UNI_TARGET_VENDOR="${_prev_vendor}"
            export UNI_TARGET_SOC="${_prev_soc}"
            export UNI_TARGET_OUT_DIR="${_prev_outdir}"
        else
            unset UNI_TARGET UNI_TARGET_PRODUCT UNI_TARGET_RELEASE UNI_TARGET_VARIANT \
                  UNI_TARGET_VARIANT_NS UNI_TARGET_VARIANT_NAME UNI_TARGET_DEVICE \
                  UNI_TARGET_VENDOR UNI_TARGET_SOC UNI_TARGET_OUT_DIR
        fi
        return ${pc_rc}
    fi
    return 0
}

m() {
    _uni_require_target "m" || return 1
    if [ $# -eq 0 ]; then
        _uni_err "Usage: m [-j <N>] [-q|-v] [--no-color] [--unique-chip-id <HEX>] [package/userdata-opts] <nothing|dtb|kernel-prep|kernel|package|bootimage|userdata|clean> [...]"
        return 2
    fi
    local arg
    for arg in "$@"; do
        case "${arg}" in
            --top|--top=*|--target|--target=*)
                _uni_err "m: '${arg}' cannot be overridden via m; use 'lunch <target>' instead."
                return 2
                ;;
        esac
    done
    _uni_run_cli build --top "${UNI_TOP}" --target "${UNI_TARGET}" "$@"
}

printconfig() {
    _uni_require_target "printconfig" || return 1
    if [ $# -ne 0 ]; then
        _uni_err "Usage: printconfig"
        return 2
    fi
    _uni_run_cli printconfig --top "${UNI_TOP}" --target "${UNI_TARGET}"
}

get_build_var() {
    _uni_require_target "get_build_var" || return 1
    if [ $# -ne 1 ]; then
        _uni_err "Usage: get_build_var <VAR_NAME>"
        return 2
    fi
    case "$1" in
        -*)
            _uni_err "Usage: get_build_var <VAR_NAME>"
            return 2
            ;;
    esac
    _uni_run_cli get-build-var --top "${UNI_TOP}" --target "${UNI_TARGET}" -- "$1"
}

if ! _uni_init_envsetup; then
    unset -f _uni_strip_path_entry _uni_err_color_enabled _uni_err _uni_find_python _uni_run_cli _uni_init_envsetup _uni_require_target croot lunch m printconfig get_build_var 2>/dev/null || true
    return 1 2>/dev/null || exit 1
fi

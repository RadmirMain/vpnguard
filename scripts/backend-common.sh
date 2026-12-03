#!/bin/bash
# Shared backend payload staging and canonical hash calculation for VPNGuard.
# Sourced by install.sh, update.sh, app/VPNGuardApp/build_app.sh, and CI release.yml.

vpnguard_compute_backend_hash() {
    local root_dir="$1"
    (
        cd "${root_dir}"
        find src bin install.sh scripts/backend-common.sh -type f \
            ! -name 'vpnguard-xray' ! -name 'vpnguard-exec' \
            ! -name 'xray.json' ! -name 'servers.json' \
            ! -path '*/__pycache__/*' ! -name '*.pyc' ! -name '.DS_Store' \
            -print0 2>/dev/null | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256 | awk '{print $1}'
    )
}

vpnguard_stage_backend_payload() {
    local repo_root="$1"
    local dest_dir="$2"
    local netwatch_bin="${3:-}"

    mkdir -p "${dest_dir}/libexec" "${dest_dir}/scripts"

    if [[ -f "${repo_root}/install.sh" ]]; then
        cp "${repo_root}/install.sh" "${dest_dir}/install.sh"
        chmod +x "${dest_dir}/install.sh"
    fi
    if [[ -f "${repo_root}/scripts/backend-common.sh" ]]; then
        cp "${repo_root}/scripts/backend-common.sh" "${dest_dir}/scripts/backend-common.sh"
        chmod +x "${dest_dir}/scripts/backend-common.sh"
    fi
    if [[ -d "${repo_root}/src" ]]; then
        rsync -a --exclude='__pycache__' --exclude='*.pyc' --exclude='xray/xray.json' --exclude='servers.json' --exclude='.DS_Store' \
            "${repo_root}/src" "${dest_dir}/"
    fi
    if [[ -d "${repo_root}/bin" ]]; then
        rsync -a --exclude='.DS_Store' --exclude='vpnguard-xray' --exclude='vpnguard-exec' \
            "${repo_root}/bin" "${dest_dir}/"
    fi
    if [[ -f "${repo_root}/src/vpnguard_exec.c" ]]; then
        local arch="${VPNGUARD_ARCH:-$(uname -m)}"
        clang -Wall -Wextra -Werror -O2 -arch "${arch}" -o "${dest_dir}/libexec/vpnguard-exec" "${repo_root}/src/vpnguard_exec.c"
    fi
    if [[ -n "${netwatch_bin}" && -f "${netwatch_bin}" ]]; then
        cp "${netwatch_bin}" "${dest_dir}/libexec/vpnguard-netwatch"
        chmod 755 "${dest_dir}/libexec/vpnguard-netwatch"
    fi

    vpnguard_compute_backend_hash "${repo_root}" > "${dest_dir}/backend.sha256"
}

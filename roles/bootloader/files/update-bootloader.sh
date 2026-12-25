#!/usr/bin/env bash
# Copy Shim and systemd-boot EFI binaries to the ESP fallback boot directory.
set -euo pipefail
IFS=$'\n\t'

usage() {
    cat << 'EOF'
Usage: update-bootloader.sh [options]

Install Shim and systemd-boot EFI binaries to the ESP fallback directory.

Options:
  --help, -h  Show this help message and exit

Environment overrides:
  ESP_BOOT_DIR      Target ESP boot dir (default: /boot/EFI/BOOT)
  SHIM_DIR          Source Shim dir (default: /usr/share/shim)
  SYSTEMD_BOOT_DIR  Source systemd-boot dir
                    (default: /usr/lib/systemd/boot/efi)

Exit codes:
  0  Bootloader EFI binaries updated
  1  Unsupported architecture or no EFI binaries found
  2  Invalid command-line arguments
EOF
}

while (( $# > 0 )); do
    case "${1}" in
        -h|--help)
            if (( $# > 1 )); then
                printf 'ERROR: Unexpected argument: %s\n' "${2}" >&2
                usage >&2
                exit 2
            fi
            usage
            exit 0
            ;;
        *)
            printf 'ERROR: Unknown argument: %s\n' "${1}" >&2
            usage >&2
            exit 2
            ;;
    esac
done

case "$(uname --machine)" in
    aarch64|arm64) efi_arch="aa64" ;;
    x86_64|amd64)  efi_arch="x64" ;;
    *)
        printf "ERROR: Unsupported architecture: %s\n" \
            "$(uname --machine)" >&2
        exit 1
        ;;
esac

esp_boot_dir="${ESP_BOOT_DIR:-/boot/EFI/BOOT}"
systemd_boot_dir="${SYSTEMD_BOOT_DIR:-/usr/lib/systemd/boot/efi}"
shim_dir="${SHIM_DIR:-/usr/share/shim}"

systemd_boot_efi=""
if [[ -f "${systemd_boot_dir}/systemd-boot${efi_arch}.efi.signed" ]]; then
    systemd_boot_efi="${systemd_boot_dir}/systemd-boot${efi_arch}.efi.signed"
elif [[ -f "${systemd_boot_dir}/systemd-boot${efi_arch}.efi" ]]; then
    systemd_boot_efi="${systemd_boot_dir}/systemd-boot${efi_arch}.efi"
fi

shim_efi="${shim_dir}/BOOT${efi_arch^^}.EFI"
if [[ ! -f "${shim_efi}" && -z "${systemd_boot_efi}" ]]; then
    printf 'ERROR: No shim or systemd-boot EFI binary found for %s ' \
        "${efi_arch}" >&2
    printf '(checked %s and %s/systemd-boot%s.efi[.signed]). ' \
        "${shim_efi}" "${systemd_boot_dir}" "${efi_arch}" >&2
    printf 'Install sys-boot/shim or systemd-boot, or set SHIM_DIR / ' >&2
    printf 'SYSTEMD_BOOT_DIR.\n' >&2
    exit 1
fi

mkdir --parents "${esp_boot_dir}"

current_tmp=""
cleanup() {
    if [[ -n "${current_tmp}" ]]; then
        rm --force -- "${current_tmp}"
    fi
}
trap cleanup EXIT

install_efi() {
    local src="$1"
    local dst="$2"
    current_tmp="$(mktemp --tmpdir="${esp_boot_dir}" ".${dst##*/}.XXXXXX")"
    cp --force -- "${src}" "${current_tmp}"
    mv --force -- "${current_tmp}" "${dst}"
    current_tmp=""
}

if [[ -f "${shim_efi}" ]]; then
    install_efi "${shim_efi}" "${esp_boot_dir}/BOOT${efi_arch^^}.EFI"
    if [[ -f "${shim_dir}/mm${efi_arch}.efi" ]]; then
        install_efi "${shim_dir}/mm${efi_arch}.efi" \
            "${esp_boot_dir}/mm${efi_arch}.efi"
    fi
elif [[ -n "${systemd_boot_efi}" ]]; then
    install_efi "${systemd_boot_efi}" "${esp_boot_dir}/BOOT${efi_arch^^}.EFI"
fi

# Shim chainloads grub<arch>.efi by default; install systemd-boot there so
# Secure Boot via Shim boots systemd-boot without rebuilding Shim.
if [[ -n "${systemd_boot_efi}" ]]; then
    install_efi "${systemd_boot_efi}" "${esp_boot_dir}/grub${efi_arch}.efi"
else
    printf 'WARNING: No systemd-boot EFI binary found in %s; ' \
        "${systemd_boot_dir}" >&2
    printf 'skipped %s/grub%s.efi.\n' "${esp_boot_dir}" "${efi_arch}" >&2
fi

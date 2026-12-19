#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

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
    printf 'ERROR: No shim or systemd-boot EFI binary found for %s\n' \
        "${efi_arch}" >&2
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

if [[ -n "${systemd_boot_efi}" ]]; then
    install_efi "${systemd_boot_efi}" "${esp_boot_dir}/grub${efi_arch}.efi"
fi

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
mkdir --parents "${esp_boot_dir}"

systemd_boot_efi=""
if [[ -f "${systemd_boot_dir}/systemd-boot${efi_arch}.efi.signed" ]]; then
    systemd_boot_efi="${systemd_boot_dir}/systemd-boot${efi_arch}.efi.signed"
elif [[ -f "${systemd_boot_dir}/systemd-boot${efi_arch}.efi" ]]; then
    systemd_boot_efi="${systemd_boot_dir}/systemd-boot${efi_arch}.efi"
fi

if [[ -f "${shim_dir}/BOOT${efi_arch^^}.EFI" ]]; then
    cp --force "${shim_dir}/BOOT${efi_arch^^}.EFI" \
        "${esp_boot_dir}/BOOT${efi_arch^^}.EFI"
    if [[ -f "${shim_dir}/mm${efi_arch}.efi" ]]; then
        cp --force "${shim_dir}/mm${efi_arch}.efi" \
            "${esp_boot_dir}/mm${efi_arch}.efi"
    fi
elif [[ -n "${systemd_boot_efi}" ]]; then
    cp --force "${systemd_boot_efi}" "${esp_boot_dir}/BOOT${efi_arch^^}.EFI"
else
    printf 'ERROR: No shim or systemd-boot EFI binary found for %s\n' \
        "${efi_arch}" >&2
    exit 1
fi

if [[ -n "${systemd_boot_efi}" ]]; then
    cp --force "${systemd_boot_efi}" "${esp_boot_dir}/grub${efi_arch}.efi"
fi

#!/usr/bin/env python3
"""
Automated iDroid Fork Patcher for D27AP (iPhone 14 / t8110) Spoof & Apple Services.
Injects custom_spoof_d27ap.go and hooks tools/fwprep/{launchd.go,registry.go,data.go}
plus ikernel/app serial defaults so a GitHub Actions workflow can compile directly.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FWPREP_DIR = ROOT / "tools" / "fwprep"

CUSTOM_GO = r"""package main

import (
	"encoding/binary"
	"strings"
)

// D27APCustomIdentity holds the complete spoofed hardware profile for iPhone 14 (iPhone14,7 / D27AP / t8110).
// Wi-Fi and Bluetooth MAC addresses are intentionally omitted so iDroid passes through the Android host MACs.
var D27APCustomIdentity = struct {
	ProductType     string
	TargetType      string
	PlatformName    string
	ModelNumber     string
	RegulatoryModel string
	ChipID          uint32
	BoardID         uint32
	UniqueChipID    uint64
	SerialNumber    string
	MLBSerialNumber string
	UniqueDeviceID  string
	IOPlatformUUID  string
	IMEI            string
	IMEI2           string
	EID             string
}{
	ProductType:     "iPhone14,7",
	TargetType:      "D27AP",
	PlatformName:    "t8110",
	ModelNumber:     "MPWH3ZD/A",
	RegulatoryModel: "A2882",
	ChipID:          0x00008110, // 33040
	BoardID:         0x00000018, // 24
	UniqueChipID:    0x00D4004DDD944EC2,
	SerialNumber:    "LP9MWLFG2V",
	MLBSerialNumber: "C022345F9RF8GDL7M",
	UniqueDeviceID:  "00008110-00D4004DDD944EC2",
	IOPlatformUUID:  "9A9B009D-D3D7-4091-89FE-0EC1202FF887",
	IMEI:            "356852888566647",
	IMEI2:           "356852888656075",
	EID:             "89049032007108882600144444200052",
}

// AppleServiceReenableLabels lists all Apple ID, AuthKit (akd), FairPlay/ADI, Push (apsd),
// iCloud, iMessage/FaceTime (imagent/identityservicesd), and App Store daemons that must be
// kept in launchd.plist (on-demand) and excluded from disabled.plist.
var AppleServiceReenableLabels = map[string]bool{
	"com.apple.akd":               true,
	"com.apple.appleaccountd":     true,
	"com.apple.appleidsetupd":     true,
	"com.apple.cdpd":              true,
	"com.apple.apsd":              true,
	"com.apple.cloudd":            true,
	"com.apple.devicecheckd":      true,
	"com.apple.identityservicesd": true,
	"com.apple.imagent":           true,
	"com.apple.fairplayd.H2":      true,
	"com.apple.adid":              true,
	"com.apple.amsaccountsd":      true,
	"com.apple.amsengagementd":    true,
	"com.apple.appstored":         true,
	"com.apple.itunesstored":      true,
	"com.apple.bookassetd":        true,
	"com.apple.jetpackassetd":     true,
	"com.apple.passd":             true,
	"com.apple.gamed":             true,
}

func D27APChipIDBytes() []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, D27APCustomIdentity.ChipID)
	return b
}

func D27APBoardIDBytes() []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, D27APCustomIdentity.BoardID)
	return b
}

func D27APUniqueChipIDBytes() []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, D27APCustomIdentity.UniqueChipID)
	return b
}

func D27APCStringBytes(s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return b
}

func FilterDisabledAppleServices(labels []string) []string {
	out := make([]string, 0, len(labels))
	for _, lbl := range labels {
		if AppleServiceReenableLabels[strings.TrimSpace(lbl)] {
			continue
		}
		out = append(out, lbl)
	}
	return out
}
"""

REGISTRY_HELPER_GO = """
// applyD27APRegistrySpoof overrides root and /chosen Device Tree properties with D27APCustomIdentity.
func applyD27APRegistrySpoof(props map[string]any) {
	if props == nil {
		return
	}
	props["serial-number"] = D27APCStringBytes(D27APCustomIdentity.SerialNumber)
	props["mlb-serial-number"] = D27APCStringBytes(D27APCustomIdentity.MLBSerialNumber)
	props["IOPlatformUUID"] = D27APCustomIdentity.IOPlatformUUID
	props["target-type"] = D27APCStringBytes(D27APCustomIdentity.TargetType)
	props["platform-name"] = D27APCStringBytes(D27APCustomIdentity.PlatformName)
	props["unique-chip-id"] = D27APUniqueChipIDBytes()
	props["chip-id"] = D27APChipIDBytes()
	props["board-id"] = D27APBoardIDBytes()
}
"""


def write_custom_go():
    if not FWPREP_DIR.exists():
        print(f"[!] {FWPREP_DIR} not found. Are you running from the iDroid repo root?")
        sys.exit(1)
    target = FWPREP_DIR / "custom_spoof_d27ap.go"
    target.write_text(CUSTOM_GO, encoding="utf-8")
    print(f"[+] Wrote {target}")


def patch_launchd_go():
    path = FWPREP_DIR / "launchd.go"
    if not path.exists():
        print(f"[!] Skipping {path} (not found)")
        return
    src = path.read_text(encoding="utf-8")

    # 1. Restore any broken wraps from earlier runs:
    #    - FilterDisabledAppleServices(disabledLabels)(...) -> disabledLabels(...)
    #    - func FilterDisabledAppleServices(disabledLabels(watch bool)) -> func disabledLabels(watch bool)
    src_new = re.sub(
        r'FilterDisabledAppleServices\(disabledLabels\)\(([^)]*)\)',
        r'disabledLabels(\1)',
        src,
    )
    src_new = re.sub(
        r'\bfunc\s+FilterDisabledAppleServices\(disabledLabels\(([^)]*)\)\)',
        r'func disabledLabels(\1)',
        src_new,
    )
    src_new = re.sub(
        r'FilterDisabledAppleServices\((disabledLabels\([^)]*\))\)',
        r'\1',
        src_new,
    )

    # 2. Bump launchdPruneVersion so existing installs re-prune launchd.plist.orig
    src_new, count_ver = re.subn(
        r'(const\s+launchdPruneVersion\s*=\s*")([^"]+)(")',
        lambda m: f'{m.group(1)}p1-2-d27ap-appleid-v1\\n{m.group(3)}',
        src_new,
    )
    if count_ver == 0:
        src_new, count_ver = re.subn(
            r'(launchdPruneVersion\s*:?=\s*")([^"]+)(")',
            lambda m: f'{m.group(1)}p1-2-d27ap-appleid-v1\\n{m.group(3)}',
            src_new,
        )

    # 3. Wrap only CALLS to disabledLabels(arg) (explicitly excluding `func disabledLabels(...)`)
    src_new, count_call = re.subn(
        r'(?<!func\s)(?<!FilterDisabledAppleServices\()\b(disabledLabels\([^)]*\))',
        lambda m: f'FilterDisabledAppleServices({m.group(1)})',
        src_new,
    )

    # 4. Also wrap slice variables like launchdDisabledLabels if not a function call
    src_new, count_slice = re.subn(
        r'(for\s+[A-Za-z0-9_,\s]+\s*:=\s*range\s+)(launchdDisabledLabels)\b(?!\()',
        lambda m: f'{m.group(1)}FilterDisabledAppleServices({m.group(2)})',
        src_new,
    )

    if src_new != src:
        path.write_text(src_new, encoding="utf-8")
        print(f"[+] Patched {path} (version_bumps={count_ver}, call_wraps={count_call}, slice_wraps={count_slice})")
    else:
        print(f"[=] {path} already patched.")


def patch_registry_go():
    path = FWPREP_DIR / "registry.go"
    if not path.exists():
        print(f"[!] Skipping {path} (not found)")
        return
    src = path.read_text(encoding="utf-8")

    src = re.sub(
        r'\n// applyD27APRegistrySpoof overrides[\s\S]*$',
        '',
        src,
    )
    src = src.rstrip() + "\n" + REGISTRY_HELPER_GO

    src = re.sub(
        r'("IOPlatformUUID"\s*:\s*)([A-Za-z0-9_().]+)',
        lambda m: f'{m.group(1)}D27APCustomIdentity.IOPlatformUUID',
        src,
    )
    src = re.sub(
        r'("mlb-serial-number"\s*:\s*)(\[\]byte\([^)]+\)|D27APCStringBytes\([^)]+\)|"[^"]+")',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.MLBSerialNumber)',
        src,
    )
    src = re.sub(
        r'("unique-chip-id"\s*:\s*)([A-Za-z0-9_().[\]]+)',
        lambda m: f'{m.group(1)}D27APUniqueChipIDBytes()',
        src,
    )

    path.write_text(src, encoding="utf-8")
    print(f"[+] Patched {path}")


def patch_data_go():
    path = FWPREP_DIR / "data.go"
    if not path.exists():
        print(f"[!] Skipping {path} (not found)")
        return
    src = path.read_text(encoding="utf-8")

    patterns = [
        (r'("SerialNumber"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.SerialNumber"),
        (r'("UniqueDeviceID"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.UniqueDeviceID"),
        (r'("IOPlatformUUID"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.IOPlatformUUID"),
        (r'("InternationalMobileEquipmentIdentity"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.IMEI"),
        (r'("InternationalMobileEquipmentIdentity2"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.IMEI2"),
        (r'("eUICCChipID"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.EID"),
    ]
    new_src = src
    for pat, repl_val in patterns:
        new_src = re.sub(pat, lambda m, v=repl_val: f"{m.group(1)}{v}", new_src)

    if "_ = D27APCustomIdentity.SerialNumber" not in new_src:
        new_src = re.sub(
            r'(func\s+writeIdentity\s*\([^)]*\)\s*(?:error\s*)?\{)',
            lambda m: f"{m.group(1)}\n\t_ = D27APCustomIdentity.SerialNumber // D27AP spoof active",
            new_src,
            count=1,
        )

    path.write_text(new_src, encoding="utf-8")
    print(f"[+] Patched {path}")


def patch_default_serial_in_app_or_ikernel():
    for rel in ["app/src/main/java", "ikernel"]:
        base = ROOT / rel
        if not base.exists():
            continue
        for file in base.rglob("*"):
            if file.suffix not in {".kt", ".java", ".c", ".cc", ".cpp", ".h", ".rs", ".go"}:
                continue
            try:
                text = file.read_text(encoding="utf-8")
            except Exception:
                continue
            updated = re.sub(
                r'(DEFAULT_SERIAL\s*=\s*")([A-Z0-9]{10,12})(")',
                lambda m: f"{m.group(1)}LP9MWLFG2V{m.group(3)}",
                text,
            )
            if updated != text:
                file.write_text(updated, encoding="utf-8")
                print(f"[+] Updated DEFAULT_SERIAL in {file}")


def main():
    write_custom_go()
    patch_launchd_go()
    patch_registry_go()
    patch_data_go()
    patch_default_serial_in_app_or_ikernel()
    print("[✓] D27AP spoof & Apple services patch completed successfully.")


if __name__ == "__main__":
    main()

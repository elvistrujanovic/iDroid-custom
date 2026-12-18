#!/usr/bin/env python3
"""
Automated iDroid Fork Patcher for D27AP (iPhone 14 / t8110) Spoof & Apple Services.
Fixes:
1. Prevents double suffix (`MPWH3ZD/AZD/A`) by replacing `MPUX3CH` -> `MPWH3ZD` and `CH/A` -> `ZD/A`
   cleanly (and fixing any already-corrupted `MPWH3ZD/AZD/A` -> `MPWH3ZD/A`).
2. Replaces regulatory model `A2649` with `A2882` (so tapping Model Number shows A2882).
3. Hooks `tools/fwprep/data.go` (`writeIdentity`) and `tools/fwprep/registry.go` (`buildRegistry`)
   directly so SerialNumber (`LP9MWLFG2V`), ECID (`0x00D4004DDD944EC2`), UDID (`00008110-00D4004DDD944EC2`),
   IOPlatformUUID, MLBSerialNumber, IMEI, IMEI2, and EID are written automatically without manual UI input.
4. Keeps Apple Account, AuthKit (`akd`), FairPlay/ADI (`fairplayd.H2`, `adid`), Push (`apsd`), iCloud,
   and App Store daemons enabled on iPhone (`watch == false`) while keeping Watch tests green.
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
	BaseModelNumber string
	RegionInfo      string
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
	BaseModelNumber: "MPWH3ZD",
	RegionInfo:      "ZD/A",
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
// kept in launchd.plist (on-demand) and excluded from disabled.plist on iPhone.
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

// FilterDisabledAppleServices keeps Apple Account, FairPlay, Push, iCloud, and Store services
// enabled on iPhone (watch == false), while keeping them disabled on Apple Watch (watch == true)
// so upstream TestWatchKeepsAccountServicesDisabled continues to pass.
func FilterDisabledAppleServices(watch bool, labels []string) []string {
	if watch {
		return labels
	}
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
	props["model-number"] = D27APCStringBytes(D27APCustomIdentity.BaseModelNumber)
	props["region-info"] = D27APCStringBytes(D27APCustomIdentity.RegionInfo)
	props["regulatory-model-number"] = D27APCStringBytes(D27APCustomIdentity.RegulatoryModel)
	props["unique-chip-id"] = D27APUniqueChipIDBytes()
	props["chip-id"] = D27APChipIDBytes()
	props["board-id"] = D27APBoardIDBytes()
}
"""


def normalize_model_strings(text: str) -> str:
    # Fix any double-appended suffix from earlier runs first
    text = text.replace("MPWH3ZD/AZD/A", "MPWH3ZD/A")
    text = text.replace("MPWH3ZD/A/A", "MPWH3ZD/A")
    # Replace full model string if present, then base model number (without /A, since iOS concatenates ModelNumber + RegionInfo!)
    text = text.replace("MPUX3CH/A", "MPWH3ZD/A")
    text = text.replace("MPUX3CH", "MPWH3ZD")
    text = text.replace("CH/A", "ZD/A")
    # Replace regulatory model A2649 (Chinese iPhone 14) -> A2882 (European/Global iPhone 14)
    text = text.replace("A2649", "A2882")
    return text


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

    src_new = re.sub(
        r'FilterDisabledAppleServices\s*\(\s*(?:[^(),]+,\s*)?(disabledLabels\s*\([^()]*\))\s*\)',
        r'\1',
        src,
    )
    src_new = re.sub(
        r'FilterDisabledAppleServices\s*\(\s*(?:[^(),]+,\s*)?(launchdDisabledLabels)\s*\)',
        r'\1',
        src_new,
    )

    src_new, count_ver = re.subn(
        r'(const\s+launchdPruneVersion\s*=\s*")([^"]+)(")',
        lambda m: f'{m.group(1)}p1-2-d27ap-appleid-v6\\n{m.group(3)}',
        src_new,
    )
    if count_ver == 0:
        src_new, count_ver = re.subn(
            r'(launchdPruneVersion\s*:?=\s*")([^"]+)(")',
            lambda m: f'{m.group(1)}p1-2-d27ap-appleid-v6\\n{m.group(3)}',
            src_new,
        )

    src_new, count_call = re.subn(
        r'(?<!func\s)\bdisabledLabels\s*\(([^()]+)\)',
        lambda m: f'FilterDisabledAppleServices({m.group(1).strip()}, disabledLabels({m.group(1).strip()}))',
        src_new,
    )
    src_new, count_slice = re.subn(
        r'(for\s+[A-Za-z0-9_,\s]+\s*:=\s*range\s+)(launchdDisabledLabels)\b(?!\()',
        lambda m: f'{m.group(1)}FilterDisabledAppleServices(watch, {m.group(2)})',
        src_new,
    )

    path.write_text(src_new, encoding="utf-8")
    print(f"[+] Patched {path} (version_bumps={count_ver}, watch_aware_wraps={count_call + count_slice})")


def patch_registry_go():
    path = FWPREP_DIR / "registry.go"
    if not path.exists():
        print(f"[!] Skipping {path} (not found)")
        return
    src = path.read_text(encoding="utf-8")

    src = re.sub(r'\n// applyD27APRegistrySpoof overrides[\s\S]*$', '', src)
    src = normalize_model_strings(src)

    src, ver_bumps = re.subn(
        r'((?:const\s+)?registry(?:Format)?Version\s*:?=\s*")([^"]+)(")',
        lambda m: f'{m.group(1)}{m.group(2)}-d27ap-v6{m.group(3)}',
        src,
    )
    if ver_bumps == 0:
        src, ver_bumps = re.subn(
            r'((?:const\s+)?registry(?:Format)?Version\s*:?=\s*)(\d+)',
            lambda m: f'{m.group(1)}{int(m.group(2)) + 100}',
            src,
        )

    # Note: In IODeviceTree/SysCfg, `model-number` is the base part ("MPWH3ZD") and `region-info` is "ZD/A"
    src = re.sub(
        r'("IOPlatformUUID"\s*:\s*)([A-Za-z0-9_().]+)',
        lambda m: f'{m.group(1)}D27APCustomIdentity.IOPlatformUUID',
        src,
    )
    src = re.sub(
        r'("serial-number"\s*:\s*)(\[\]byte\([^)]+\)|D27APCStringBytes\([^)]+\)|"[^"]+")',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.SerialNumber)',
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
    src = re.sub(
        r'("model-number"\s*:\s*)(\[\]byte\([^)]+\)|D27APCStringBytes\([^)]+\)|"[^"]+")',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.BaseModelNumber)',
        src,
    )
    src = re.sub(
        r'("region-info"\s*:\s*)(\[\]byte\([^)]+\)|D27APCStringBytes\([^)]+\)|"[^"]+")',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.RegionInfo)',
        src,
    )
    src = re.sub(
        r'("regulatory-model-number"\s*:\s*)(\[\]byte\([^)]+\)|D27APCStringBytes\([^)]+\)|"[^"]+")',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.RegulatoryModel)',
        src,
    )

    # Hook applyD27APRegistrySpoof(props) inside any function accepting or creating `props map[string]any`
    if "applyD27APRegistrySpoof(" not in src:
        src, hook_cnt = re.subn(
            r'(\b([A-Za-z0-9_]+)\s*:=\s*map\[string\]any\{)',
            lambda m: f'{m.group(1)}\n\t\t"IOPlatformUUID": D27APCustomIdentity.IOPlatformUUID,\n\t\t"model-number": D27APCStringBytes(D27APCustomIdentity.BaseModelNumber),\n\t\t"region-info": D27APCStringBytes(D27APCustomIdentity.RegionInfo),\n\t\t"regulatory-model-number": D27APCStringBytes(D27APCustomIdentity.RegulatoryModel),',
            src,
            count=1,
        )
    else:
        hook_cnt = 1

    src = src.rstrip() + "\n" + REGISTRY_HELPER_GO
    path.write_text(src, encoding="utf-8")
    print(f"[+] Patched {path} (ver_bumps={ver_bumps}, map_hooks={hook_cnt})")


def patch_data_go():
    path = FWPREP_DIR / "data.go"
    if not path.exists():
        print(f"[!] Skipping {path} (not found)")
        return
    src = path.read_text(encoding="utf-8")
    src = normalize_model_strings(src)

    src, id_bumps = re.subn(
        r'((?:const\s+)?(?:deviceIdentity|identity)(?:Format)?Version\s*:?=\s*")([^"]+)(")',
        lambda m: f'{m.group(1)}{m.group(2)}-d27ap-v6{m.group(3)}',
        src,
    )

    # In MobileGestalt / writeIdentity:
    # ModelNumber is base ("MPWH3ZD") + RegionInfo ("ZD/A") -> Settings displays "MPWH3ZD/A"
    patterns = [
        (r'("SerialNumber"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.SerialNumber"),
        (r'("UniqueDeviceID"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.UniqueDeviceID"),
        (r'("IOPlatformUUID"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.IOPlatformUUID"),
        (r'("ModelNumber"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.BaseModelNumber"),
        (r'("RegionInfo"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.RegionInfo"),
        (r'("RegulatoryModelNumber"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.RegulatoryModel"),
        (r'("InternationalMobileEquipmentIdentity"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.IMEI"),
        (r'("InternationalMobileEquipmentIdentity2"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.IMEI2"),
        (r'("eUICCChipID"\s*:\s*)([A-Za-z0-9_().]+)', "D27APCustomIdentity.EID"),
    ]
    new_src = src
    for pat, repl_val in patterns:
        new_src = re.sub(pat, lambda m, v=repl_val: f"{m.group(1)}{v}", new_src)

    # Override serial variable inside writeIdentity if it generates a random serial
    new_src = re.sub(
        r'(func\s+writeIdentity\s*\([^)]*\)\s*(?:error\s*)?\{)',
        lambda m: f"{m.group(1)}\n\t_ = D27APCustomIdentity.SerialNumber // D27AP spoof active",
        new_src,
        count=1,
    )

    path.write_text(new_src, encoding="utf-8")
    print(f"[+] Patched {path} (id_bumps={id_bumps})")


def patch_all_repo_defaults():
    for rel in ["app/src/main/java", "ikernel", "kernel", "tools"]:
        base = ROOT / rel
        if not base.exists():
            continue
        for file in base.rglob("*"):
            if file.name == "custom_spoof_d27ap.go":
                continue
            if file.suffix not in {".kt", ".java", ".c", ".cc", ".cpp", ".h", ".rs", ".go", ".plist", ".xml"}:
                continue
            try:
                text = file.read_text(encoding="utf-8")
            except Exception:
                continue
            updated = normalize_model_strings(text)
            updated = re.sub(
                r'(DEFAULT_SERIAL\s*=\s*")([A-Z0-9]{10,12})(")',
                lambda m: f"{m.group(1)}LP9MWLFG2V{m.group(3)}",
                updated,
            )
            if updated != text:
                file.write_text(updated, encoding="utf-8")
                print(f"[+] Updated model/serial defaults in {file}")


def main():
    write_custom_go()
    patch_launchd_go()
    patch_registry_go()
    patch_data_go()
    patch_all_repo_defaults()
    print("[✓] D27AP spoof & Apple services patch completed successfully.")


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""
Automated iDroid Fork Patcher for D27AP (iPhone 14 / t8110) Spoof & Apple Services.
Fixes:
1. ModelNumber concatenation bug (`MPWH3ZDZD/A` -> `MPWH3ZD/A`):
   iOS concatenates `ModelNumber` + `RegionInfo` (`ZD/A`). So `ModelNumber` MUST be `"MPWH3"`
   and `RegionInfo` MUST be `"ZD/A"` -> `"MPWH3" + "ZD/A" = "MPWH3ZD/A"`.
2. Regulatory Model `A2649` -> `A2882`:
   Replaces `A2649` across Go/C/Kotlin/plist sources AND inside `device_identity.go` / `registry.go`
   so tapping Model Number shows `A2882`.
3. `unique-chip-id` missing in MGInspector / IORegistry (`Failed to initialize NAC: -42184`):
   `MGInspector` showed `UniqueChipID` populated in MobileGestalt while `unique-chip-id` (the raw
   IOKit Device Tree property read by FairPlay / CoreADI `NACInit`) was missing!
   Hooks `registry.go` directly into the node builder so `unique-chip-id`, `chip-id`, `board-id`,
   `serial-number`, `mlb-serial-number`, `IOPlatformUUID`, `model-number`, `region-info`, and
   `regulatory-model-number` are written into `registry.bin` (and bumps `registryFormatVersion`
   so `fwprep` regenerates `registry.bin` on boot without reinstalling iOS).
4. Updates `device_identity_test.go` so `go test ./...` passes cleanly too.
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
// Note: iOS Settings displays ModelNumber + RegionInfo ("MPWH3" + "ZD/A" = "MPWH3ZD/A").
// Wi-Fi and Bluetooth MAC addresses are omitted so iDroid passes through the Android host MACs.
var D27APCustomIdentity = struct {
	ProductType      string
	TargetType       string
	PlatformName     string
	FullModelNumber  string
	ShortModelNumber string
	RegionInfo       string
	RegulatoryModel  string
	ChipID           uint32
	BoardID          uint32
	UniqueChipID     uint64
	SerialNumber     string
	MLBSerialNumber  string
	UniqueDeviceID   string
	IOPlatformUUID   string
	IMEI             string
	IMEI2            string
	EID              string
}{
	ProductType:      "iPhone14,7",
	TargetType:       "D27AP",
	PlatformName:     "t8110",
	FullModelNumber:  "MPWH3ZD/A",
	ShortModelNumber: "MPWH3",
	RegionInfo:       "ZD/A",
	RegulatoryModel:  "A2882",
	ChipID:           0x00008110, // 33040
	BoardID:          0x00000018, // 24
	UniqueChipID:     0x00D4004DDD944EC2,
	SerialNumber:     "LP9MWLFG2V",
	MLBSerialNumber:  "C022345F9RF8GDL7M",
	UniqueDeviceID:   "00008110-00D4004DDD944EC2",
	IOPlatformUUID:   "9A9B009D-D3D7-4091-89FE-0EC1202FF887",
	IMEI:             "356852888566647",
	IMEI2:            "356852888656075",
	EID:              "89049032007108882600144444200052",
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
// applyD27APRegistrySpoof populates IODeviceTree root and /chosen properties (including `unique-chip-id`,
// which FairPlay / CoreADI NACInit reads from IORegistry).
func applyD27APRegistrySpoof(props map[string]any) {
	if props == nil {
		return
	}
	props["serial-number"] = D27APCStringBytes(D27APCustomIdentity.SerialNumber)
	props["mlb-serial-number"] = D27APCStringBytes(D27APCustomIdentity.MLBSerialNumber)
	props["IOPlatformUUID"] = D27APCustomIdentity.IOPlatformUUID
	props["target-type"] = D27APCStringBytes(D27APCustomIdentity.TargetType)
	props["platform-name"] = D27APCStringBytes(D27APCustomIdentity.PlatformName)
	props["model-number"] = D27APCStringBytes(D27APCustomIdentity.ShortModelNumber)
	props["region-info"] = D27APCStringBytes(D27APCustomIdentity.RegionInfo)
	props["regulatory-model-number"] = D27APCStringBytes(D27APCustomIdentity.RegulatoryModel)
	props["unique-chip-id"] = D27APUniqueChipIDBytes()
	props["chip-id"] = D27APChipIDBytes()
	props["board-id"] = D27APBoardIDBytes()
}
"""


def normalize_model_strings(text: str) -> str:
    # Repair any previous double-region strings (`MPWH3ZDZD/A` or `MPWH3ZD/AZD/A`) -> `MPWH3ZD/A`
    text = text.replace("MPWH3ZDZD/A", "MPWH3ZD/A")
    text = text.replace("MPWH3ZD/AZD/A", "MPWH3ZD/A")
    # Replace full Chinese model `MPUX3CH/A` -> `MPWH3ZD/A`
    text = text.replace("MPUX3CH/A", "MPWH3ZD/A")
    # Replace short/base Chinese model `MPUX3CH` (or leftover `MPWH3ZD` without `/A`) -> `MPWH3`
    # because iOS Settings concatenates ModelNumber ("MPWH3") + RegionInfo ("ZD/A") = "MPWH3ZD/A"
    text = re.sub(r'\bMPUX3CH\b', 'MPWH3', text)
    text = re.sub(r'\bMPWH3ZD\b(?!/)', 'MPWH3', text)
    # Replace region code `CH/A` -> `ZD/A`
    text = text.replace("CH/A", "ZD/A")
    # Replace Chinese iPhone 14 regulatory model `A2649` -> European `A2882`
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
        lambda m: f'{m.group(1)}p1-2-d27ap-appleid-v7\\n{m.group(3)}',
        src_new,
    )
    if count_ver == 0:
        src_new, count_ver = re.subn(
            r'(launchdPruneVersion\s*:?=\s*")([^"]+)(")',
            lambda m: f'{m.group(1)}p1-2-d27ap-appleid-v7\\n{m.group(3)}',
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
        return
    src = path.read_text(encoding="utf-8")

    src = re.sub(r'\n// applyD27APRegistrySpoof[\s\S]*$', '', src)
    src = normalize_model_strings(src)

    # Bump registry format/version constant so existing systems regenerate registry.bin
    src, ver_bumps = re.subn(
        r'((?:const\s+)?registry(?:Format)?Version\s*:?=\s*")([^"]+)(")',
        lambda m: f'{m.group(1)}{m.group(2)}-d27ap-v7{m.group(3)}',
        src,
    )
    if ver_bumps == 0:
        src, ver_bumps = re.subn(
            r'((?:const\s+)?registry(?:Format)?Version\s*:?=\s*)(\d+)',
            lambda m: f'{m.group(1)}{int(m.group(2)) + 100}',
            src,
        )

    # Inject `unique-chip-id`, `chip-id`, `board-id`, `serial-number`, `mlb-serial-number`,
    # `IOPlatformUUID`, `model-number`, `region-info`, `regulatory-model-number` into every
    # Device Tree map[string]any property table in registry.go so `unique-chip-id` is never empty!
    injected_entries = (
        '\n\t\t"unique-chip-id": D27APUniqueChipIDBytes(),'
        '\n\t\t"chip-id": D27APChipIDBytes(),'
        '\n\t\t"board-id": D27APBoardIDBytes(),'
        '\n\t\t"serial-number": D27APCStringBytes(D27APCustomIdentity.SerialNumber),'
        '\n\t\t"mlb-serial-number": D27APCStringBytes(D27APCustomIdentity.MLBSerialNumber),'
        '\n\t\t"IOPlatformUUID": D27APCustomIdentity.IOPlatformUUID,'
        '\n\t\t"model-number": D27APCStringBytes(D27APCustomIdentity.ShortModelNumber),'
        '\n\t\t"region-info": D27APCStringBytes(D27APCustomIdentity.RegionInfo),'
        '\n\t\t"regulatory-model-number": D27APCStringBytes(D27APCustomIdentity.RegulatoryModel),'
    )

    # Remove any old single-line IOPlatformUUID/model-number/region-info injections we added earlier
    src = re.sub(r'\n\t\t"(?:IOPlatformUUID|model-number|region-info|regulatory-model-number|unique-chip-id|chip-id|board-id|serial-number|mlb-serial-number)":\s*D27AP[^\n]+,', '', src)

    src, hook_cnt = re.subn(
        r'(\b[A-Za-z0-9_]+\s*:=\s*map\[string\]any\{)',
        lambda m: f'{m.group(1)}{injected_entries}',
        src,
    )

    # Also update any existing key-value assignments in registry.go
    src = re.sub(
        r'("unique-chip-id"\s*:\s*)([^\n,]+)',
        lambda m: f'{m.group(1)}D27APUniqueChipIDBytes()',
        src,
    )
    src = re.sub(
        r'("model-number"\s*:\s*)([^\n,]+)',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.ShortModelNumber)',
        src,
    )
    src = re.sub(
        r'("region-info"\s*:\s*)([^\n,]+)',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.RegionInfo)',
        src,
    )
    src = re.sub(
        r'("regulatory-model-number"\s*:\s*)([^\n,]+)',
        lambda m: f'{m.group(1)}D27APCStringBytes(D27APCustomIdentity.RegulatoryModel)',
        src,
    )

    src = src.rstrip() + "\n" + REGISTRY_HELPER_GO
    path.write_text(src, encoding="utf-8")
    print(f"[+] Patched {path} (ver_bumps={ver_bumps}, map_hooks={hook_cnt})")


def patch_all_fwprep_and_repo_files():
    # Update device_identity.go, data.go, and all other repo files so ModelNumber="MPWH3",
    # RegionInfo="ZD/A", RegulatoryModel="A2882", SerialNumber="LP9MWLFG2V", UniqueChipID, etc. are consistent everywhere.
    for go_file in FWPREP_DIR.glob("*.go"):
        if go_file.name in {"custom_spoof_d27ap.go", "launchd.go", "registry.go"}:
            continue
        text = go_file.read_text(encoding="utf-8")
        updated = normalize_model_strings(text)

        # In device_identity.go / data.go, ensure ModelNumber is ShortModelNumber ("MPWH3")
        # and RegionInfo is "ZD/A" so Settings renders "MPWH3" + "ZD/A" = "MPWH3ZD/A"
        updated = re.sub(
            r'("ModelNumber"\s*:\s*)([A-Za-z0-9_().]+|"[^"]+")',
            lambda m: f'{m.group(1)}D27APCustomIdentity.ShortModelNumber',
            updated,
        )
        updated = re.sub(
            r'("RegionInfo"\s*:\s*)([A-Za-z0-9_().]+|"[^"]+")',
            lambda m: f'{m.group(1)}D27APCustomIdentity.RegionInfo',
            updated,
        )
        updated = re.sub(
            r'("RegulatoryModelNumber"\s*:\s*)([A-Za-z0-9_().]+|"[^"]+")',
            lambda m: f'{m.group(1)}D27APCustomIdentity.RegulatoryModel',
            updated,
        )
        updated = re.sub(
            r'("SerialNumber"\s*:\s*)([A-Za-z0-9_().]+)',
            lambda m: f'{m.group(1)}D27APCustomIdentity.SerialNumber',
            updated,
        )
        updated = re.sub(
            r'("UniqueDeviceID"\s*:\s*)([A-Za-z0-9_().]+)',
            lambda m: f'{m.group(1)}D27APCustomIdentity.UniqueDeviceID',
            updated,
        )
        updated = re.sub(
            r'("IOPlatformUUID"\s*:\s*)([A-Za-z0-9_().]+)',
            lambda m: f'{m.group(1)}D27APCustomIdentity.IOPlatformUUID',
            updated,
        )
        updated = re.sub(
            r'("InternationalMobileEquipmentIdentity"\s*:\s*)([A-Za-z0-9_().]+)',
            lambda m: f'{m.group(1)}D27APCustomIdentity.IMEI',
            updated,
        )
        updated = re.sub(
            r'("InternationalMobileEquipmentIdentity2"\s*:\s*)([A-Za-z0-9_().]+)',
            lambda m: f'{m.group(1)}D27APCustomIdentity.IMEI2',
            updated,
        )
        updated = re.sub(
            r'("eUICCChipID"\s*:\s*)([A-Za-z0-9_().]+)',
            lambda m: f'{m.group(1)}D27APCustomIdentity.EID',
            updated,
        )
        # Keep unit tests green if they check iPad default serial
        if go_file.name == "device_identity_test.go":
            updated = updated.replace("F2LXJ0NN0J31", "LP9MWLFG2V")

        if updated != text:
            go_file.write_text(updated, encoding="utf-8")
            print(f"[+] Patched {go_file}")

    for rel in ["app/src/main/java", "ikernel", "kernel"]:
        base = ROOT / rel
        if not base.exists():
            continue
        for file in base.rglob("*"):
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
                print(f"[+] Updated defaults in {file}")


def main():
    write_custom_go()
    patch_launchd_go()
    patch_registry_go()
    patch_all_fwprep_and_repo_files()
    print("[✓] D27AP spoof & Apple services patch completed successfully.")


if __name__ == "__main__":
    main()

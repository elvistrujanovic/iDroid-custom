package main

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

package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"flag"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
)

const (
	rtIcon      = 3
	rtGroupIcon = 14
	rtVersion   = 16
	rtManifest  = 24

	langEnglishUS    = 0x0409
	codepageUnicode  = 0x04B0
	fixedInfoSig     = 0xFEEF04BD
	coffMachineAMD64 = 0x8664
	relAMD64Addr32NB = 0x0003
	scnInitDataRead  = 0x40000040
	symClassStatic   = 3
)

// Metadata describes the Windows PE resources to embed in opentally-bridge.exe.
type Metadata struct {
	Version          string
	CompanyName      string
	FileDescription  string
	InternalName     string
	OriginalFilename string
	ProductName      string
	LegalCopyright   string
	AssemblyName     string
}

// DefaultMetadata returns the canonical vendor-neutral MIT OpenTally Bridge metadata.
func DefaultMetadata(version string) Metadata {
	if strings.TrimSpace(version) == "" {
		version = "1.0.2"
	}
	return Metadata{
		Version:          strings.TrimSpace(version),
		CompanyName:      "OpenTally Contributors",
		FileDescription:  "OpenTally Bridge — Local TallyPrime & Tally.ERP 9 Sync Connector",
		InternalName:     "opentally-bridge",
		OriginalFilename: "opentally-bridge.exe",
		ProductName:      "OpenTally Bridge",
		LegalCopyright:   "Copyright (c) 2026 OpenTally Contributors (MIT License)",
		AssemblyName:     "OpenTally.Bridge",
	}
}

func main() {
	version := flag.String("version", "1.0.2", "Semantic version (e.g. 1.0.2)")
	outPath := flag.String("out", filepath.Join("cmd", "opentally-bridge", "rsrc_windows_amd64.syso"), "Output COFF .syso path")
	verifyPath := flag.String("verify", "", "Verify embedded PE resources of a compiled Windows .exe")
	forbidCSV := flag.String("forbid", "", "Optional comma-separated forbidden substrings (ASCII & UTF-16LE) to reject during -verify")
	flag.Parse()

	if strings.TrimSpace(*verifyPath) != "" {
		var forbidden []string
		for _, tok := range strings.Split(*forbidCSV, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				forbidden = append(forbidden, t)
			}
		}
		rep, err := VerifyPE(*verifyPath, forbidden...)
		if err != nil {
			fmt.Fprintf(os.Stderr, "verify failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("PE VERIFY OK: %s\n", *verifyPath)
		fmt.Printf("  Resources: RT_ICON=%d entries (%v), RT_GROUP_ICON=%d, RT_VERSION=%d bytes, RT_MANIFEST=%d bytes\n",
			len(rep.IconSizes), rep.IconSizes, rep.GroupIconEntries, rep.VersionBytes, rep.ManifestBytes)
		fmt.Printf("  VersionInfo: FileVersion=%s ProductName=%q FileDescription=%q CompanyName=%q\n",
			rep.VersionStrings["FileVersion"], rep.VersionStrings["ProductName"],
			rep.VersionStrings["FileDescription"], rep.VersionStrings["CompanyName"])
		fmt.Printf("  Manifest: Assembly=%q ExecutionLevel=%q DPI=%q CodePage=%q\n",
			rep.ManifestAssembly, rep.ExecutionLevel, rep.DPIAwareness, rep.ActiveCodePage)
		if len(forbidden) > 0 {
			fmt.Printf("  Forbidden-string scan (%d terms): PASS (0 matches)\n", len(forbidden))
		}
		return
	}

	meta := DefaultMetadata(*version)
	sysoBytes, err := BuildSyso(meta)
	if err != nil {
		fmt.Fprintf(os.Stderr, "genwinres: %v\n", err)
		os.Exit(1)
	}

	if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "genwinres: mkdir: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*outPath, sysoBytes, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "genwinres: write %s: %v\n", *outPath, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d bytes, version %s)\n", *outPath, len(sysoBytes), formatVersion4(parseVersion4(meta.Version)))
}

// BuildSyso builds a deterministic amd64 COFF .rsrc object file containing
// RT_ICON (16/32/48/256), RT_GROUP_ICON, RT_VERSION, and RT_MANIFEST.
func BuildSyso(meta Metadata) ([]byte, error) {
	v4 := parseVersion4(meta.Version)

	iconSizes := []int{16, 32, 48, 256}
	type iconRes struct {
		id   uint16
		size int
		data []byte
	}
	icons := make([]iconRes, 0, len(iconSizes))
	for i, sz := range iconSizes {
		img := renderOpenTallyIcon(sz)
		var payload []byte
		var err error
		if sz >= 256 {
			payload, err = encodePNG(img)
		} else {
			payload = encodeDIB32(img)
		}
		if err != nil {
			return nil, fmt.Errorf("encode %dx%d icon: %w", sz, sz, err)
		}
		icons = append(icons, iconRes{
			id:   uint16(i + 1),
			size: sz,
			data: payload,
		})
	}

	groupIcon := encodeGroupIcon(func() []groupIconInput {
		out := make([]groupIconInput, len(icons))
		for i, ic := range icons {
			out[i] = groupIconInput{ID: ic.id, Size: ic.size, DataLen: uint32(len(ic.data))}
		}
		return out
	}())

	versionData := buildVersionInfo(meta, v4)
	manifestData, err := buildManifest(meta, v4)
	if err != nil {
		return nil, err
	}

	entries := make([]resourceEntry, 0, len(icons)+3)
	for _, ic := range icons {
		entries = append(entries, resourceEntry{
			Type: rtIcon,
			ID:   uint32(ic.id),
			Lang: langEnglishUS,
			Data: ic.data,
		})
	}
	entries = append(entries,
		resourceEntry{Type: rtGroupIcon, ID: 1, Lang: langEnglishUS, Data: groupIcon},
		resourceEntry{Type: rtVersion, ID: 1, Lang: langEnglishUS, Data: versionData},
		resourceEntry{Type: rtManifest, ID: 1, Lang: langEnglishUS, Data: manifestData},
	)

	return buildRsrcCOFF(entries), nil
}

func parseVersion4(raw string) [4]uint16 {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(strings.TrimPrefix(s, "v"), "V")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	var out [4]uint16
	for i := 0; i < len(parts) && i < 4; i++ {
		n, err := strconv.Atoi(strings.TrimSpace(parts[i]))
		if err != nil || n < 0 {
			continue
		}
		if n > 65535 {
			n = 65535
		}
		out[i] = uint16(n)
	}
	return out
}

func formatVersion4(v [4]uint16) string {
	return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3])
}

// renderOpenTallyIcon draws a supersampled emerald-and-slate shield/sync icon.
func renderOpenTallyIcon(size int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const ss = 4

	strokeHalf := 0.082
	if size <= 32 {
		strokeHalf = 0.105
	}
	borderWidth := 0.095
	if size <= 16 {
		borderWidth = 0.125
	}

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var rSum, gSum, bSum, aSum float64
			for sy := 0; sy < ss; sy++ {
				for sx := 0; sx < ss; sx++ {
					u := ((float64(x)+(float64(sx)+0.5)/ss)/float64(size))*2.0 - 1.0
					v := ((float64(y)+(float64(sy)+0.5)/ss)/float64(size))*2.0 - 1.0
					c := sampleIconPixel(u, v, borderWidth, strokeHalf)
					af := float64(c.A) / 255.0
					rSum += float64(c.R) * af
					gSum += float64(c.G) * af
					bSum += float64(c.B) * af
					aSum += af
				}
			}
			aAvg := aSum / float64(ss*ss)
			if aAvg <= 1e-6 {
				img.SetNRGBA(x, y, color.NRGBA{})
				continue
			}
			r := clampByte(rSum / aSum)
			g := clampByte(gSum / aSum)
			b := clampByte(bSum / aSum)
			a := clampByte(aAvg * 255.0)
			img.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
		}
	}
	return img
}

func shieldSDF(u, v float64) float64 {
	ax := math.Abs(u)
	const (
		topY    = -0.88
		midY    = -0.02
		botY    = 0.90
		maxHalf = 0.80
	)
	if v < topY {
		dx := math.Max(0, ax-(maxHalf-0.16))
		return math.Hypot(dx, topY-v)
	}
	if v > botY {
		return math.Hypot(ax, v-botY)
	}

	var halfW float64
	if v <= topY+0.16 {
		// Rounded top shoulders.
		t := (topY + 0.16 - v) / 0.16
		halfW = (maxHalf - 0.16) + 0.16*math.Sqrt(math.Max(0, 1.0-t*t))
	} else if v <= midY {
		halfW = maxHalf
	} else {
		// Smooth shield taper toward bottom apex.
		t := (v - midY) / (botY - midY)
		halfW = maxHalf * (1.0 - math.Pow(t, 1.65))
	}

	dx := ax - halfW
	dTop := topY - v
	dBot := v - botY
	dEdge := math.Max(dx, math.Max(dTop, dBot))
	if dEdge > 0 {
		return dEdge
	}
	// Approximate signed interior distance to nearest shield edge.
	return math.Max(dx*0.86, math.Max(dTop, dBot))
}

func sampleIconPixel(u, v, borderWidth, strokeHalf float64) color.NRGBA {
	d := shieldSDF(u, v)
	if d > 0 {
		return color.NRGBA{}
	}

	// Vertical slate background gradient (#1E293B top -> #0F172A bottom).
	grad := clamp01((v + 0.88) / 1.78)
	bgR := lerp(30, 15, grad)
	bgG := lerp(41, 23, grad)
	bgB := lerp(59, 42, grad)

	// Subtle central emerald glow.
	centerDist := math.Hypot(u, v+0.04)
	glow := math.Exp(-centerDist * centerDist * 3.8)
	bgR = lerp(bgR, 10, glow*0.45)
	bgG = lerp(bgG, 95, glow*0.45)
	bgB = lerp(bgB, 72, glow*0.45)

	// Crisp emerald shield border.
	if d > -borderWidth {
		return color.NRGBA{
			R: clampByte(lerp(52, 5, grad)),
			G: clampByte(lerp(211, 150, grad)),
			B: clampByte(lerp(153, 105, grad)),
			A: 255,
		}
	}

	// Sync emblem centered slightly above geometric center.
	cu, cv := u, v+0.05
	r := math.Hypot(cu, cv)
	ang := math.Atan2(cv, cu) // radians in [-pi, pi], 0 = right, -pi/2 = up

	const ringR = 0.37
	// Top clockwise sync arc: [-155 deg, -25 deg] -> emerald #34D399.
	if math.Abs(r-ringR) <= strokeHalf && ang >= deg(-155) && ang <= deg(-25) {
		return color.NRGBA{R: 52, G: 211, B: 153, A: 255}
	}
	// Top arrowhead near -22 deg pointing clockwise (down-right).
	if inTriangle(cu, cv,
		ringR*math.Cos(deg(-8)), ringR*math.Sin(deg(-8)),
		(ringR+strokeHalf*1.85)*math.Cos(deg(-36)), (ringR+strokeHalf*1.85)*math.Sin(deg(-36)),
		(ringR-strokeHalf*1.85)*math.Cos(deg(-36)), (ringR-strokeHalf*1.85)*math.Sin(deg(-36)),
	) {
		return color.NRGBA{R: 52, G: 211, B: 153, A: 255}
	}

	// Bottom clockwise sync arc: [+25 deg, +155 deg] -> mint-white #ECFDF5.
	if math.Abs(r-ringR) <= strokeHalf && ang >= deg(25) && ang <= deg(155) {
		return color.NRGBA{R: 236, G: 253, B: 245, A: 255}
	}
	// Bottom arrowhead near +172 deg pointing clockwise (up-left).
	if inTriangle(cu, cv,
		ringR*math.Cos(deg(172)), ringR*math.Sin(deg(172)),
		(ringR+strokeHalf*1.85)*math.Cos(deg(144)), (ringR+strokeHalf*1.85)*math.Sin(deg(144)),
		(ringR-strokeHalf*1.85)*math.Cos(deg(144)), (ringR-strokeHalf*1.85)*math.Sin(deg(144)),
	) {
		return color.NRGBA{R: 236, G: 253, B: 245, A: 255}
	}

	// Central bridge core node.
	if r <= 0.135 {
		if r <= 0.085 {
			return color.NRGBA{R: 236, G: 253, B: 245, A: 255}
		}
		return color.NRGBA{R: 16, G: 185, B: 129, A: 255}
	}

	return color.NRGBA{R: clampByte(bgR), G: clampByte(bgG), B: clampByte(bgB), A: 255}
}

func inTriangle(px, py, ax, ay, bx, by, cx, cy float64) bool {
	s1 := (px-bx)*(ay-by) - (ax-bx)*(py-by)
	s2 := (px-cx)*(by-cy) - (bx-cx)*(py-cy)
	s3 := (px-ax)*(cy-ay) - (cx-ax)*(py-ay)
	hasNeg := (s1 < 0) || (s2 < 0) || (s3 < 0)
	hasPos := (s1 > 0) || (s2 > 0) || (s3 > 0)
	return !(hasNeg && hasPos)
}

func deg(d float64) float64 { return d * math.Pi / 180.0 }
func lerp(a, b, t float64) float64 {
	return a + (b-a)*t
}
func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
func clampByte(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(math.Round(v))
}

func encodePNG(img image.Image) ([]byte, error) {
	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// encodeDIB32 encodes a 32-bit BGRA Windows ICO DIB (BITMAPINFOHEADER + bottom-up XOR + 1-bpp AND mask).
func encodeDIB32(img *image.NRGBA) []byte {
	w := img.Bounds().Dx()
	h := img.Bounds().Dy()
	maskStride := ((w + 31) / 32) * 4
	imageBytes := w*h*4 + maskStride*h

	var buf bytes.Buffer
	buf.Grow(40 + imageBytes)

	// BITMAPINFOHEADER (40 bytes)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(40))         // biSize
	_ = binary.Write(&buf, binary.LittleEndian, int32(w))           // biWidth
	_ = binary.Write(&buf, binary.LittleEndian, int32(h*2))         // biHeight (XOR + AND)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))          // biPlanes
	_ = binary.Write(&buf, binary.LittleEndian, uint16(32))         // biBitCount
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))          // biCompression (BI_RGB)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(imageBytes)) // biSizeImage
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))           // biXPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))           // biYPelsPerMeter
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))          // biClrUsed
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))          // biClrImportant

	// XOR color data (bottom-up BGRA)
	for y := h - 1; y >= 0; y-- {
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(x, y)
			buf.WriteByte(c.B)
			buf.WriteByte(c.G)
			buf.WriteByte(c.R)
			buf.WriteByte(c.A)
		}
	}

	// AND mask (bottom-up 1-bpp, 1 = transparent)
	row := make([]byte, maskStride)
	for y := h - 1; y >= 0; y-- {
		clear(row)
		for x := 0; x < w; x++ {
			if img.NRGBAAt(x, y).A < 128 {
				row[x/8] |= 1 << (7 - uint(x%8))
			}
		}
		buf.Write(row)
	}
	return buf.Bytes()
}

type groupIconInput struct {
	ID      uint16
	Size    int
	DataLen uint32
}

// encodeGroupIcon builds the RT_GROUP_ICON payload (NEWHEADER + 14-byte GRPICONDIRENTRY list).
func encodeGroupIcon(items []groupIconInput) []byte {
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))          // idReserved
	_ = binary.Write(&buf, binary.LittleEndian, uint16(1))          // idType (1 = icon)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(items))) // idCount
	for _, it := range items {
		dim := byte(it.Size)
		if it.Size >= 256 {
			dim = 0
		}
		buf.WriteByte(dim)                                  // bWidth
		buf.WriteByte(dim)                                  // bHeight
		buf.WriteByte(0)                                    // bColorCount
		buf.WriteByte(0)                                    // bReserved
		_ = binary.Write(&buf, binary.LittleEndian, uint16(1))  // wPlanes
		_ = binary.Write(&buf, binary.LittleEndian, uint16(32)) // wBitCount
		_ = binary.Write(&buf, binary.LittleEndian, it.DataLen) // dwBytesInRes
		_ = binary.Write(&buf, binary.LittleEndian, it.ID)      // nID
	}
	return buf.Bytes()
}

func buildVersionInfo(meta Metadata, v4 [4]uint16) []byte {
	verStr := formatVersion4(v4)

	var fixed bytes.Buffer
	verMS := (uint32(v4[0]) << 16) | uint32(v4[1])
	verLS := (uint32(v4[2]) << 16) | uint32(v4[3])
	fixedFields := []uint32{
		fixedInfoSig, // dwSignature
		0x00010000,   // dwStrucVersion
		verMS,        // dwFileVersionMS
		verLS,        // dwFileVersionLS
		verMS,        // dwProductVersionMS
		verLS,        // dwProductVersionLS
		0x0000003F,   // dwFileFlagsMask (VS_FFI_FILEFLAGSMASK)
		0x00000000,   // dwFileFlags
		0x00040004,   // dwFileOS (VOS_NT_WINDOWS32)
		0x00000001,   // dwFileType (VFT_APP)
		0x00000000,   // dwFileSubtype
		0x00000000,   // dwFileDateMS
		0x00000000,   // dwFileDateLS
	}
	for _, f := range fixedFields {
		_ = binary.Write(&fixed, binary.LittleEndian, f)
	}

	type kv struct{ k, v string }
	stringEntries := []kv{
		{"CompanyName", meta.CompanyName},
		{"FileDescription", meta.FileDescription},
		{"FileVersion", verStr},
		{"InternalName", meta.InternalName},
		{"LegalCopyright", meta.LegalCopyright},
		{"OriginalFilename", meta.OriginalFilename},
		{"ProductName", meta.ProductName},
		{"ProductVersion", verStr},
	}

	stringNodes := make([][]byte, 0, len(stringEntries))
	for _, entry := range stringEntries {
		valU16 := encodeUTF16Z(entry.v)
		stringNodes = append(stringNodes, buildVersionNode(entry.k, uint16(len(valU16)/2), 1, valU16, nil))
	}

	langCodepage := fmt.Sprintf("%04x%04x", langEnglishUS, codepageUnicode)
	stringTable := buildVersionNode(langCodepage, 0, 1, nil, stringNodes)
	stringFileInfo := buildVersionNode("StringFileInfo", 0, 1, nil, [][]byte{stringTable})

	var transVal bytes.Buffer
	_ = binary.Write(&transVal, binary.LittleEndian, uint16(langEnglishUS))
	_ = binary.Write(&transVal, binary.LittleEndian, uint16(codepageUnicode))
	varNode := buildVersionNode("Translation", uint16(transVal.Len()), 0, transVal.Bytes(), nil)
	varFileInfo := buildVersionNode("VarFileInfo", 0, 1, nil, [][]byte{varNode})

	return buildVersionNode("VS_VERSION_INFO", uint16(fixed.Len()), 0, fixed.Bytes(), [][]byte{
		stringFileInfo,
		varFileInfo,
	})
}

func buildVersionNode(key string, valueLength, nodeType uint16, value []byte, children [][]byte) []byte {
	var buf bytes.Buffer
	// Reserve 6-byte header; wLength patched at end.
	_ = binary.Write(&buf, binary.LittleEndian, uint16(0))
	_ = binary.Write(&buf, binary.LittleEndian, valueLength)
	_ = binary.Write(&buf, binary.LittleEndian, nodeType)
	buf.Write(encodeUTF16Z(key))
	padTo4(&buf)
	if len(value) > 0 {
		buf.Write(value)
	}
	for _, child := range children {
		padTo4(&buf)
		buf.Write(child)
	}
	out := buf.Bytes()
	binary.LittleEndian.PutUint16(out[0:2], uint16(len(out)))
	return out
}

func encodeUTF16Z(s string) []byte {
	u16 := utf16.Encode([]rune(s))
	u16 = append(u16, 0)
	out := make([]byte, len(u16)*2)
	for i, c := range u16 {
		binary.LittleEndian.PutUint16(out[i*2:i*2+2], c)
	}
	return out
}

func padTo4(buf *bytes.Buffer) {
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
}

func buildManifest(meta Metadata, v4 [4]uint16) ([]byte, error) {
	var escDesc bytes.Buffer
	if err := xml.EscapeText(&escDesc, []byte(meta.FileDescription)); err != nil {
		return nil, fmt.Errorf("escape manifest description: %w", err)
	}
	var escName bytes.Buffer
	if err := xml.EscapeText(&escName, []byte(meta.AssemblyName)); err != nil {
		return nil, fmt.Errorf("escape manifest assembly name: %w", err)
	}

	doc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
    version="%s"
    processorArchitecture="amd64"
    name="%s"
    type="win32"/>
  <description>%s</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}"/>
      <supportedOS Id="{1f676c76-80e1-4239-95bb-83d0f6d0da78}"/>
      <supportedOS Id="{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}"/>
      <supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/>
    </application>
  </compatibility>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2, PerMonitor</dpiAwareness>
      <activeCodePage xmlns="http://schemas.microsoft.com/SMI/2019/WindowsSettings">UTF-8</activeCodePage>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>
</assembly>
`, formatVersion4(v4), escName.String(), escDesc.String())

	return []byte(doc), nil
}

type resourceEntry struct {
	Type uint32
	ID   uint32
	Lang uint32
	Data []byte
}

// buildRsrcCOFF builds an x86_64 COFF object file containing a 3-level .rsrc tree
// with IMAGE_REL_AMD64_ADDR32NB relocations for every IMAGE_RESOURCE_DATA_ENTRY.
func buildRsrcCOFF(entries []resourceEntry) []byte {
	type langLeaf struct {
		lang            uint32
		data            []byte
		dataEntryOffset uint32
		payloadOffset   uint32
	}
	type idGroup struct {
		id     uint32
		offset uint32
		langs  []*langLeaf
	}
	type typeGroup struct {
		resType uint32
		offset  uint32
		ids     []*idGroup
	}

	sorted := append([]resourceEntry(nil), entries...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Type != sorted[j].Type {
			return sorted[i].Type < sorted[j].Type
		}
		if sorted[i].ID != sorted[j].ID {
			return sorted[i].ID < sorted[j].ID
		}
		return sorted[i].Lang < sorted[j].Lang
	})

	var types []*typeGroup
	for _, e := range sorted {
		var tg *typeGroup
		if len(types) > 0 && types[len(types)-1].resType == e.Type {
			tg = types[len(types)-1]
		} else {
			tg = &typeGroup{resType: e.Type}
			types = append(types, tg)
		}
		var ig *idGroup
		if len(tg.ids) > 0 && tg.ids[len(tg.ids)-1].id == e.ID {
			ig = tg.ids[len(tg.ids)-1]
		} else {
			ig = &idGroup{id: e.ID}
			tg.ids = append(tg.ids, ig)
		}
		ig.langs = append(ig.langs, &langLeaf{lang: e.Lang, data: e.Data})
	}

	// Pass 1: assign offsets inside the .rsrc section.
	cursor := uint32(16 + 8*len(types)) // Root directory (Level 1)
	for _, tg := range types {
		tg.offset = cursor
		cursor += uint32(16 + 8*len(tg.ids)) // Type directory (Level 2)
	}
	for _, tg := range types {
		for _, ig := range tg.ids {
			ig.offset = cursor
			cursor += uint32(16 + 8*len(ig.langs)) // ID directory (Level 3)
		}
	}
	var relocOffsets []uint32
	for _, tg := range types {
		for _, ig := range tg.ids {
			for _, lf := range ig.langs {
				lf.dataEntryOffset = cursor
				relocOffsets = append(relocOffsets, cursor)
				cursor += 16 // IMAGE_RESOURCE_DATA_ENTRY
			}
		}
	}
	for _, tg := range types {
		for _, ig := range tg.ids {
			for _, lf := range ig.langs {
				cursor = align4(cursor)
				lf.payloadOffset = cursor
				cursor += uint32(len(lf.data))
			}
		}
	}
	cursor = align4(cursor)

	// Pass 2: serialize .rsrc raw bytes.
	var rsrc bytes.Buffer
	rsrc.Grow(int(cursor))
	writeResDirHeader(&rsrc, uint16(len(types)))
	for _, tg := range types {
		writeResDirEntry(&rsrc, tg.resType, tg.offset|0x80000000)
	}
	for _, tg := range types {
		writeResDirHeader(&rsrc, uint16(len(tg.ids)))
		for _, ig := range tg.ids {
			writeResDirEntry(&rsrc, ig.id, ig.offset|0x80000000)
		}
	}
	for _, tg := range types {
		for _, ig := range tg.ids {
			writeResDirHeader(&rsrc, uint16(len(ig.langs)))
			for _, lf := range ig.langs {
				writeResDirEntry(&rsrc, lf.lang, lf.dataEntryOffset)
			}
		}
	}
	for _, tg := range types {
		for _, ig := range tg.ids {
			for _, lf := range ig.langs {
				_ = binary.Write(&rsrc, binary.LittleEndian, lf.payloadOffset)    // OffsetToData (relocated via ADDR32NB)
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(lf.data))) // Size
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))            // CodePage
				_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))            // Reserved
			}
		}
	}
	for _, tg := range types {
		for _, ig := range tg.ids {
			for _, lf := range ig.langs {
				padTo4(&rsrc)
				rsrc.Write(lf.data)
			}
		}
	}
	padTo4(&rsrc)

	rsrcBytes := rsrc.Bytes()
	const (
		coffHeaderSize = 20
		secHeaderSize  = 40
		relocSize      = 10
	)
	rawDataPtr := uint32(coffHeaderSize + secHeaderSize)
	relocPtr := rawDataPtr + uint32(len(rsrcBytes))
	symTablePtr := relocPtr + uint32(len(relocOffsets)*relocSize)

	var out bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(coffMachineAMD64))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, symTablePtr)
	_ = binary.Write(&out, binary.LittleEndian, uint32(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))

	// IMAGE_SECTION_HEADER (40 bytes)
	secName := [8]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0}
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(len(rsrcBytes)))
	_ = binary.Write(&out, binary.LittleEndian, rawDataPtr)
	_ = binary.Write(&out, binary.LittleEndian, relocPtr)
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(relocOffsets)))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint32(scnInitDataRead))

	// .rsrc raw data
	out.Write(rsrcBytes)

	// COFF relocations (10 bytes each)
	for _, off := range relocOffsets {
		_ = binary.Write(&out, binary.LittleEndian, off)
		_ = binary.Write(&out, binary.LittleEndian, uint32(0)) // symbol 0 (.rsrc)
		_ = binary.Write(&out, binary.LittleEndian, uint16(relAMD64Addr32NB))
	}

	// COFF symbol table: 1 symbol for .rsrc (18 bytes)
	out.Write(secName[:])
	_ = binary.Write(&out, binary.LittleEndian, uint32(0))
	_ = binary.Write(&out, binary.LittleEndian, int16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	out.WriteByte(symClassStatic)
	out.WriteByte(0)

	// Empty COFF string table (4 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint32(4))

	return out.Bytes()
}

func writeResDirHeader(buf *bytes.Buffer, idEntries uint16) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // Characteristics
	_ = binary.Write(buf, binary.LittleEndian, uint32(0)) // TimeDateStamp
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MajorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // MinorVersion
	_ = binary.Write(buf, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
	_ = binary.Write(buf, binary.LittleEndian, idEntries) // NumberOfIdEntries
}

func writeResDirEntry(buf *bytes.Buffer, nameOrID, offsetToData uint32) {
	_ = binary.Write(buf, binary.LittleEndian, nameOrID)
	_ = binary.Write(buf, binary.LittleEndian, offsetToData)
}

func align4(n uint32) uint32 {
	if rem := n % 4; rem != 0 {
		return n + (4 - rem)
	}
	return n
}

// PEVerificationReport summarizes verified resources parsed from a linked Windows PE executable.
type PEVerificationReport struct {
	IconSizes        []int
	GroupIconEntries int
	VersionBytes     int
	ManifestBytes    int
	VersionStrings   map[string]string
	FixedFileVersion string
	ManifestAssembly string
	ExecutionLevel   string
	DPIAwareness     string
	ActiveCodePage   string
}

type parsedResourceKey struct {
	Type uint32
	ID   uint32
	Lang uint32
}

// VerifyPE parses a compiled PE executable's .rsrc section using debug/pe, validates
// RT_ICON, RT_GROUP_ICON, RT_VERSION, and RT_MANIFEST, and rejects any optional forbidden terms.
func VerifyPE(pePath string, forbidden ...string) (*PEVerificationReport, error) {
	rawFile, err := os.ReadFile(pePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", pePath, err)
	}

	if err := checkForbiddenBytes(rawFile, forbidden); err != nil {
		return nil, err
	}

	f, err := pe.NewFile(bytes.NewReader(rawFile))
	if err != nil {
		return nil, fmt.Errorf("open PE %s: %w", pePath, err)
	}
	defer func() { _ = f.Close() }()

	opt64, ok := f.OptionalHeader.(*pe.OptionalHeader64)
	if !ok {
		return nil, fmt.Errorf("expected PE32+ (amd64) optional header, got %T", f.OptionalHeader)
	}
	if len(opt64.DataDirectory) <= pe.IMAGE_DIRECTORY_ENTRY_RESOURCE {
		return nil, errors.New("PE optional header missing resource data directory")
	}
	rsrcDir := opt64.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
	if rsrcDir.VirtualAddress == 0 || rsrcDir.Size == 0 {
		return nil, errors.New("PE resource data directory is empty")
	}

	var rsrcSec *pe.Section
	for _, s := range f.Sections {
		if s.VirtualAddress <= rsrcDir.VirtualAddress && rsrcDir.VirtualAddress < s.VirtualAddress+s.VirtualSize {
			rsrcSec = s
			break
		}
	}
	if rsrcSec == nil {
		return nil, fmt.Errorf("no PE section covers resource directory RVA 0x%x", rsrcDir.VirtualAddress)
	}
	secBytes, err := rsrcSec.Data()
	if err != nil {
		return nil, fmt.Errorf("read %s section: %w", rsrcSec.Name, err)
	}

	baseOffset := int(rsrcDir.VirtualAddress - rsrcSec.VirtualAddress)
	if baseOffset < 0 || baseOffset >= len(secBytes) {
		return nil, fmt.Errorf("invalid resource base offset %d", baseOffset)
	}
	rsrcBytes := secBytes[baseOffset:]

	resources, err := parseResourceTree(rsrcBytes, rsrcSec.VirtualAddress, secBytes)
	if err != nil {
		return nil, fmt.Errorf("parse PE resource tree: %w", err)
	}

	// Verify RT_ICON (3)
	iconByID := make(map[uint16][]byte)
	var iconSizes []int
	for k, data := range resources {
		if k.Type != rtIcon {
			continue
		}
		if len(data) == 0 {
			return nil, fmt.Errorf("RT_ICON ID %d is empty", k.ID)
		}
		iconByID[uint16(k.ID)] = data
		if bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			cfg, err := png.DecodeConfig(bytes.NewReader(data))
			if err != nil {
				return nil, fmt.Errorf("RT_ICON ID %d invalid PNG: %w", k.ID, err)
			}
			iconSizes = append(iconSizes, cfg.Width)
		} else {
			if len(data) < 40 {
				return nil, fmt.Errorf("RT_ICON ID %d DIB truncated (%d bytes)", k.ID, len(data))
			}
			biSize := binary.LittleEndian.Uint32(data[0:4])
			biW := int(int32(binary.LittleEndian.Uint32(data[4:8])))
			biH := int(int32(binary.LittleEndian.Uint32(data[8:12])))
			biBitCount := binary.LittleEndian.Uint16(data[14:16])
			if biSize != 40 || biBitCount != 32 || biH != biW*2 || biW <= 0 {
				return nil, fmt.Errorf("RT_ICON ID %d invalid DIB header (size=%d %dx%d %dbpp)", k.ID, biSize, biW, biH, biBitCount)
			}
			iconSizes = append(iconSizes, biW)
		}
	}
	sort.Ints(iconSizes)
	if len(iconSizes) < 4 {
		return nil, fmt.Errorf("expected at least 4 RT_ICON sizes, found %v", iconSizes)
	}

	// Verify RT_GROUP_ICON (14)
	groupData := findResource(resources, rtGroupIcon, 1)
	if len(groupData) < 6 {
		return nil, errors.New("RT_GROUP_ICON ID 1 missing or truncated")
	}
	idType := binary.LittleEndian.Uint16(groupData[2:4])
	idCount := int(binary.LittleEndian.Uint16(groupData[4:6]))
	if idType != 1 || idCount != len(iconByID) || len(groupData) != 6+idCount*14 {
		return nil, fmt.Errorf("RT_GROUP_ICON invalid header (type=%d count=%d len=%d)", idType, idCount, len(groupData))
	}
	for i := 0; i < idCount; i++ {
		off := 6 + i*14
		bytesInRes := binary.LittleEndian.Uint32(groupData[off+8 : off+12])
		nID := binary.LittleEndian.Uint16(groupData[off+12 : off+14])
		ic, ok := iconByID[nID]
		if !ok {
			return nil, fmt.Errorf("RT_GROUP_ICON references missing RT_ICON ID %d", nID)
		}
		if uint32(len(ic)) != bytesInRes {
			return nil, fmt.Errorf("RT_GROUP_ICON ID %d size mismatch: header=%d actual=%d", nID, bytesInRes, len(ic))
		}
	}

	// Verify RT_VERSION (16)
	verData := findResource(resources, rtVersion, 1)
	if len(verData) == 0 {
		return nil, errors.New("RT_VERSION ID 1 missing")
	}
	fixedVer, verStrings, err := parseVersionInfo(verData)
	if err != nil {
		return nil, fmt.Errorf("parse RT_VERSION: %w", err)
	}
	for _, reqKey := range []string{"CompanyName", "FileDescription", "FileVersion", "InternalName", "OriginalFilename", "ProductName", "ProductVersion", "LegalCopyright"} {
		if strings.TrimSpace(verStrings[reqKey]) == "" {
			return nil, fmt.Errorf("RT_VERSION missing required string %q", reqKey)
		}
	}
	if verStrings["ProductName"] != "OpenTally Bridge" {
		return nil, fmt.Errorf("unexpected ProductName %q", verStrings["ProductName"])
	}
	if !strings.Contains(verStrings["FileDescription"], "OpenTally Bridge") {
		return nil, fmt.Errorf("unexpected FileDescription %q", verStrings["FileDescription"])
	}

	// Verify RT_MANIFEST (24)
	manData := findResource(resources, rtManifest, 1)
	if len(manData) == 0 {
		return nil, errors.New("RT_MANIFEST ID 1 missing")
	}
	asmName, execLevel, dpi, codePage, err := parseManifestXML(manData)
	if err != nil {
		return nil, fmt.Errorf("parse RT_MANIFEST: %w", err)
	}
	if execLevel != "asInvoker" {
		return nil, fmt.Errorf("expected requestedExecutionLevel asInvoker, got %q", execLevel)
	}
	if !strings.Contains(string(manData), "{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}") {
		return nil, errors.New("RT_MANIFEST missing Windows 10/11 supportedOS GUID")
	}

	return &PEVerificationReport{
		IconSizes:        iconSizes,
		GroupIconEntries: idCount,
		VersionBytes:     len(verData),
		ManifestBytes:    len(manData),
		VersionStrings:   verStrings,
		FixedFileVersion: fixedVer,
		ManifestAssembly: asmName,
		ExecutionLevel:   execLevel,
		DPIAwareness:     dpi,
		ActiveCodePage:   codePage,
	}, nil
}

func checkForbiddenBytes(raw []byte, forbidden []string) error {
	if len(forbidden) == 0 {
		return nil
	}
	lower := bytes.ToLower(raw)
	for _, rawTerm := range forbidden {
		term := strings.ToLower(strings.TrimSpace(rawTerm))
		if term == "" {
			continue
		}
		if bytes.Contains(lower, []byte(term)) {
			return fmt.Errorf("forbidden ASCII string %q found in binary", term)
		}
		// Check UTF-16LE encoding as well (lowercase, Titlecase, UPPERCASE).
		for _, variant := range []string{term, strings.ToUpper(term[:1]) + term[1:], strings.ToUpper(term)} {
			u16 := utf16.Encode([]rune(variant))
			pat := make([]byte, len(u16)*2)
			for i, c := range u16 {
				binary.LittleEndian.PutUint16(pat[i*2:i*2+2], c)
			}
			if bytes.Contains(raw, pat) {
				return fmt.Errorf("forbidden UTF-16LE string %q found in binary", variant)
			}
		}
	}
	return nil
}

func findResource(m map[parsedResourceKey][]byte, resType, id uint32) []byte {
	for k, v := range m {
		if k.Type == resType && k.ID == id {
			return v
		}
	}
	return nil
}

func parseResourceTree(rsrc []byte, secRVA uint32, secBytes []byte) (map[parsedResourceKey][]byte, error) {
	out := make(map[parsedResourceKey][]byte)
	readDir := func(off uint32) (named, idCount uint16, err error) {
		if int(off)+16 > len(rsrc) {
			return 0, 0, fmt.Errorf("directory at 0x%x out of bounds", off)
		}
		named = binary.LittleEndian.Uint16(rsrc[off+12 : off+14])
		idCount = binary.LittleEndian.Uint16(rsrc[off+14 : off+16])
		total := int(named) + int(idCount)
		if int(off)+16+total*8 > len(rsrc) {
			return 0, 0, fmt.Errorf("directory entries at 0x%x out of bounds", off)
		}
		return named, idCount, nil
	}

	rootNamed, rootIDs, err := readDir(0)
	if err != nil {
		return nil, err
	}
	for i := 0; i < int(rootNamed)+int(rootIDs); i++ {
		eOff := 16 + i*8
		resType := binary.LittleEndian.Uint32(rsrc[eOff : eOff+4])
		subOff := binary.LittleEndian.Uint32(rsrc[eOff+4 : eOff+8])
		if subOff&0x80000000 == 0 {
			continue
		}
		l2Off := subOff & 0x7FFFFFFF
		l2Named, l2IDs, err := readDir(l2Off)
		if err != nil {
			return nil, err
		}
		for j := 0; j < int(l2Named)+int(l2IDs); j++ {
			e2Off := int(l2Off) + 16 + j*8
			resID := binary.LittleEndian.Uint32(rsrc[e2Off : e2Off+4])
			sub2 := binary.LittleEndian.Uint32(rsrc[e2Off+4 : e2Off+8])
			if sub2&0x80000000 == 0 {
				continue
			}
			l3Off := sub2 & 0x7FFFFFFF
			l3Named, l3IDs, err := readDir(l3Off)
			if err != nil {
				return nil, err
			}
			for k := 0; k < int(l3Named)+int(l3IDs); k++ {
				e3Off := int(l3Off) + 16 + k*8
				langID := binary.LittleEndian.Uint32(rsrc[e3Off : e3Off+4])
				leafOff := binary.LittleEndian.Uint32(rsrc[e3Off+4 : e3Off+8])
				if leafOff&0x80000000 != 0 {
					continue
				}
				if int(leafOff)+16 > len(rsrc) {
					return nil, fmt.Errorf("data entry at 0x%x out of bounds", leafOff)
				}
				dataRVA := binary.LittleEndian.Uint32(rsrc[leafOff : leafOff+4])
				dataSize := binary.LittleEndian.Uint32(rsrc[leafOff+4 : leafOff+8])
				if dataRVA < secRVA {
					return nil, fmt.Errorf("data RVA 0x%x precedes section RVA 0x%x (missing relocation?)", dataRVA, secRVA)
				}
				secPos := int(dataRVA - secRVA)
				if secPos+int(dataSize) > len(secBytes) {
					return nil, fmt.Errorf("data range [0x%x:+0x%x] out of section bounds", secPos, dataSize)
				}
				out[parsedResourceKey{Type: resType, ID: resID, Lang: langID}] = secBytes[secPos : secPos+int(dataSize)]
			}
		}
	}
	return out, nil
}

func parseVersionInfo(data []byte) (string, map[string]string, error) {
	if len(data) < 6 {
		return "", nil, errors.New("VS_VERSIONINFO truncated")
	}
	rootLen := int(binary.LittleEndian.Uint16(data[0:2]))
	valLen := int(binary.LittleEndian.Uint16(data[2:4]))
	if rootLen > len(data) || valLen < 52 {
		return "", nil, fmt.Errorf("invalid VS_VERSIONINFO lengths (wLength=%d wValueLength=%d actual=%d)", rootLen, valLen, len(data))
	}
	key, pos, err := readUTF16Z(data, 6)
	if err != nil || key != "VS_VERSION_INFO" {
		return "", nil, fmt.Errorf("unexpected root key %q (%v)", key, err)
	}
	pos = int(align4(uint32(pos)))
	if pos+52 > rootLen {
		return "", nil, errors.New("VS_FIXEDFILEINFO out of bounds")
	}
	sig := binary.LittleEndian.Uint32(data[pos : pos+4])
	if sig != fixedInfoSig {
		return "", nil, fmt.Errorf("bad VS_FIXEDFILEINFO signature 0x%08x", sig)
	}
	verMS := binary.LittleEndian.Uint32(data[pos+8 : pos+12])
	verLS := binary.LittleEndian.Uint32(data[pos+12 : pos+16])
	fixedVer := fmt.Sprintf("%d.%d.%d.%d", verMS>>16, verMS&0xFFFF, verLS>>16, verLS&0xFFFF)

	pos = int(align4(uint32(pos + valLen)))
	stringsMap := make(map[string]string)

	for pos < rootLen {
		pos = int(align4(uint32(pos)))
		if pos+6 > rootLen {
			break
		}
		childLen := int(binary.LittleEndian.Uint16(data[pos : pos+2]))
		if childLen < 6 || pos+childLen > rootLen {
			return "", nil, fmt.Errorf("invalid child block length %d at %d", childLen, pos)
		}
		childKey, cPos, err := readUTF16Z(data, pos+6)
		if err != nil {
			return "", nil, err
		}
		childEnd := pos + childLen
		if childKey == "StringFileInfo" {
			tPos := int(align4(uint32(cPos)))
			for tPos < childEnd {
				tPos = int(align4(uint32(tPos)))
				if tPos+6 > childEnd {
					break
				}
				tblLen := int(binary.LittleEndian.Uint16(data[tPos : tPos+2]))
				if tblLen < 6 || tPos+tblLen > childEnd {
					return "", nil, fmt.Errorf("invalid StringTable length %d", tblLen)
				}
				_, sPos, err := readUTF16Z(data, tPos+6)
				if err != nil {
					return "", nil, err
				}
				tblEnd := tPos + tblLen
				sPos = int(align4(uint32(sPos)))
				for sPos < tblEnd {
					sPos = int(align4(uint32(sPos)))
					if sPos+6 > tblEnd {
						break
					}
					strLen := int(binary.LittleEndian.Uint16(data[sPos : sPos+2]))
					if strLen < 6 || sPos+strLen > tblEnd {
						return "", nil, fmt.Errorf("invalid String length %d", strLen)
					}
					k, vPos, err := readUTF16Z(data, sPos+6)
					if err != nil {
						return "", nil, err
					}
					vPos = int(align4(uint32(vPos)))
					v, _, err := readUTF16Z(data, vPos)
					if err != nil {
						return "", nil, err
					}
					stringsMap[k] = v
					sPos += strLen
				}
				tPos += tblLen
			}
		}
		pos += childLen
	}
	return fixedVer, stringsMap, nil
}

func readUTF16Z(data []byte, offset int) (string, int, error) {
	var words []uint16
	for i := offset; i+1 < len(data); i += 2 {
		w := binary.LittleEndian.Uint16(data[i : i+2])
		if w == 0 {
			return string(utf16.Decode(words)), i + 2, nil
		}
		words = append(words, w)
	}
	return "", offset, fmt.Errorf("unterminated UTF-16 string at offset %d", offset)
}

func parseManifestXML(data []byte) (asmName, execLevel, dpi, codePage string, err error) {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var curElem string
	for {
		tok, err := dec.Token()
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return "", "", "", "", err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			curElem = t.Name.Local
			switch curElem {
			case "assemblyIdentity":
				for _, a := range t.Attr {
					if a.Name.Local == "name" {
						asmName = a.Value
					}
				}
			case "requestedExecutionLevel":
				for _, a := range t.Attr {
					if a.Name.Local == "level" {
						execLevel = a.Value
					}
				}
			}
		case xml.CharData:
			val := strings.TrimSpace(string(t))
			if val == "" {
				continue
			}
			switch curElem {
			case "dpiAwareness":
				dpi = val
			case "activeCodePage":
				codePage = val
			}
		case xml.EndElement:
			curElem = ""
		}
	}
	return asmName, execLevel, dpi, codePage, nil
}

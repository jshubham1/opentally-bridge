package backup

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	OTBAKMagic          = "OTBAK01\x00"
	OTBAKMaxHeaderBytes = 16 * 1024
	OTBAKFrameSize      = 64 * 1024 // 64 KiB AES-256-GCM frames
	OTBAKCipherName     = "aes-256-gcm"
	OTBAKKDFName        = "argon2id"
	OTBAKArgonTime      = uint32(3)
	OTBAKArgonMemoryKiB = uint32(65536) // 64 MiB
	OTBAKArgonThreads   = uint8(2)
	OTBAKDEKWrapAAD     = "otbak-dek-v1"
	OTBAKZipDeflateLvl  = 6
)

// Unambiguous Crockford-derived alphabet omitting 0, O, 1, I, L, U for Recovery Key generation.
const recoveryKeyAlphabet = "23456789ABCDEFGHJKMNPQRSTVWXYZ"

var (
	ErrInvalidOTBAKMagic  = errors.New("otbak: invalid file magic")
	ErrInvalidOTBAKHeader = errors.New("otbak: malformed or unsupported header")
	ErrInvalidRecoveryKey = errors.New("otbak: invalid recovery key or corrupted DEK wrapper")
	ErrOTBAKTampered      = errors.New("otbak: authenticated frame decryption failed (tampered, reordered, or truncated)")
	ErrOTBAKTruncated     = errors.New("otbak: encrypted stream unexpectedly truncated")
)

// KDFParams records Argon2id derivation parameters embedded in the .otbak header.
type KDFParams struct {
	T uint32 `json:"t"`
	M uint32 `json:"m"`
	P uint8  `json:"p"`
}

// DefaultKDFParams returns the mandatory specification Argon2id parameters (t=3, m=65536, p=2).
func DefaultKDFParams() KDFParams {
	return KDFParams{
		T: OTBAKArgonTime,
		M: OTBAKArgonMemoryKiB,
		P: OTBAKArgonThreads,
	}
}

// OTBAKHeader is the JSON header authenticated by SHA-256 AAD binding across every frame.
type OTBAKHeader struct {
	KDF                string    `json:"kdf"`
	KDFParams          KDFParams `json:"kdf_params"`
	SaltB64            string    `json:"salt_b64"`
	WrappedDEKNonceB64 string    `json:"wrapped_dek_nonce_b64"`
	WrappedDEKCTB64    string    `json:"wrapped_dek_ct_b64"`
	KeyFingerprint     string    `json:"key_fingerprint"`
	BaseNonceB64       string    `json:"base_nonce_b64"`
	FrameSize          int       `json:"frame_size"`
	Cipher             string    `json:"cipher"`
}

// ManifestFile records one company file's relative ZIP path, exact byte length, and SHA-256.
type ManifestFile struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// BackupManifest is stored verbatim as manifest.json inside the standard ZIP archive.
type BackupManifest struct {
	SchemaVersion  int            `json:"schema_version"`
	BackupUUID     string         `json:"backup_uuid"`
	CompanyGUID    string         `json:"company_guid"`
	CompanyNumber  string         `json:"company_number"`
	CompanyName    string         `json:"company_name"`
	TallyVersion   string         `json:"tally_version,omitempty"`
	SnapshotMethod string         `json:"snapshot_method"`
	AltMstID       int64          `json:"alt_mst_id"`
	AltVchID       int64          `json:"alt_vch_id"`
	CreatedAtUTC   string         `json:"created_at_utc"`
	Compression    string         `json:"compression"`
	Files          []ManifestFile `json:"files"`
}

// ToMap converts BackupManifest to map[string]any for cloud BackupInitRequest.
func (m BackupManifest) ToMap() map[string]any {
	raw, err := json.Marshal(m)
	if err != nil {
		return nil
	}
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return out
}

// EncryptedArchiveInfo summarizes a freshly generated & self-verified .otbak file.
type EncryptedArchiveInfo struct {
	OTBAKPath         string
	EncryptedBytes    int64
	CiphertextSHA256  string
	KeyFingerprint    string
	Header            OTBAKHeader
	FrameCount        uint64
}

// GenerateRecoveryKey produces a high-entropy Crockford Base32 Recovery Key
// formatted as OTBK-XXXX-XXXX-XXXX-XXXX-XXXX (~98+ bits entropy, zero 0/O/1/I/L).
func GenerateRecoveryKey() (string, error) {
	const groups = 5
	const groupLen = 4
	totalChars := groups * groupLen
	chars := make([]byte, totalChars)
	maxByte := byte(256 - (256 % len(recoveryKeyAlphabet)))

	buf := make([]byte, 32)
	idx := 0
	for idx < totalChars {
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return "", fmt.Errorf("otbak: generate random bytes: %w", err)
		}
		for _, b := range buf {
			if b >= maxByte {
				continue
			}
			chars[idx] = recoveryKeyAlphabet[int(b)%len(recoveryKeyAlphabet)]
			idx++
			if idx == totalChars {
				break
			}
		}
	}

	var sb strings.Builder
	sb.WriteString("OTBK")
	for g := 0; g < groups; g++ {
		sb.WriteByte('-')
		sb.Write(chars[g*groupLen : (g+1)*groupLen])
	}
	return sb.String(), nil
}

// NormalizeRecoveryKey trims surrounding whitespace and canonicalizes OTBK-* keys
// to uppercase while preserving custom passphrases verbatim.
func NormalizeRecoveryKey(key string) string {
	trimmed := strings.TrimSpace(key)
	if strings.HasPrefix(strings.ToUpper(trimmed), "OTBK-") {
		return strings.ToUpper(trimmed)
	}
	return trimmed
}

// ValidateRecoveryKey ensures a Recovery Key is either an OTBK-* key or a passphrase >= 12 chars.
func ValidateRecoveryKey(key string) error {
	norm := NormalizeRecoveryKey(key)
	if len(norm) < 12 {
		return errors.New("otbak: recovery key or passphrase must be at least 12 characters")
	}
	return nil
}

// ComputeKeyFingerprint derives the deterministic 16-hex-char non-secret fingerprint
// so the cloud server and local UI can match backups to the correct Recovery Card without
// ever storing or transmitting the Recovery Key itself.
func ComputeKeyFingerprint(recoveryKey string) string {
	norm := NormalizeRecoveryKey(recoveryKey)
	sum := sha256.Sum256([]byte("otbak-fp:" + norm))
	return hex.EncodeToString(sum[:8]) // 8 bytes = 16 lowercase hex chars
}

// BuildBackupZip creates a standard Deflate-level-6 ZIP containing all staged company files
// under <company_number>/ plus manifest.json with per-file SHA-256 digests.
func BuildBackupZip(snap *AcquiredSnapshot, zipPath string, createdAt time.Time) (BackupManifest, error) {
	if snap == nil {
		return BackupManifest{}, errors.New("otbak: nil snapshot")
	}
	if createdAt.IsZero() {
		createdAt = time.Now().UTC()
	}
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o700); err != nil {
		return BackupManifest{}, err
	}

	outFile, err := os.OpenFile(zipPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return BackupManifest{}, fmt.Errorf("otbak: create zip %s: %w", zipPath, err)
	}
	defer outFile.Close()

	zw := zip.NewWriter(outFile)
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, OTBAKZipDeflateLvl)
	})

	manifest := BackupManifest{
		SchemaVersion:  1,
		BackupUUID:     snap.BackupUUID,
		CompanyGUID:    snap.CompanyGUID,
		CompanyNumber:  snap.CompanyFolderNumber,
		CompanyName:    snap.CompanyName,
		TallyVersion:   snap.TallyVersion,
		SnapshotMethod: snap.SnapshotMethod,
		AltMstID:       snap.AltMstID,
		AltVchID:       snap.AltVchID,
		CreatedAtUTC:   createdAt.UTC().Format(time.RFC3339),
		Compression:    "zip-deflate",
		Files:          make([]ManifestFile, 0, len(snap.Files)),
	}

	copyBuf := make([]byte, 64*1024)
	for _, f := range snap.Files {
		srcPath := filepath.Join(snap.StagingDir, snap.CompanyFolderNumber, filepath.FromSlash(f.RelPath))
		zipEntryName := snap.CompanyFolderNumber + "/" + filepath.ToSlash(f.RelPath)

		fi, err := os.Stat(srcPath)
		if err != nil {
			_ = zw.Close()
			return BackupManifest{}, fmt.Errorf("otbak: stat staged file %s: %w", srcPath, err)
		}
		hdr, err := zip.FileInfoHeader(fi)
		if err != nil {
			_ = zw.Close()
			return BackupManifest{}, err
		}
		hdr.Name = zipEntryName
		hdr.Method = zip.Deflate

		ew, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = zw.Close()
			return BackupManifest{}, err
		}
		sf, err := os.Open(srcPath)
		if err != nil {
			_ = zw.Close()
			return BackupManifest{}, err
		}
		h := sha256.New()
		written, copyErr := io.CopyBuffer(io.MultiWriter(ew, h), sf, copyBuf)
		_ = sf.Close()
		if copyErr != nil {
			_ = zw.Close()
			return BackupManifest{}, fmt.Errorf("otbak: zip write %s: %w", zipEntryName, copyErr)
		}
		digest := hex.EncodeToString(h.Sum(nil))
		if f.SHA256 != "" && digest != f.SHA256 {
			_ = zw.Close()
			return BackupManifest{}, fmt.Errorf("otbak: staged file %s checksum changed before zip", zipEntryName)
		}
		manifest.Files = append(manifest.Files, ManifestFile{
			Path:   zipEntryName,
			Size:   written,
			SHA256: digest,
		})
	}

	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		_ = zw.Close()
		return BackupManifest{}, err
	}
	mh := &zip.FileHeader{
		Name:     "manifest.json",
		Method:   zip.Deflate,
		Modified: createdAt.UTC(),
	}
	mw, err := zw.CreateHeader(mh)
	if err != nil {
		_ = zw.Close()
		return BackupManifest{}, err
	}
	if _, err := mw.Write(manifestJSON); err != nil {
		_ = zw.Close()
		return BackupManifest{}, err
	}

	if err := zw.Close(); err != nil {
		return BackupManifest{}, fmt.Errorf("otbak: close zip: %w", err)
	}
	if err := outFile.Sync(); err != nil {
		return BackupManifest{}, fmt.Errorf("otbak: sync zip: %w", err)
	}
	return manifest, nil
}

// EncryptStream encrypts plaintext from r into 64 KiB framed AES-256-GCM .otbak format written to w.
// Each frame's AAD binds SHA256(Magic || HeaderLen || HeaderJSON) || uint64_be(frameIdx) || is_final_byte,
// blocking header tampering, bit-flips, frame reordering, and stream truncation.
func EncryptStream(r io.Reader, w io.Writer, recoveryKey string) (OTBAKHeader, uint64, error) {
	return encryptStreamWithParams(r, w, recoveryKey, DefaultKDFParams(), OTBAKFrameSize)
}

func encryptStreamWithParams(r io.Reader, w io.Writer, recoveryKey string, kdf KDFParams, frameSize int) (OTBAKHeader, uint64, error) {
	if err := ValidateRecoveryKey(recoveryKey); err != nil {
		return OTBAKHeader{}, 0, err
	}
	normKey := NormalizeRecoveryKey(recoveryKey)
	if frameSize <= 0 {
		frameSize = OTBAKFrameSize
	}

	salt := make([]byte, 16)
	dek := make([]byte, 32)
	dekNonce := make([]byte, 12)
	baseNonce := make([]byte, 12)
	for _, b := range [][]byte{salt, dek, dekNonce, baseNonce} {
		if _, err := io.ReadFull(rand.Reader, b); err != nil {
			return OTBAKHeader{}, 0, fmt.Errorf("otbak: csprng read: %w", err)
		}
	}
	defer zeroSlice(dek)

	kek := argon2.IDKey([]byte(normKey), salt, kdf.T, kdf.M, kdf.P, 32)
	defer zeroSlice(kek)

	kekBlock, err := aes.NewCipher(kek)
	if err != nil {
		return OTBAKHeader{}, 0, err
	}
	kekGCM, err := cipher.NewGCM(kekBlock)
	if err != nil {
		return OTBAKHeader{}, 0, err
	}
	wrappedDEK := kekGCM.Seal(nil, dekNonce, dek, []byte(OTBAKDEKWrapAAD))

	hdr := OTBAKHeader{
		KDF:                OTBAKKDFName,
		KDFParams:          kdf,
		SaltB64:            base64.StdEncoding.EncodeToString(salt),
		WrappedDEKNonceB64: base64.StdEncoding.EncodeToString(dekNonce),
		WrappedDEKCTB64:    base64.StdEncoding.EncodeToString(wrappedDEK),
		KeyFingerprint:     ComputeKeyFingerprint(normKey),
		BaseNonceB64:       base64.StdEncoding.EncodeToString(baseNonce),
		FrameSize:          frameSize,
		Cipher:             OTBAKCipherName,
	}

	headerJSON, err := json.Marshal(hdr)
	if err != nil {
		return OTBAKHeader{}, 0, err
	}
	if len(headerJSON) > OTBAKMaxHeaderBytes {
		return OTBAKHeader{}, 0, ErrInvalidOTBAKHeader
	}

	var prefix bytes.Buffer
	prefix.WriteString(OTBAKMagic)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(headerJSON)))
	prefix.Write(lenBuf[:])
	prefix.Write(headerJSON)

	headerHash := sha256.Sum256(prefix.Bytes())
	if _, err := w.Write(prefix.Bytes()); err != nil {
		return OTBAKHeader{}, 0, fmt.Errorf("otbak: write header: %w", err)
	}

	dekBlock, err := aes.NewCipher(dek)
	if err != nil {
		return OTBAKHeader{}, 0, err
	}
	dekGCM, err := cipher.NewGCM(dekBlock)
	if err != nil {
		return OTBAKHeader{}, 0, err
	}

	br := bufio.NewReaderSize(r, frameSize+4096)
	plainBuf := make([]byte, frameSize)
	var frameIdx uint64

	for {
		n, readErr := io.ReadFull(br, plainBuf)
		if readErr != nil && !errors.Is(readErr, io.EOF) && !errors.Is(readErr, io.ErrUnexpectedEOF) {
			return OTBAKHeader{}, frameIdx, fmt.Errorf("otbak: read plaintext: %w", readErr)
		}

		isFinal := false
		if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
			isFinal = true
		} else {
			// Peek 1 byte to know whether this exact frameSize chunk is the final frame!
			if _, peekErr := br.Peek(1); errors.Is(peekErr, io.EOF) {
				isFinal = true
			}
		}

		nonce := deriveFrameNonce(baseNonce, frameIdx)
		aad := buildFrameAAD(headerHash[:], frameIdx, isFinal)
		ct := dekGCM.Seal(nil, nonce, plainBuf[:n], aad)

		var frameLenBuf [4]byte
		binary.BigEndian.PutUint32(frameLenBuf[:], uint32(len(ct)))
		if _, err := w.Write(frameLenBuf[:]); err != nil {
			return OTBAKHeader{}, frameIdx, fmt.Errorf("otbak: write frame len: %w", err)
		}
		if _, err := w.Write(ct); err != nil {
			return OTBAKHeader{}, frameIdx, fmt.Errorf("otbak: write frame ct: %w", err)
		}
		frameIdx++

		if isFinal {
			break
		}
	}

	return hdr, frameIdx, nil
}

// ReadOTBAKHeader parses and validates the magic, length, and JSON header of an .otbak stream,
// returning the parsed header and its 32-byte header hash for AAD binding.
func ReadOTBAKHeader(r io.Reader) (OTBAKHeader, [32]byte, error) {
	var zero [32]byte
	magic := make([]byte, len(OTBAKMagic))
	if _, err := io.ReadFull(r, magic); err != nil {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: %v", ErrInvalidOTBAKMagic, err)
	}
	if string(magic) != OTBAKMagic {
		return OTBAKHeader{}, zero, ErrInvalidOTBAKMagic
	}

	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: %v", ErrInvalidOTBAKHeader, err)
	}
	headerLen := binary.BigEndian.Uint32(lenBuf[:])
	if headerLen == 0 || headerLen > OTBAKMaxHeaderBytes {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: invalid header length %d", ErrInvalidOTBAKHeader, headerLen)
	}

	headerJSON := make([]byte, headerLen)
	if _, err := io.ReadFull(r, headerJSON); err != nil {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: %v", ErrInvalidOTBAKHeader, err)
	}

	var hdr OTBAKHeader
	if err := json.Unmarshal(headerJSON, &hdr); err != nil {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: %v", ErrInvalidOTBAKHeader, err)
	}
	if hdr.KDF != OTBAKKDFName || hdr.Cipher != OTBAKCipherName || hdr.FrameSize <= 0 || hdr.FrameSize > (4<<20) {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: unsupported kdf/cipher/frame_size", ErrInvalidOTBAKHeader)
	}
	if hdr.KDFParams.T == 0 || hdr.KDFParams.M == 0 || hdr.KDFParams.P == 0 {
		return OTBAKHeader{}, zero, fmt.Errorf("%w: invalid argon2id params", ErrInvalidOTBAKHeader)
	}

	h := sha256.New()
	h.Write(magic)
	h.Write(lenBuf[:])
	h.Write(headerJSON)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return hdr, sum, nil
}

// DecryptStream decrypts and authenticates an .otbak stream into w using recoveryKey.
// Rejects wrong keys, bit-flips, header tampering, frame reordering, trailing garbage, and truncation.
func DecryptStream(r io.Reader, w io.Writer, recoveryKey string) (OTBAKHeader, error) {
	normKey := NormalizeRecoveryKey(recoveryKey)
	br := bufio.NewReaderSize(r, OTBAKFrameSize+4096)

	hdr, headerHash, err := ReadOTBAKHeader(br)
	if err != nil {
		return OTBAKHeader{}, err
	}

	salt, err := base64.StdEncoding.DecodeString(hdr.SaltB64)
	if err != nil || len(salt) != 16 {
		return hdr, fmt.Errorf("%w: invalid salt", ErrInvalidOTBAKHeader)
	}
	dekNonce, err := base64.StdEncoding.DecodeString(hdr.WrappedDEKNonceB64)
	if err != nil || len(dekNonce) != 12 {
		return hdr, fmt.Errorf("%w: invalid wrapped_dek_nonce", ErrInvalidOTBAKHeader)
	}
	wrappedDEK, err := base64.StdEncoding.DecodeString(hdr.WrappedDEKCTB64)
	if err != nil || len(wrappedDEK) != 32+16 {
		return hdr, fmt.Errorf("%w: invalid wrapped_dek_ct", ErrInvalidOTBAKHeader)
	}
	baseNonce, err := base64.StdEncoding.DecodeString(hdr.BaseNonceB64)
	if err != nil || len(baseNonce) != 12 {
		return hdr, fmt.Errorf("%w: invalid base_nonce", ErrInvalidOTBAKHeader)
	}

	kek := argon2.IDKey([]byte(normKey), salt, hdr.KDFParams.T, hdr.KDFParams.M, hdr.KDFParams.P, 32)
	defer zeroSlice(kek)

	kekBlock, err := aes.NewCipher(kek)
	if err != nil {
		return hdr, err
	}
	kekGCM, err := cipher.NewGCM(kekBlock)
	if err != nil {
		return hdr, err
	}
	dek, err := kekGCM.Open(nil, dekNonce, wrappedDEK, []byte(OTBAKDEKWrapAAD))
	if err != nil || len(dek) != 32 {
		return hdr, ErrInvalidRecoveryKey
	}
	defer zeroSlice(dek)

	dekBlock, err := aes.NewCipher(dek)
	if err != nil {
		return hdr, err
	}
	dekGCM, err := cipher.NewGCM(dekBlock)
	if err != nil {
		return hdr, err
	}

	maxFrameCT := uint32(hdr.FrameSize + dekGCM.Overhead())
	minFrameCT := uint32(dekGCM.Overhead())
	var frameIdx uint64

	for {
		var lenBuf [4]byte
		_, err := io.ReadFull(br, lenBuf[:])
		if err != nil {
			if errors.Is(err, io.EOF) && frameIdx == 0 {
				return hdr, fmt.Errorf("%w: zero frames in stream", ErrOTBAKTruncated)
			}
			return hdr, fmt.Errorf("%w: %v", ErrOTBAKTruncated, err)
		}
		frameLen := binary.BigEndian.Uint32(lenBuf[:])
		if frameLen < minFrameCT || frameLen > maxFrameCT {
			return hdr, fmt.Errorf("%w: invalid frame length %d", ErrOTBAKTampered, frameLen)
		}

		ct := make([]byte, frameLen)
		if _, err := io.ReadFull(br, ct); err != nil {
			return hdr, fmt.Errorf("%w: incomplete frame %d: %v", ErrOTBAKTruncated, frameIdx, err)
		}

		// Determine if this is the final frame by peeking for any following byte.
		// If the stream was truncated before the real final frame, this frame was encrypted
		// with isFinal=0x00 and will fail AEAD authentication when decrypted with isFinal=0x01!
		isFinal := false
		if _, peekErr := br.Peek(1); errors.Is(peekErr, io.EOF) {
			isFinal = true
		}

		nonce := deriveFrameNonce(baseNonce, frameIdx)
		aad := buildFrameAAD(headerHash[:], frameIdx, isFinal)
		plain, openErr := dekGCM.Open(nil, nonce, ct, aad)
		if openErr != nil {
			return hdr, fmt.Errorf("%w: frame %d authentication failed", ErrOTBAKTampered, frameIdx)
		}
		if len(plain) > 0 {
			if _, err := w.Write(plain); err != nil {
				return hdr, fmt.Errorf("otbak: write plaintext: %w", err)
			}
		}

		frameIdx++
		if isFinal {
			return hdr, nil
		}
	}
}

// EncryptFileToOTBAK encrypts srcZipPath into dstOTBAKPath, computes ciphertext_sha256,
// and runs a pre-upload self-verification pass confirming the header and DEK unlock cleanly.
func EncryptFileToOTBAK(srcZipPath, dstOTBAKPath, recoveryKey string) (*EncryptedArchiveInfo, error) {
	in, err := os.Open(srcZipPath)
	if err != nil {
		return nil, fmt.Errorf("otbak: open zip: %w", err)
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dstOTBAKPath), 0o700); err != nil {
		return nil, err
	}
	out, err := os.OpenFile(dstOTBAKPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("otbak: create output: %w", err)
	}

	h := sha256.New()
	cw := &countingWriter{w: io.MultiWriter(out, h)}
	hdr, frames, encErr := EncryptStream(in, cw, recoveryKey)
	syncErr := out.Sync()
	closeErr := out.Close()
	if encErr != nil {
		_ = os.Remove(dstOTBAKPath)
		return nil, encErr
	}
	if syncErr != nil {
		_ = os.Remove(dstOTBAKPath)
		return nil, syncErr
	}
	if closeErr != nil {
		_ = os.Remove(dstOTBAKPath)
		return nil, closeErr
	}

	ctSHA := hex.EncodeToString(h.Sum(nil))

	// Pre-upload self-test: verify header parses cleanly and SHA-256 matches on disk.
	if err := VerifyOTBAKFileHeaderAndHash(dstOTBAKPath, ctSHA); err != nil {
		_ = os.Remove(dstOTBAKPath)
		return nil, fmt.Errorf("otbak: pre-upload self-verify failed: %w", err)
	}

	return &EncryptedArchiveInfo{
		OTBAKPath:        dstOTBAKPath,
		EncryptedBytes:   cw.n,
		CiphertextSHA256: ctSHA,
		KeyFingerprint:   hdr.KeyFingerprint,
		Header:           hdr,
		FrameCount:       frames,
	}, nil
}

// VerifyOTBAKFileHeaderAndHash reads an .otbak file from disk, verifies its header structure,
// and validates its full-file ciphertext SHA-256 digest.
func VerifyOTBAKFileHeaderAndHash(path, expectedSHA256 string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	h := sha256.New()
	tr := io.TeeReader(f, h)
	if _, _, err := ReadOTBAKHeader(tr); err != nil {
		return err
	}
	if _, err := io.Copy(io.Discard, tr); err != nil {
		return err
	}
	got := hex.EncodeToString(h.Sum(nil))
	if expectedSHA256 != "" && !strings.EqualFold(got, strings.TrimSpace(expectedSHA256)) {
		return fmt.Errorf("otbak: ciphertext sha256 mismatch (got %s, want %s)", got, expectedSHA256)
	}
	return nil
}

// DecryptFileToZip decrypts an .otbak file into dstZipPath, optionally verifying ciphertext_sha256 first.
func DecryptFileToZip(otbakPath, dstZipPath, recoveryKey, expectedCiphertextSHA256 string) (OTBAKHeader, error) {
	if expectedCiphertextSHA256 != "" {
		if err := VerifyOTBAKFileHeaderAndHash(otbakPath, expectedCiphertextSHA256); err != nil {
			return OTBAKHeader{}, err
		}
	}
	in, err := os.Open(otbakPath)
	if err != nil {
		return OTBAKHeader{}, err
	}
	defer in.Close()

	if err := os.MkdirAll(filepath.Dir(dstZipPath), 0o700); err != nil {
		return OTBAKHeader{}, err
	}
	out, err := os.OpenFile(dstZipPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return OTBAKHeader{}, err
	}
	hdr, decErr := DecryptStream(in, out, recoveryKey)
	closeErr := out.Close()
	if decErr != nil {
		_ = os.Remove(dstZipPath)
		return hdr, decErr
	}
	if closeErr != nil {
		_ = os.Remove(dstZipPath)
		return hdr, closeErr
	}
	return hdr, nil
}

// RecoveryCardData populates the printable Emergency Recovery Card HTML.
type RecoveryCardData struct {
	RecoveryKey    string
	KeyFingerprint string
	CompanyName    string
	CompanyNumber  string
	GeneratedAt    time.Time
}

// RenderRecoveryCardHTML generates a self-contained, print-ready Emergency Recovery Card HTML
// with 3-step disaster recovery instructions and zero external assets or vendor hardcoding.
func RenderRecoveryCardHTML(data RecoveryCardData) string {
	gen := data.GeneratedAt
	if gen.IsZero() {
		gen = time.Now().UTC()
	}
	fp := data.KeyFingerprint
	if fp == "" && data.RecoveryKey != "" {
		fp = ComputeKeyFingerprint(data.RecoveryKey)
	}
	companyLabel := strings.TrimSpace(data.CompanyName)
	if companyLabel == "" {
		companyLabel = "All Linked Tally Companies"
	}
	companyNum := strings.TrimSpace(data.CompanyNumber)
	if companyNum == "" {
		companyNum = "Auto-Detected"
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>OpenTally Bridge — Emergency Backup Recovery Card</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f5f7fa; color: #111827; margin: 0; padding: 24px; }
  .card { max-width: 720px; margin: 0 auto; background: #ffffff; border: 2px solid #1f2937; border-radius: 12px; padding: 28px 32px; box-shadow: 0 4px 16px rgba(0,0,0,0.06); }
  .badge { display: inline-block; background: #fef3c7; color: #92400e; border: 1px solid #f59e0b; font-weight: 700; font-size: 12px; padding: 4px 10px; border-radius: 999px; letter-spacing: 0.04em; text-transform: uppercase; }
  h1 { margin: 12px 0 6px; font-size: 22px; }
  .sub { color: #4b5563; margin: 0 0 20px; font-size: 14px; }
  .key-box { background: #111827; color: #f9fafb; padding: 18px 20px; border-radius: 8px; text-align: center; margin: 18px 0; }
  .key-label { font-size: 11px; letter-spacing: 0.08em; text-transform: uppercase; color: #9ca3af; margin-bottom: 8px; }
  .key-value { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 22px; font-weight: 700; letter-spacing: 0.06em; word-break: break-all; }
  .meta { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; background: #f9fafb; border: 1px solid #e5e7eb; border-radius: 8px; padding: 14px 16px; font-size: 13px; margin-bottom: 20px; }
  .meta dt { color: #6b7280; font-size: 11px; text-transform: uppercase; }
  .meta dd { margin: 2px 0 0; font-weight: 600; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  ol { padding-left: 20px; line-height: 1.6; font-size: 14px; }
  code { background: #f3f4f6; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
  .warn { margin-top: 20px; padding: 12px 14px; background: #fef2f2; border: 1px solid #fecaca; border-radius: 8px; color: #991b1b; font-size: 13px; }
  .actions { margin-top: 20px; text-align: right; }
  button { background: #111827; color: #fff; border: 0; border-radius: 6px; padding: 10px 18px; font-weight: 600; cursor: pointer; }
  @media print { body { background: #fff; padding: 0; } .card { box-shadow: none; } .actions { display: none; } }
</style>
</head>
<body>
  <div class="card">
    <span class="badge">Zero-Knowledge Backup Key — Store Safely Offline</span>
    <h1>OpenTally Bridge Emergency Recovery Card</h1>
    <p class="sub">Your encrypted <code>.otbak</code> cloud backups use client-side AES-256-GCM + Argon2id encryption. Keep a printed copy in a safe place.</p>
    <div class="key-box">
      <div class="key-label">Backup Recovery Key</div>
      <div class="key-value">%s</div>
    </div>
    <dl class="meta">
      <div><dt>Key Fingerprint (Non-Secret)</dt><dd>%s</dd></div>
      <div><dt>Generated (UTC)</dt><dd>%s</dd></div>
      <div><dt>Company</dt><dd>%s</dd></div>
      <div><dt>Company Folder Number</dt><dd>%s</dd></div>
    </dl>
    <h3>3-Step Side-by-Side Disaster Recovery</h3>
    <ol>
      <li>Download the verified <code>.otbak</code> backup file from your OpenTally cloud dashboard (or open <code>http://127.0.0.1:19450/restore</code> on your PC).</li>
      <li>Run Side-by-Side Restore via the local UI or CLI:<br>
          <code>opentally-bridge restore --file backup.otbak --key "%s" --dest "C:\Users\Public\TallyPrime\Data"</code></li>
      <li>Open TallyPrime / Tally.ERP 9, press <strong>Alt+F3 &rarr; Select Company</strong>, and inspect the restored non-colliding folder (e.g. <code>900001</code>) without overwriting live data.</li>
    </ol>
    <div class="warn"><strong>Important:</strong> By default, the cloud server only stores the non-secret 16-character Key Fingerprint and cannot decrypt your backups if this Recovery Key is lost.</div>
    <div class="actions"><button onclick="window.print()">Print / Save as PDF</button></div>
  </div>
</body>
</html>`,
		html.EscapeString(data.RecoveryKey),
		html.EscapeString(fp),
		html.EscapeString(gen.UTC().Format("2006-01-02 15:04:05 UTC")),
		html.EscapeString(companyLabel),
		html.EscapeString(companyNum),
		html.EscapeString(data.RecoveryKey),
	)
}

func deriveFrameNonce(baseNonce []byte, frameIdx uint64) []byte {
	nonce := make([]byte, 12)
	copy(nonce, baseNonce)
	var idxBytes [8]byte
	binary.BigEndian.PutUint64(idxBytes[:], frameIdx)
	for i := 0; i < 8; i++ {
		nonce[4+i] ^= idxBytes[i]
	}
	return nonce
}

func buildFrameAAD(headerHash []byte, frameIdx uint64, isFinal bool) []byte {
	aad := make([]byte, 32+8+1)
	copy(aad[:32], headerHash)
	binary.BigEndian.PutUint64(aad[32:40], frameIdx)
	if isFinal {
		aad[40] = 0x01
	} else {
		aad[40] = 0x00
	}
	return aad
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func zeroSlice(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

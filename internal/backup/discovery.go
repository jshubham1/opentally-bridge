package backup

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/opentally/opentally-bridge/internal/tally"
	"github.com/opentally/opentally-bridge/internal/tally/envelopes"
	"github.com/opentally/opentally-bridge/internal/tally/parsers"
)

const (
	// MinCoreFileBytes requires Company.{900,1800} and TranMgr.{900,1800} to be strictly > 1024 bytes.
	MinCoreFileBytes int64 = 1024
	// DefaultMaxBackupFiles caps company folder file counts to prevent archiving misconfigured roots.
	DefaultMaxBackupFiles = 500
	// DefaultMaxBackupBytes caps company folder total size at 4 GiB by default.
	DefaultMaxBackupBytes int64 = int64(4) << 30
)

var (
	// ErrFolderNotFound indicates none of the 4 discovery tiers yielded a valid Tally company folder.
	ErrFolderNotFound = errors.New("backup: unable to locate a valid Tally company data folder")
	// ErrFolderInvalid indicates the specified path does not exist or is not a directory.
	ErrFolderInvalid = errors.New("backup: path is not an accessible directory")
	// ErrMissingCoreFiles indicates required Company.{900,1800} or TranMgr.{900,1800} (>1024 B) files are missing.
	ErrMissingCoreFiles = errors.New("backup: folder missing valid Company.900/.1800 and TranMgr.900/.1800 (>1024 bytes)")
	// ErrTooManyFiles indicates the folder exceeds the safe maximum file count (default 500).
	ErrTooManyFiles = errors.New("backup: folder exceeds maximum allowed file count")
	// ErrFolderTooLarge indicates the folder exceeds the configured backup size cap (default 4 GiB).
	ErrFolderTooLarge = errors.New("backup: folder exceeds maximum allowed backup size")
)

// DefaultWindowsDataRoots lists Tier 4 standard Windows Tally data directories.
var DefaultWindowsDataRoots = []string{
	`C:\Users\Public\TallyPrime\Data`,
	`C:\TallyPrime\Data`,
	`C:\Tally.ERP9\Data`,
	`D:\TallyPrime\Data`,
}

// SanityCheckResult reports validated metrics for a candidate Tally company directory.
type SanityCheckResult struct {
	Dir               string `json:"dir"`
	FileCount         int    `json:"file_count"`
	IncludedFileCount int    `json:"included_file_count"`
	ExcludedTempCount int    `json:"excluded_temp_count"`
	TotalBytes        int64  `json:"total_bytes"`
	CompanyFileName   string `json:"company_file_name"`
	CompanyFileBytes  int64  `json:"company_file_bytes"`
	TranMgrFileName   string `json:"tranmgr_file_name"`
	TranMgrFileBytes  int64  `json:"tranmgr_file_bytes"`
}

// DiscoveryInput configures 4-tier Tally company folder auto-discovery.
type DiscoveryInput struct {
	CompanyGUID    string
	CompanyNumber  string
	UserOverride   string
	TallyDirectory string
	TallyClient    *tally.Client
	IniSearchPaths []string
	DefaultRoots   []string
	MaxFiles       int
	MaxBytes       int64
}

// DiscoveryResult reports the winning tier, resolved path, and sanity metrics.
type DiscoveryResult struct {
	Folder        string             `json:"folder"`
	Tier          int                `json:"tier"`
	Source        string             `json:"source"`
	CompanyNumber string             `json:"company_number"`
	Sanity        *SanityCheckResult `json:"sanity"`
}

// IsExcludedTransientFile returns true for active-write temporary/lock files (*.tsf, *.lck)
// that must never be archived into a backup ZIP.
func IsExcludedTransientFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(strings.TrimSpace(name)))
	return ext == ".tsf" || ext == ".lck"
}

// ValidateCompanyFolder enforces the mandatory sanity guard:
//   - Company.900 or Company.1800 strictly > 1024 bytes
//   - TranMgr.900 or TranMgr.1800 strictly > 1024 bytes
//   - file count <= maxFiles (default 500)
//   - total bytes <= maxBytes (default 4 GiB)
func ValidateCompanyFolder(dir string, maxFiles int, maxBytes int64) (*SanityCheckResult, error) {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if cleaned == "" || cleaned == "." {
		return nil, fmt.Errorf("%w: empty path", ErrFolderInvalid)
	}
	info, err := os.Stat(cleaned)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFolderInvalid, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", ErrFolderInvalid, cleaned)
	}
	if maxFiles <= 0 {
		maxFiles = DefaultMaxBackupFiles
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBackupBytes
	}

	res := &SanityCheckResult{Dir: cleaned}
	err = filepath.WalkDir(cleaned, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		res.FileCount++
		if res.FileCount > maxFiles {
			return fmt.Errorf("%w: found > %d files in %s", ErrTooManyFiles, maxFiles, cleaned)
		}
		fi, statErr := d.Info()
		if statErr != nil {
			return statErr
		}
		sz := fi.Size()
		res.TotalBytes += sz
		if res.TotalBytes > maxBytes {
			return fmt.Errorf("%w: %d bytes > limit %d bytes", ErrFolderTooLarge, res.TotalBytes, maxBytes)
		}
		if IsExcludedTransientFile(d.Name()) {
			res.ExcludedTempCount++
		} else {
			res.IncludedFileCount++
		}

		// Core Tally database files sit directly inside the company directory.
		rel, relErr := filepath.Rel(cleaned, path)
		if relErr == nil && !strings.ContainsRune(rel, filepath.Separator) {
			lower := strings.ToLower(d.Name())
			switch lower {
			case "company.900", "company.1800":
				if sz > res.CompanyFileBytes {
					res.CompanyFileName = d.Name()
					res.CompanyFileBytes = sz
				}
			case "tranmgr.900", "tranmgr.1800":
				if sz > res.TranMgrFileBytes {
					res.TranMgrFileName = d.Name()
					res.TranMgrFileBytes = sz
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	if res.CompanyFileBytes <= MinCoreFileBytes || res.TranMgrFileBytes <= MinCoreFileBytes {
		return nil, fmt.Errorf(
			"%w: company=%q(%dB) tranmgr=%q(%dB) in %s",
			ErrMissingCoreFiles,
			res.CompanyFileName, res.CompanyFileBytes,
			res.TranMgrFileName, res.TranMgrFileBytes,
			cleaned,
		)
	}
	return res, nil
}

// DiscoverCompanyFolder resolves a company's Tally data folder using the 4-tier priority chain:
//  1. User-configured explicit override
//  2. Live Tally XML (Company.Directory + $$SysInfo:CurrentPath + CompanyNumber)
//  3. Running tally.exe sibling tally.ini / UserTally.ini Data= entries
//  4. Well-known Windows default Tally data paths
//
// Every candidate MUST pass ValidateCompanyFolder before being accepted.
func DiscoverCompanyFolder(ctx context.Context, in DiscoveryInput) (*DiscoveryResult, error) {
	maxFiles := in.MaxFiles
	if maxFiles <= 0 {
		maxFiles = DefaultMaxBackupFiles
	}
	maxBytes := in.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBackupBytes
	}

	companyNumber := strings.TrimSpace(in.CompanyNumber)

	// Tier 1: Explicit user override (highest priority). If explicitly configured, validate strictly
	// so a misconfigured override never silently backs up a different company folder.
	if override := strings.TrimSpace(in.UserOverride); override != "" {
		if sanity, err := ValidateCompanyFolder(override, maxFiles, maxBytes); err == nil {
			return &DiscoveryResult{
				Folder:        sanity.Dir,
				Tier:          1,
				Source:        "user_override",
				CompanyNumber: resolveCompanyNumber(companyNumber, sanity.Dir),
				Sanity:        sanity,
			}, nil
		} else if companyNumber != "" {
			joined := filepath.Join(override, companyNumber)
			if sanity2, err2 := ValidateCompanyFolder(joined, maxFiles, maxBytes); err2 == nil {
				return &DiscoveryResult{
					Folder:        sanity2.Dir,
					Tier:          1,
					Source:        "user_override",
					CompanyNumber: companyNumber,
					Sanity:        sanity2,
				}, nil
			}
			return nil, fmt.Errorf("backup: tier 1 override %q invalid: %w", override, err)
		} else {
			return nil, fmt.Errorf("backup: tier 1 override %q invalid: %w", override, err)
		}
	}

	// Tier 2: Live Tally XML (Company.Directory + $$SysInfo:CurrentPath + CompanyNumber).
	var tier2Dirs []struct {
		path   string
		source string
	}
	if dir := strings.TrimSpace(in.TallyDirectory); dir != "" {
		tier2Dirs = append(tier2Dirs, struct{ path, source string }{dir, "tally_company_directory"})
		if companyNumber != "" {
			tier2Dirs = append(tier2Dirs, struct{ path, source string }{filepath.Join(dir, companyNumber), "tally_company_directory"})
		}
	}

	var sysAppPath string
	if in.TallyClient != nil {
		if rawCompanies, err := in.TallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.CompanyDiscovery()); err == nil {
			if companies, pErr := parsers.ParseCompanies(rawCompanies); pErr == nil {
				for _, co := range companies {
					if matchesCompany(co, in.CompanyGUID, companyNumber) {
						if companyNumber == "" && co.CompanyNumber != "" {
							companyNumber = co.CompanyNumber
						}
						if co.Directory != "" {
							tier2Dirs = append(tier2Dirs, struct{ path, source string }{co.Directory, "tally_company_directory"})
							if companyNumber != "" {
								tier2Dirs = append(tier2Dirs, struct{ path, source string }{filepath.Join(co.Directory, companyNumber), "tally_company_directory"})
							}
						}
						break
					}
				}
			}
		}

		if rawPaths, err := in.TallyClient.SendXML(ctx, tally.PriorityLightRead, tally.RetryProbe, 0, envelopes.SysPaths()); err == nil {
			if sp, pErr := parsers.ParseSysPaths(rawPaths); pErr == nil {
				sysAppPath = sp.AppPath
				if sp.DataPath != "" {
					if companyNumber != "" {
						tier2Dirs = append(tier2Dirs, struct{ path, source string }{filepath.Join(sp.DataPath, companyNumber), "tally_sysinfo_currentpath"})
					}
					tier2Dirs = append(tier2Dirs, struct{ path, source string }{sp.DataPath, "tally_sysinfo_currentpath"})
				}
			}
		}
	}

	for _, cand := range tier2Dirs {
		if sanity, err := ValidateCompanyFolder(cand.path, maxFiles, maxBytes); err == nil {
			return &DiscoveryResult{
				Folder:        sanity.Dir,
				Tier:          2,
				Source:        cand.source,
				CompanyNumber: resolveCompanyNumber(companyNumber, sanity.Dir),
				Sanity:        sanity,
			}, nil
		}
	}

	// Tier 3: tally.ini / UserTally.ini Data= parser.
	iniPaths := append([]string(nil), in.IniSearchPaths...)
	if sysAppPath != "" {
		iniPaths = append(iniPaths,
			filepath.Join(sysAppPath, "UserTally.ini"),
			filepath.Join(sysAppPath, "tally.ini"),
		)
	}
	iniPaths = append(iniPaths, findRunningTallyIniPaths()...)

	seenIni := make(map[string]struct{}, len(iniPaths))
	for _, iniPath := range iniPaths {
		cleanIni := filepath.Clean(strings.TrimSpace(iniPath))
		if cleanIni == "" || cleanIni == "." {
			continue
		}
		if _, dup := seenIni[strings.ToLower(cleanIni)]; dup {
			continue
		}
		seenIni[strings.ToLower(cleanIni)] = struct{}{}

		dataRoots, err := ParseTallyIniDataPaths(cleanIni)
		if err != nil {
			continue
		}
		for _, root := range dataRoots {
			candidates := []string{root}
			if companyNumber != "" {
				candidates = []string{filepath.Join(root, companyNumber), root}
			}
			for _, cand := range candidates {
				if sanity, err := ValidateCompanyFolder(cand, maxFiles, maxBytes); err == nil {
					return &DiscoveryResult{
						Folder:        sanity.Dir,
						Tier:          3,
						Source:        "tally_ini",
						CompanyNumber: resolveCompanyNumber(companyNumber, sanity.Dir),
						Sanity:        sanity,
					}, nil
				}
			}
		}
	}

	// Tier 4: Well-known Windows default Tally data paths.
	roots := in.DefaultRoots
	if len(roots) == 0 {
		roots = DefaultWindowsDataRoots
	}
	for _, root := range roots {
		candidates := []string{root}
		if companyNumber != "" {
			candidates = []string{filepath.Join(root, companyNumber), root}
		}
		for _, cand := range candidates {
			if sanity, err := ValidateCompanyFolder(cand, maxFiles, maxBytes); err == nil {
				return &DiscoveryResult{
					Folder:        sanity.Dir,
					Tier:          4,
					Source:        "windows_default",
					CompanyNumber: resolveCompanyNumber(companyNumber, sanity.Dir),
					Sanity:        sanity,
				}, nil
			}
		}
	}

	return nil, fmt.Errorf("%w (company_guid=%q company_number=%q)", ErrFolderNotFound, in.CompanyGUID, companyNumber)
}

// ParseTallyIniDataPaths extracts all Data= directory entries from a tally.ini or UserTally.ini file.
func ParseTallyIniDataPaths(iniPath string) ([]string, error) {
	f, err := os.Open(iniPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var roots []string
	seen := make(map[string]struct{})
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		// Strip UTF-8 BOM if present on first line.
		line = strings.TrimPrefix(line, "\xef\xbb\xbf")
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "[") {
			continue
		}
		eqIdx := strings.IndexByte(line, '=')
		if eqIdx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eqIdx])
		if !strings.EqualFold(key, "Data") {
			continue
		}
		val := strings.TrimSpace(line[eqIdx+1:])
		// Strip trailing inline comments (only when separated by whitespace or semicolon).
		if semiIdx := strings.IndexByte(val, ';'); semiIdx >= 0 {
			val = strings.TrimSpace(val[:semiIdx])
		}
		val = strings.Trim(val, `"'`)
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}
		lower := strings.ToLower(val)
		if _, ok := seen[lower]; ok {
			continue
		}
		seen[lower] = struct{}{}
		roots = append(roots, val)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return roots, nil
}

func matchesCompany(co parsers.CompanyInfo, targetGUID, targetNumber string) bool {
	if targetGUID != "" && strings.EqualFold(strings.TrimSpace(co.GUID), strings.TrimSpace(targetGUID)) {
		return true
	}
	if targetNumber != "" && strings.EqualFold(strings.TrimSpace(co.CompanyNumber), strings.TrimSpace(targetNumber)) {
		return true
	}
	return targetGUID == "" && targetNumber == ""
}

func resolveCompanyNumber(known, folder string) string {
	if strings.TrimSpace(known) != "" {
		return strings.TrimSpace(known)
	}
	base := filepath.Base(filepath.Clean(folder))
	if isDigitsOnly(base) {
		return base
	}
	return "100001"
}

func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

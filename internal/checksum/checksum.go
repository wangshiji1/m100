package checksum

import (
	"bufio"
	"fmt"
	"os"
	"strings"

	"github.com/fohash/fohash/internal/hasher"
)

type VerifyEntry struct {
	Path    string `json:"path"`
	Algo    hasher.Algorithm `json:"algorithm"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
	Status   string `json:"status"`
}

type VerifyResult struct {
	Source   string        `json:"source"`
	Algo     hasher.Algorithm `json:"algorithm"`
	Entries  []VerifyEntry `json:"entries"`
	Total    int           `json:"total"`
	OK       int           `json:"ok"`
	Failed   int           `json:"failed"`
	Missing  int           `json:"missing"`
}

func parseChecksumLine(line string) (hash string, filePath string, ok bool) {
	line = strings.TrimSpace(line)
	if line == "" {
		return "", "", false
	}

	for _, hashLen := range []int{128, 64, 40, 32} {
		if len(line) < hashLen+2 {
			continue
		}
		hash = line[:hashLen]
		sep := line[hashLen : hashLen+2]
		if sep == "  " || sep == " *" {
			filePath = strings.TrimSpace(line[hashLen+2:])
			return hash, filePath, true
		}
	}
	return "", "", false
}

func ParseChecksumFile(path string, algo hasher.Algorithm) ([]VerifyEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []VerifyEntry
	scanner := bufio.NewScanner(f)
	const maxScanTokenSize = 1024 * 1024
	buf := make([]byte, maxScanTokenSize)
	scanner.Buffer(buf, maxScanTokenSize)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.Contains(line, " = ") {
			parts := strings.SplitN(line, " = ", 2)
			if len(parts) == 2 {
				algoName := strings.ToLower(strings.TrimSpace(parts[0]))
				filePart := strings.TrimSpace(parts[1])
				filePart = strings.Trim(filePart, "()")
				if parsed, ok := hasher.ParseAlgorithm(algoName); ok {
					algo = parsed
				}
				entries = append(entries, VerifyEntry{
					Path:     filePart,
					Algo:     algo,
					Expected: "",
				})
				continue
			}
		}

		if hash, filePath, ok := parseChecksumLine(line); ok {
			entries = append(entries, VerifyEntry{
				Path:     filePath,
				Algo:     algo,
				Expected: hash,
			})
		}
	}

	return entries, scanner.Err()
}

func VerifyChecksums(entries []VerifyEntry, baseDir string) *VerifyResult {
	result := &VerifyResult{
		Entries: make([]VerifyEntry, 0, len(entries)),
	}

	for _, entry := range entries {
		fullPath := entry.Path
		if baseDir != "" && !os.IsPathSeparator(entry.Path[0]) {
			fullPath = baseDir + string(os.PathSeparator) + entry.Path
		}

		fh, err := hasher.HashFile(fullPath, entry.Algo)
		result.Total++

		ve := VerifyEntry{
			Path:     entry.Path,
			Algo:     entry.Algo,
			Expected: entry.Expected,
		}

		if err != nil {
			ve.Status = "missing"
			result.Missing++
		} else if fh.Hash == entry.Expected {
			ve.Actual = fh.Hash
			ve.Status = "ok"
			result.OK++
		} else {
			ve.Actual = fh.Hash
			ve.Status = "mismatch"
			result.Failed++
		}

		result.Entries = append(result.Entries, ve)
	}

	return result
}

func VerifyFile(checksumPath, baseDir string, algo hasher.Algorithm) (*VerifyResult, error) {
	entries, err := ParseChecksumFile(checksumPath, algo)
	if err != nil {
		return nil, fmt.Errorf("parse checksum file: %w", err)
	}
	result := VerifyChecksums(entries, baseDir)
	result.Source = checksumPath
	result.Algo = algo
	return result, nil
}

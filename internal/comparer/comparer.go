package comparer

import (
	"path/filepath"
	"sort"

	"github.com/fohash/fohash/internal/hasher"
	"github.com/fohash/fohash/internal/scanner"
)

type DiffStatus string

const (
	StatusMatch    DiffStatus = "match"
	StatusMismatch DiffStatus = "mismatch"
	StatusOnlySrc  DiffStatus = "only_src"
	StatusOnlyDst  DiffStatus = "only_dst"
)

type DiffEntry struct {
	RelPath string    `json:"rel_path"`
	Status  DiffStatus `json:"status"`
	SrcHash string    `json:"src_hash,omitempty"`
	DstHash string    `json:"dst_hash,omitempty"`
	SrcSize int64     `json:"src_size,omitempty"`
	DstSize int64     `json:"dst_size,omitempty"`
}

type DiffResult struct {
	SrcRoot    string      `json:"src_root"`
	DstRoot    string      `json:"dst_root"`
	Algorithm  hasher.Algorithm `json:"algorithm"`
	Entries    []DiffEntry `json:"entries"`
	MatchCount int         `json:"match_count"`
	DiffCount  int         `json:"diff_count"`
	OnlySrc    int         `json:"only_src_count"`
	OnlyDst    int         `json:"only_dst_count"`
	Total      int         `json:"total"`
}

type CompareOption func(*compareConfig)

type compareConfig struct {
	algo       hasher.Algorithm
	workers    int
	ignoreDot  bool
	extFilter  []string
	extExclude []string
	includes   []string
	excludes   []string
	minSize    int64
	maxSize    int64
}

func WithCompareAlgorithm(algo hasher.Algorithm) CompareOption {
	return func(c *compareConfig) { c.algo = algo }
}

func WithCompareWorkers(n int) CompareOption {
	return func(c *compareConfig) { c.workers = n }
}

func WithCompareIgnoreDot(v bool) CompareOption {
	return func(c *compareConfig) { c.ignoreDot = v }
}

func WithCompareExtFilter(exts []string) CompareOption {
	return func(c *compareConfig) { c.extFilter = exts }
}

func WithCompareExtExclude(exts []string) CompareOption {
	return func(c *compareConfig) { c.extExclude = exts }
}

func WithCompareIncludes(patterns []string) CompareOption {
	return func(c *compareConfig) { c.includes = patterns }
}

func WithCompareExcludes(patterns []string) CompareOption {
	return func(c *compareConfig) { c.excludes = patterns }
}

func WithCompareMinSize(n int64) CompareOption {
	return func(c *compareConfig) { c.minSize = n }
}

func WithCompareMaxSize(n int64) CompareOption {
	return func(c *compareConfig) { c.maxSize = n }
}

func CompareDirectories(src, dst string, opts ...CompareOption) (*DiffResult, error) {
	cfg := &compareConfig{
		algo:    hasher.SHA256,
		workers: 8,
	}
	for _, o := range opts {
		o(cfg)
	}

	srcScanOpts := []scanner.ScanOption{
		scanner.WithAlgorithm(cfg.algo),
		scanner.WithWorkers(cfg.workers),
		scanner.WithIgnoreDotFiles(cfg.ignoreDot),
		scanner.WithExtFilter(cfg.extFilter),
		scanner.WithExtExclude(cfg.extExclude),
		scanner.WithIncludes(cfg.includes),
		scanner.WithExcludes(cfg.excludes),
		scanner.WithMinSize(cfg.minSize),
		scanner.WithMaxSize(cfg.maxSize),
	}

	srcResult, err := scanner.ScanDirectory(src, srcScanOpts...)
	if err != nil {
		return nil, err
	}

	dstScanOpts := []scanner.ScanOption{
		scanner.WithAlgorithm(cfg.algo),
		scanner.WithWorkers(cfg.workers),
		scanner.WithIgnoreDotFiles(cfg.ignoreDot),
		scanner.WithExtFilter(cfg.extFilter),
		scanner.WithExtExclude(cfg.extExclude),
		scanner.WithIncludes(cfg.includes),
		scanner.WithExcludes(cfg.excludes),
		scanner.WithMinSize(cfg.minSize),
		scanner.WithMaxSize(cfg.maxSize),
	}

	dstResult, err := scanner.ScanDirectory(dst, dstScanOpts...)
	if err != nil {
		return nil, err
	}

	srcMap := make(map[string]*hasher.FileHash)
	for _, fh := range srcResult.Files {
		if fh.Error == "" {
			rel, _ := filepath.Rel(src, fh.Path)
			rel = filepath.ToSlash(rel)
			srcMap[rel] = fh
		}
	}

	dstMap := make(map[string]*hasher.FileHash)
	for _, fh := range dstResult.Files {
		if fh.Error == "" {
			rel, _ := filepath.Rel(dst, fh.Path)
			rel = filepath.ToSlash(rel)
			dstMap[rel] = fh
		}
	}

	result := &DiffResult{
		SrcRoot:   src,
		DstRoot:   dst,
		Algorithm: cfg.algo,
		Entries:   make([]DiffEntry, 0),
	}

	visited := make(map[string]bool)

	for rel, sfh := range srcMap {
		visited[rel] = true
		entry := DiffEntry{
			RelPath: rel,
			SrcHash: sfh.Hash,
			SrcSize: sfh.Size,
		}

		if dfh, ok := dstMap[rel]; ok {
			entry.DstHash = dfh.Hash
			entry.DstSize = dfh.Size
			if sfh.Hash == dfh.Hash {
				entry.Status = StatusMatch
				result.MatchCount++
			} else {
				entry.Status = StatusMismatch
				result.DiffCount++
			}
		} else {
			entry.Status = StatusOnlySrc
			result.OnlySrc++
		}

		result.Entries = append(result.Entries, entry)
	}

	for rel, dfh := range dstMap {
		if !visited[rel] {
			result.Entries = append(result.Entries, DiffEntry{
				RelPath: rel,
				Status:  StatusOnlyDst,
				DstHash: dfh.Hash,
				DstSize: dfh.Size,
			})
			result.OnlyDst++
		}
	}

	sort.Slice(result.Entries, func(i, j int) bool {
		if result.Entries[i].Status != result.Entries[j].Status {
			return result.Entries[i].Status < result.Entries[j].Status
		}
		return result.Entries[i].RelPath < result.Entries[j].RelPath
	})

	result.Total = len(result.Entries)
	return result, nil
}

func HasDifferences(r *DiffResult) bool {
	return r.DiffCount > 0 || r.OnlySrc > 0 || r.OnlyDst > 0
}

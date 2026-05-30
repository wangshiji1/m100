package rules

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

type FilterMatch int

const (
	MatchKeep FilterMatch = iota
	MatchSkip
	MatchInclude
	MatchExclude
)

type FilterEngine struct {
	filter FileFilter
}

func NewFilterEngine(f FileFilter) *FilterEngine {
	return &FilterEngine{filter: f}
}

func (e *FilterEngine) Match(path string, info os.FileInfo) FilterMatch {
	if e.filter.IgnoreDotFiles {
		base := filepath.Base(path)
		if strings.HasPrefix(base, ".") {
			return MatchSkip
		}
	}

	if len(e.filter.IncludePattern) > 0 {
		matched := false
		for _, pattern := range e.filter.IncludePattern {
			if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
				matched = true
				break
			}
		}
		if !matched {
			return MatchSkip
		}
	}

	for _, pattern := range e.filter.ExcludePattern {
		if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
			return MatchSkip
		}
	}

	ext := strings.ToLower(filepath.Ext(path))

	if len(e.filter.IncludeExts) > 0 {
		found := false
		for _, e2 := range e.filter.IncludeExts {
			if ext == strings.ToLower(e2) {
				found = true
				break
			}
		}
		if !found {
			return MatchSkip
		}
	}

	for _, e2 := range e.filter.ExcludeExts {
		if ext == strings.ToLower(e2) {
			return MatchSkip
		}
	}

	if info != nil {
		if e.filter.MinSize > 0 && info.Size() < e.filter.MinSize {
			return MatchSkip
		}
		if e.filter.MaxSize > 0 && info.Size() > e.filter.MaxSize {
			return MatchSkip
		}

		if e.filter.ModifiedAfter != "" {
			if t, err := time.Parse(time.RFC3339, e.filter.ModifiedAfter); err == nil {
				if info.ModTime().Before(t) {
					return MatchSkip
				}
			}
		}
		if e.filter.ModifiedBefore != "" {
			if t, err := time.Parse(time.RFC3339, e.filter.ModifiedBefore); err == nil {
				if info.ModTime().After(t) {
					return MatchSkip
				}
			}
		}
	}

	return MatchKeep
}

func (e *FilterEngine) HasFilters() bool {
	f := e.filter
	return len(f.IncludeExts) > 0 ||
		len(f.ExcludeExts) > 0 ||
		f.MinSize > 0 ||
		f.MaxSize > 0 ||
		f.ModifiedAfter != "" ||
		f.ModifiedBefore != "" ||
		len(f.IncludePattern) > 0 ||
		len(f.ExcludePattern) > 0 ||
		f.IgnoreDotFiles
}

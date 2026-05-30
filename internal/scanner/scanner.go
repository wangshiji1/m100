package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fohash/fohash/internal/hasher"
)

type ScanResult struct {
	Root    string             `json:"root"`
	Algo    hasher.Algorithm   `json:"algorithm"`
	Files   []*hasher.FileHash `json:"files,omitempty"`
	Total   int                `json:"total"`
	Failed  int                `json:"failed"`
	Skipped int                `json:"skipped,omitempty"`
}

type ScanOption func(*scanConfig)

type FileHandler func(fh *hasher.FileHash) error

type scanConfig struct {
	algo           hasher.Algorithm
	workers        int
	ignoreDot      bool
	extFilter      []string
	extExclude     []string
	excludes       []string
	includes       []string
	minSize        int64
	maxSize        int64
	modifiedAfter  time.Time
	modifiedBefore time.Time
	buffer         int
	handler        FileHandler
	ctx            context.Context
}

func WithAlgorithm(algo hasher.Algorithm) ScanOption {
	return func(c *scanConfig) { c.algo = algo }
}

func WithWorkers(n int) ScanOption {
	return func(c *scanConfig) { c.workers = n }
}

func WithIgnoreDotFiles(v bool) ScanOption {
	return func(c *scanConfig) { c.ignoreDot = v }
}

func WithExtFilter(exts []string) ScanOption {
	return func(c *scanConfig) { c.extFilter = exts }
}

func WithExtExclude(exts []string) ScanOption {
	return func(c *scanConfig) { c.extExclude = exts }
}

func WithExcludes(patterns []string) ScanOption {
	return func(c *scanConfig) { c.excludes = patterns }
}

func WithIncludes(patterns []string) ScanOption {
	return func(c *scanConfig) { c.includes = patterns }
}

func WithMinSize(n int64) ScanOption {
	return func(c *scanConfig) { c.minSize = n }
}

func WithMaxSize(n int64) ScanOption {
	return func(c *scanConfig) { c.maxSize = n }
}

func WithModifiedAfter(t time.Time) ScanOption {
	return func(c *scanConfig) { c.modifiedAfter = t }
}

func WithModifiedBefore(t time.Time) ScanOption {
	return func(c *scanConfig) { c.modifiedBefore = t }
}

func WithBufferSize(n int) ScanOption {
	return func(c *scanConfig) { c.buffer = n }
}

func WithFileHandler(h FileHandler) ScanOption {
	return func(c *scanConfig) { c.handler = h }
}

func WithContext(ctx context.Context) ScanOption {
	return func(c *scanConfig) { c.ctx = ctx }
}

func ScanDirectory(root string, opts ...ScanOption) (*ScanResult, error) {
	cfg := &scanConfig{
		algo:    hasher.SHA256,
		workers: 8,
		buffer:  1024,
		ctx:     context.Background(),
	}
	for _, o := range opts {
		o(cfg)
	}

	result := &ScanResult{
		Root: root,
		Algo: cfg.algo,
	}
	if cfg.handler == nil {
		result.Files = make([]*hasher.FileHash, 0, 1024)
	}

	var total, failed, skipped int64
	paths := make(chan string, cfg.buffer)
	var mu sync.Mutex
	var wg sync.WaitGroup
	var firstErr error
	var errOnce sync.Once

	setErr := func(err error) {
		errOnce.Do(func() { firstErr = err })
	}

	for i := 0; i < cfg.workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-cfg.ctx.Done():
					return
				case p, ok := <-paths:
					if !ok {
						return
					}
					fh, err := hasher.HashFile(p, cfg.algo)
					if err != nil && fh.Error == "" {
						fh.Error = err.Error()
					}

					atomic.AddInt64(&total, 1)
					if fh.Error != "" {
						atomic.AddInt64(&failed, 1)
					}

					if cfg.handler != nil {
						if err := cfg.handler(fh); err != nil {
							setErr(err)
						}
					} else {
						mu.Lock()
						result.Files = append(result.Files, fh)
						mu.Unlock()
					}
				}
			}
		}()
	}

	walkErr := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			return nil
		}

		if cfg.ignoreDot {
			rel, _ := filepath.Rel(root, path)
			parts := strings.Split(rel, string(filepath.Separator))
			for _, part := range parts {
				if strings.HasPrefix(part, ".") {
					atomic.AddInt64(&skipped, 1)
					return nil
				}
			}
		}

		if len(cfg.includes) > 0 {
			matched := false
			for _, pattern := range cfg.includes {
				if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
					matched = true
					break
				}
			}
			if !matched {
				atomic.AddInt64(&skipped, 1)
				return nil
			}
		}

		for _, pattern := range cfg.excludes {
			if ok, _ := filepath.Match(pattern, filepath.Base(path)); ok {
				atomic.AddInt64(&skipped, 1)
				return nil
			}
		}

		ext := strings.ToLower(filepath.Ext(path))

		if len(cfg.extFilter) > 0 {
			found := false
			for _, e := range cfg.extFilter {
				if ext == strings.ToLower(e) {
					found = true
					break
				}
			}
			if !found {
				atomic.AddInt64(&skipped, 1)
				return nil
			}
		}

		for _, e := range cfg.extExclude {
			if ext == strings.ToLower(e) {
				atomic.AddInt64(&skipped, 1)
				return nil
			}
		}

		if cfg.minSize > 0 && info.Size() < cfg.minSize {
			atomic.AddInt64(&skipped, 1)
			return nil
		}
		if cfg.maxSize > 0 && info.Size() > cfg.maxSize {
			atomic.AddInt64(&skipped, 1)
			return nil
		}
		if !cfg.modifiedAfter.IsZero() && info.ModTime().Before(cfg.modifiedAfter) {
			atomic.AddInt64(&skipped, 1)
			return nil
		}
		if !cfg.modifiedBefore.IsZero() && info.ModTime().After(cfg.modifiedBefore) {
			atomic.AddInt64(&skipped, 1)
			return nil
		}

		select {
		case <-cfg.ctx.Done():
			return filepath.SkipAll
		case paths <- path:
		}
		return nil
	})

	close(paths)
	wg.Wait()

	result.Total = int(total)
	result.Failed = int(failed)
	result.Skipped = int(skipped)

	if walkErr != nil {
		return result, walkErr
	}
	if firstErr != nil {
		return result, firstErr
	}
	return result, nil
}

func BuildHashMap(result *ScanResult) map[string]string {
	m := make(map[string]string, len(result.Files))
	for _, fh := range result.Files {
		if fh.Error == "" {
			rel, _ := filepath.Rel(result.Root, fh.Path)
			rel = filepath.ToSlash(rel)
			m[rel] = fh.Hash
		}
	}
	return m
}

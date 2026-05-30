package watcher

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fohash/fohash/internal/hasher"
	"github.com/fohash/fohash/internal/notifier"
	"github.com/fohash/fohash/internal/rules"
	"github.com/fohash/fohash/internal/scanner"
)

type Baseline struct {
	RuleID    string            `json:"rule_id"`
	Timestamp time.Time         `json:"timestamp"`
	Files     map[string]string `json:"files"`
	Sizes     map[string]int64  `json:"sizes"`
}

type WatchJob struct {
	Rule     *rules.WatchRule
	Interval time.Duration
	LastRun  time.Time
	NextRun  time.Time
	Running  bool
	cancel   context.CancelFunc
}

type Engine struct {
	config      *rules.Config
	baselines   map[string]*Baseline
	notifierMgr *notifier.Manager
	jobs        map[string]*WatchJob
	mu          sync.Mutex
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	running     bool
	baselineDir string
}

func NewEngine(cfg *rules.Config, baselineDir string) *Engine {
	ctx, cancel := context.WithCancel(context.Background())
	return &Engine{
		config:      cfg,
		baselines:   make(map[string]*Baseline),
		notifierMgr: notifier.NewManager(),
		jobs:        make(map[string]*WatchJob),
		ctx:         ctx,
		cancel:      cancel,
		baselineDir: baselineDir,
	}
}

func (e *Engine) NotifierManager() *notifier.Manager {
	return e.notifierMgr
}

func (e *Engine) LoadBaselines() error {
	if e.baselineDir == "" {
		return nil
	}

	files, err := filepath.Glob(filepath.Join(e.baselineDir, "*.json"))
	if err != nil {
		return err
	}

	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		var bl Baseline
		if err := json.Unmarshal(data, &bl); err != nil {
			continue
		}
		e.baselines[bl.RuleID] = &bl
	}
	return nil
}

func (e *Engine) SaveBaseline(ruleID string, bl *Baseline) error {
	if e.baselineDir == "" {
		return nil
	}
	if err := os.MkdirAll(e.baselineDir, 0755); err != nil {
		return err
	}

	data, _ := json.MarshalIndent(bl, "", "  ")
	return os.WriteFile(filepath.Join(e.baselineDir, ruleID+".json"), data, 0644)
}

func parseInterval(s string) (time.Duration, error) {
	if s == "" {
		return 1 * time.Hour, nil
	}
	return time.ParseDuration(s)
}

func (e *Engine) Start() error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if e.running {
		return fmt.Errorf("engine already running")
	}

	for _, nc := range e.config.Notifiers {
		if !nc.Enabled {
			continue
		}
		switch nc.Type {
		case "console":
			e.notifierMgr.Register(notifier.NewConsoleNotifier())
		case "file":
			if path, ok := nc.Config["path"]; ok {
				e.notifierMgr.Register(notifier.NewFileNotifier(path))
			}
		case "webhook":
			if url, ok := nc.Config["url"]; ok {
				wh := notifier.NewWebhookNotifier(url)
				if method, ok := nc.Config["method"]; ok {
					wh.Method = method
				}
				e.notifierMgr.Register(wh)
			}
		}
	}

	for _, rule := range e.config.Rules {
		if !rule.Enabled {
			continue
		}
		if err := e.scheduleJob(rule); err != nil {
			return err
		}
	}

	e.running = true
	return nil
}

func (e *Engine) scheduleJob(rule *rules.WatchRule) error {
	interval, err := parseInterval(rule.Interval)
	if err != nil {
		return fmt.Errorf("rule %s: %w", rule.ID, err)
	}

	job := &WatchJob{
		Rule:     rule,
		Interval: interval,
		LastRun:  time.Time{},
		NextRun:  time.Now().Add(interval),
	}

	ctx, cancel := context.WithCancel(e.ctx)
	job.cancel = cancel

	e.jobs[rule.ID] = job

	e.wg.Add(1)
	go e.runJob(ctx, job)

	return nil
}

func (e *Engine) runJob(ctx context.Context, job *WatchJob) {
	defer e.wg.Done()

	ticker := time.NewTicker(job.Interval)
	defer ticker.Stop()

	e.executeJob(job)

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			e.executeJob(job)
		}
	}
}

func (e *Engine) executeJob(job *WatchJob) {
	job.Running = true
	job.LastRun = time.Now()
	job.NextRun = time.Now().Add(job.Interval)

	defer func() {
		job.Running = false
	}()

	opts := []scanner.ScanOption{
		scanner.WithAlgorithm(job.Rule.Algorithm),
		scanner.WithIgnoreDotFiles(job.Rule.Filter.IgnoreDotFiles),
	}
	if len(job.Rule.Filter.IncludeExts) > 0 {
		opts = append(opts, scanner.WithExtFilter(job.Rule.Filter.IncludeExts))
	}
	if len(job.Rule.Filter.ExcludeExts) > 0 {
		opts = append(opts, scanner.WithExtExclude(job.Rule.Filter.ExcludeExts))
	}
	if len(job.Rule.Filter.ExcludePattern) > 0 {
		opts = append(opts, scanner.WithExcludes(job.Rule.Filter.ExcludePattern))
	}
	if len(job.Rule.Filter.IncludePattern) > 0 {
		opts = append(opts, scanner.WithIncludes(job.Rule.Filter.IncludePattern))
	}
	if job.Rule.Filter.MinSize > 0 {
		opts = append(opts, scanner.WithMinSize(job.Rule.Filter.MinSize))
	}
	if job.Rule.Filter.MaxSize > 0 {
		opts = append(opts, scanner.WithMaxSize(job.Rule.Filter.MaxSize))
	}
	if job.Rule.Filter.ModifiedAfter != "" {
		if t, err := time.Parse(time.RFC3339, job.Rule.Filter.ModifiedAfter); err == nil {
			opts = append(opts, scanner.WithModifiedAfter(t))
		}
	}
	if job.Rule.Filter.ModifiedBefore != "" {
		if t, err := time.Parse(time.RFC3339, job.Rule.Filter.ModifiedBefore); err == nil {
			opts = append(opts, scanner.WithModifiedBefore(t))
		}
	}

	current := make(map[string]string)
	sizes := make(map[string]int64)

	for _, path := range job.Rule.Paths {
		result, err := scanner.ScanDirectory(path, opts...)
		if err != nil {
			continue
		}
		for _, fh := range result.Files {
			if fh.Error == "" {
				rel, _ := filepath.Rel(path, fh.Path)
				rel = filepath.ToSlash(rel)
				current[rel] = fh.Hash
				sizes[rel] = fh.Size
			}
		}
	}

	bl, hasBaseline := e.baselines[job.Rule.ID]
	if !hasBaseline {
		bl = &Baseline{
			RuleID:    job.Rule.ID,
			Timestamp: time.Now(),
			Files:     current,
			Sizes:     sizes,
		}
		e.baselines[job.Rule.ID] = bl
		e.SaveBaseline(job.Rule.ID, bl)
		return
	}

	diffs := e.compareBaseline(bl, current, sizes)
	if len(diffs) > 0 {
		alert := notifier.MakeTamperAlert(job.Rule.ID, job.Rule.Name, diffs)
		if len(job.Rule.Notifiers) > 0 {
			e.notifierMgr.NotifyNames(alert, job.Rule.Notifiers)
		} else {
			e.notifierMgr.NotifyAll(alert)
		}

		bl.Files = current
		bl.Sizes = sizes
		bl.Timestamp = time.Now()
		e.SaveBaseline(job.Rule.ID, bl)
	}
}

func (e *Engine) compareBaseline(old *Baseline, current map[string]string, sizes map[string]int64) []notifier.AlertDiffDetails {
	var diffs []notifier.AlertDiffDetails

	visited := make(map[string]bool)

	for path, newHash := range current {
		visited[path] = true
		oldHash, ok := old.Files[path]
		if !ok {
			diffs = append(diffs, notifier.AlertDiffDetails{
				Path:       path,
				ChangeType: "added",
				NewHash:    newHash,
				NewSize:    sizes[path],
			})
		} else if oldHash != newHash {
			diffs = append(diffs, notifier.AlertDiffDetails{
				Path:       path,
				ChangeType: "modified",
				OldHash:    oldHash,
				NewHash:    newHash,
				OldSize:    old.Sizes[path],
				NewSize:    sizes[path],
			})
		}
	}

	for path := range old.Files {
		if !visited[path] {
			diffs = append(diffs, notifier.AlertDiffDetails{
				Path:       path,
				ChangeType: "removed",
				OldHash:    old.Files[path],
				OldSize:    old.Sizes[path],
			})
		}
	}

	return diffs
}

func (e *Engine) Stop() {
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.running {
		return
	}

	e.cancel()
	e.wg.Wait()
	e.running = false
}

func (e *Engine) GetJob(ruleID string) *WatchJob {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.jobs[ruleID]
}

func (e *Engine) GetJobs() map[string]*WatchJob {
	e.mu.Lock()
	defer e.mu.Unlock()
	jobs := make(map[string]*WatchJob)
	for k, v := range e.jobs {
		jobs[k] = v
	}
	return jobs
}

func (e *Engine) RunOnce(ruleID string) (int, error) {
	rule := e.config.GetRule(ruleID)
	if rule == nil {
		return 0, fmt.Errorf("rule not found: %s", ruleID)
	}

	opts := []scanner.ScanOption{
		scanner.WithAlgorithm(rule.Algorithm),
	}

	current := make(map[string]string)
	sizes := make(map[string]int64)

	for _, path := range rule.Paths {
		result, err := scanner.ScanDirectory(path, opts...)
		if err != nil {
			return 0, err
		}
		for _, fh := range result.Files {
			if fh.Error == "" {
				rel, _ := filepath.Rel(path, fh.Path)
				rel = filepath.ToSlash(rel)
				current[rel] = fh.Hash
				sizes[rel] = fh.Size
			}
		}
	}

	bl, hasBaseline := e.baselines[ruleID]
	if !hasBaseline {
		bl = &Baseline{
			RuleID:    ruleID,
			Timestamp: time.Now(),
			Files:     current,
			Sizes:     sizes,
		}
		e.baselines[ruleID] = bl
		e.SaveBaseline(ruleID, bl)
		return 0, nil
	}

	diffs := e.compareBaseline(bl, current, sizes)

	if len(diffs) > 0 {
		alert := notifier.MakeTamperAlert(ruleID, rule.Name, diffs)
		if len(rule.Notifiers) > 0 {
			e.notifierMgr.NotifyNames(alert, rule.Notifiers)
		} else {
			e.notifierMgr.NotifyAll(alert)
		}

		bl.Files = current
		bl.Sizes = sizes
		bl.Timestamp = time.Now()
		e.SaveBaseline(ruleID, bl)
	}

	return len(diffs), nil
}

func (e *Engine) CaptureBaseline(ruleID string) error {
	rule := e.config.GetRule(ruleID)
	if rule == nil {
		return fmt.Errorf("rule not found: %s", ruleID)
	}

	opts := []scanner.ScanOption{
		scanner.WithAlgorithm(rule.Algorithm),
	}

	current := make(map[string]string)
	sizes := make(map[string]int64)

	for _, path := range rule.Paths {
		result, err := scanner.ScanDirectory(path, opts...)
		if err != nil {
			return err
		}
		for _, fh := range result.Files {
			if fh.Error == "" {
				rel, _ := filepath.Rel(path, fh.Path)
				rel = filepath.ToSlash(rel)
				current[rel] = fh.Hash
				sizes[rel] = fh.Size
			}
		}
	}

	bl := &Baseline{
		RuleID:    ruleID,
		Timestamp: time.Now(),
		Files:     current,
		Sizes:     sizes,
	}
	e.baselines[ruleID] = bl
	return e.SaveBaseline(ruleID, bl)
}

func (e *Engine) GetBaseline(ruleID string) *Baseline {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.baselines[ruleID]
}

type ScanResultWithInfo struct {
	Path      string `json:"path"`
	Algorithm hasher.Algorithm `json:"algorithm"`
	Total     int `json:"total"`
	Failed    int `json:"failed"`
	Skipped   int `json:"skipped"`
}

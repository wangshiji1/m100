package main

import (
	"fmt"
	"os"
	"os/signal"
	"strconv"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/fohash/fohash/internal/checksum"
	"github.com/fohash/fohash/internal/comparer"
	"github.com/fohash/fohash/internal/hasher"
	"github.com/fohash/fohash/internal/notifier"
	"github.com/fohash/fohash/internal/remote"
	"github.com/fohash/fohash/internal/report"
	"github.com/fohash/fohash/internal/rules"
	"github.com/fohash/fohash/internal/scanner"
	"github.com/fohash/fohash/internal/watcher"
)

var (
	version = "1.2.0"
)

func main() {
	rootCmd := &cobra.Command{
		Use:   "fohash",
		Short: "文件哈希计算、完整性校验与批量比对工具",
		Long: `fohash - 跨平台文件哈希校验与比对工具

支持 MD5、SHA1、SHA256、SHA512 算法，可进行：
  • 单文件哈希计算
  • 整目录批量扫描
  • 两目录文件差异比对
  • 远程服务器文件校验
  • 校验和文件验证
  • 结构化报告输出
  • 规则化定时巡检与告警`,
		Version: version,
	}

	rootCmd.AddCommand(hashCmd())
	rootCmd.AddCommand(scanCmd())
	rootCmd.AddCommand(diffCmd())
	rootCmd.AddCommand(verifyCmd())
	rootCmd.AddCommand(remoteHashCmd())
	rootCmd.AddCommand(remoteDiffCmd())
	rootCmd.AddCommand(ruleCmd())
	rootCmd.AddCommand(watchCmd())

	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func hashCmd() *cobra.Command {
	var algo string
	var multi bool
	var output string
	var format string

	cmd := &cobra.Command{
		Use:   "hash <file> [file...]",
		Short: "计算文件哈希值",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ok := hasher.ParseAlgorithm(algo)
			if !ok {
				return fmt.Errorf("unsupported algorithm: %s (supported: md5, sha1, sha256, sha512)", algo)
			}

			outFmt := report.OutputFormat(format)

			if multi {
				algos := hasher.SupportedAlgorithms
				results := make([]*hasher.FileHashMulti, 0, len(args))
				for _, path := range args {
					fh, err := hasher.HashFileMulti(path, algos)
					if err != nil && fh.Error == "" {
						return err
					}
					results = append(results, fh)
				}
				return report.WriteMultiHashReport(results, outFmt, output)
			}

			results := make([]*hasher.FileHash, 0, len(args))
			for _, path := range args {
				fh, err := hasher.HashFile(path, a)
				if err != nil && fh.Error == "" {
					return err
				}
				results = append(results, fh)
			}

			scanResult := &scanner.ScanResult{
				Root:  ".",
				Algo:  a,
				Files: results,
				Total: len(results),
			}
			failed := 0
			for _, fh := range results {
				if fh.Error != "" {
					failed++
				}
			}
			scanResult.Failed = failed

			return report.WriteScanReport(scanResult, outFmt, output)
		},
	}

	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法 (md5, sha1, sha256, sha512)")
	cmd.Flags().BoolVarP(&multi, "multi", "m", false, "同时计算所有算法的哈希")
	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径（默认输出到终端）")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "输出格式 (json, text, table, csv)")

	return cmd
}

func scanCmd() *cobra.Command {
	var algo string
	var output string
	var format string
	var workers int
	var ignoreDot bool
	var extFilter []string
	var extExclude []string
	var includes []string
	var excludes []string
	var checksumFile string
	var checksumFmt string
	var stream bool
	var minSize int64
	var maxSize int64

	cmd := &cobra.Command{
		Use:   "scan <directory>",
		Short: "批量扫描目录计算文件哈希",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ok := hasher.ParseAlgorithm(algo)
			if !ok {
				return fmt.Errorf("unsupported algorithm: %s", algo)
			}

			opts := []scanner.ScanOption{
				scanner.WithAlgorithm(a),
				scanner.WithWorkers(workers),
				scanner.WithIgnoreDotFiles(ignoreDot),
			}
			if len(extFilter) > 0 {
				opts = append(opts, scanner.WithExtFilter(extFilter))
			}
			if len(extExclude) > 0 {
				opts = append(opts, scanner.WithExtExclude(extExclude))
			}
			if len(includes) > 0 {
				opts = append(opts, scanner.WithIncludes(includes))
			}
			if len(excludes) > 0 {
				opts = append(opts, scanner.WithExcludes(excludes))
			}
			if minSize > 0 {
				opts = append(opts, scanner.WithMinSize(minSize))
			}
			if maxSize > 0 {
				opts = append(opts, scanner.WithMaxSize(maxSize))
			}

			streamMode := stream || (checksumFile != "" && output == "")
			if streamMode && checksumFile != "" {
				cf := report.ChecksumFormat(checksumFmt)
				handler, closer, err := report.MakeChecksumHandler(args[0], checksumFile, cf)
				if err != nil {
					return err
				}
				defer closer()
				opts = append(opts, scanner.WithFileHandler(handler))
			}

			result, err := scanner.ScanDirectory(args[0], opts...)
			if err != nil {
				return err
			}

			if checksumFile != "" && !streamMode {
				cf := report.ChecksumFormat(checksumFmt)
				if err := report.WriteChecksumFile(result, cf, checksumFile); err != nil {
					return err
				}
				fmt.Fprintf(os.Stderr, "Checksum file written to: %s\n", checksumFile)
			}

			if !streamMode || output != "" {
				return report.WriteScanReport(result, report.OutputFormat(format), output)
			}

			fmt.Fprintf(os.Stderr, "Scanned: %d files, %d skipped, %d failed\n", result.Total, result.Skipped, result.Failed)
			return nil
		},
	}

	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法")
	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "输出格式 (json, text, table, csv)")
	cmd.Flags().IntVarP(&workers, "workers", "w", 8, "并发工作数")
	cmd.Flags().BoolVarP(&ignoreDot, "ignore-dot", "i", false, "忽略隐藏文件（点号开头）")
	cmd.Flags().StringSliceVar(&extFilter, "ext", nil, "只扫描指定扩展名（逗号分隔）")
	cmd.Flags().StringSliceVar(&extExclude, "exclude-ext", nil, "排除指定扩展名（逗号分隔）")
	cmd.Flags().StringSliceVar(&includes, "include", nil, "只包含文件名模式匹配（如 *.exe）")
	cmd.Flags().StringSliceVar(&excludes, "exclude", nil, "排除文件名模式匹配（如 *.log）")
	cmd.Flags().StringVarP(&checksumFile, "checksum", "c", "", "生成校验和文件路径")
	cmd.Flags().StringVar(&checksumFmt, "checksum-fmt", "gnu", "校验和文件格式 (gnu, bsd)")
	cmd.Flags().BoolVar(&stream, "stream", false, "流式处理模式（低内存，超大目录适用）")
	cmd.Flags().Int64Var(&minSize, "min-size", 0, "最小文件大小（字节）")
	cmd.Flags().Int64Var(&maxSize, "max-size", 0, "最大文件大小（字节）")

	return cmd
}

func diffCmd() *cobra.Command {
	var algo string
	var output string
	var format string
	var workers int
	var ignoreDot bool
	var extFilter []string
	var extExclude []string
	var excludes []string
	var exitOnDiff bool
	var minSize int64
	var maxSize int64

	cmd := &cobra.Command{
		Use:   "diff <src_dir> <dst_dir>",
		Short: "比对两个目录的文件差异",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ok := hasher.ParseAlgorithm(algo)
			if !ok {
				return fmt.Errorf("unsupported algorithm: %s", algo)
			}

			opts := []comparer.CompareOption{
				comparer.WithCompareAlgorithm(a),
				comparer.WithCompareWorkers(workers),
				comparer.WithCompareIgnoreDot(ignoreDot),
			}
			if len(extFilter) > 0 {
				opts = append(opts, comparer.WithCompareExtFilter(extFilter))
			}
			if len(extExclude) > 0 {
				opts = append(opts, comparer.WithCompareExtExclude(extExclude))
			}
			if len(excludes) > 0 {
				opts = append(opts, comparer.WithCompareExcludes(excludes))
			}
			if minSize > 0 {
				opts = append(opts, comparer.WithCompareMinSize(minSize))
			}
			if maxSize > 0 {
				opts = append(opts, comparer.WithCompareMaxSize(maxSize))
			}

			result, err := comparer.CompareDirectories(args[0], args[1], opts...)
			if err != nil {
				return err
			}

			if err := report.WriteDiffReport(result, report.OutputFormat(format), output); err != nil {
				return err
			}

			if exitOnDiff && comparer.HasDifferences(result) {
				os.Exit(1)
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法")
	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "输出格式 (json, text, table, csv)")
	cmd.Flags().IntVarP(&workers, "workers", "w", 8, "并发工作数")
	cmd.Flags().BoolVarP(&ignoreDot, "ignore-dot", "i", false, "忽略隐藏文件")
	cmd.Flags().StringSliceVar(&extFilter, "ext", nil, "只比对指定扩展名")
	cmd.Flags().StringSliceVar(&extExclude, "exclude-ext", nil, "排除指定扩展名")
	cmd.Flags().StringSliceVar(&excludes, "exclude", nil, "排除文件模式")
	cmd.Flags().BoolVar(&exitOnDiff, "exit-on-diff", false, "发现差异时以非零退出码退出（CI/CD 用）")
	cmd.Flags().Int64Var(&minSize, "min-size", 0, "最小文件大小（字节）")
	cmd.Flags().Int64Var(&maxSize, "max-size", 0, "最大文件大小（字节）")

	return cmd
}

func verifyCmd() *cobra.Command {
	var algo string
	var baseDir string

	cmd := &cobra.Command{
		Use:   "verify <checksum_file>",
		Short: "校验校验和文件",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ok := hasher.ParseAlgorithm(algo)
			if !ok {
				return fmt.Errorf("unsupported algorithm: %s", algo)
			}

			result, err := checksum.VerifyFile(args[0], baseDir, a)
			if err != nil {
				return err
			}

			fmt.Fprintf(os.Stderr, "Verify: %s\n", args[0])
			fmt.Fprintf(os.Stderr, "Total: %d  OK: %d  Mismatch: %d  Missing: %d\n",
				result.Total, result.OK, result.Failed, result.Missing)

			for _, e := range result.Entries {
				switch e.Status {
				case "ok":
					fmt.Printf("  OK       %s\n", e.Path)
				case "mismatch":
					fmt.Printf("  MISMATCH %s (expected: %s, got: %s)\n", e.Path, e.Expected, e.Actual)
				case "missing":
					fmt.Printf("  MISSING  %s\n", e.Path)
				}
			}

			if result.Failed > 0 || result.Missing > 0 {
				os.Exit(1)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法")
	cmd.Flags().StringVarP(&baseDir, "base", "b", "", "基准目录（用于解析相对路径）")

	return cmd
}

func remoteHashCmd() *cobra.Command {
	var algo string
	var host string
	var port int
	var user string
	var password string
	var keyPath string
	var timeout int
	var maxRetries int
	var retryDelay int
	var output string
	var format string
	var scan bool

	cmd := &cobra.Command{
		Use:   "remote-hash <path>",
		Short: "计算远程服务器文件哈希（通过 SSH）",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ok := hasher.ParseAlgorithm(algo)
			if !ok {
				return fmt.Errorf("unsupported algorithm: %s", algo)
			}

			sshCfg := &remote.SSHConfig{
				Host:       host,
				Port:       port,
				User:       user,
				Password:   password,
				KeyPath:    keyPath,
				Timeout:    timeout,
				MaxRetries: maxRetries,
				RetryDelay: retryDelay,
			}

			if scan {
				result, err := remote.ScanRemoteDirectory(sshCfg, args[0], a)
				if err != nil {
					return err
				}

				scanResult := &scanner.ScanResult{
					Root:   args[0],
					Algo:   a,
					Total:  result.Total,
					Failed: result.Failed,
				}
				for _, rf := range result.Files {
					scanResult.Files = append(scanResult.Files, &hasher.FileHash{
						Path: rf.Path,
						Algo: rf.Algo,
						Hash: rf.Hash,
						Size: rf.Size,
						Error: rf.Error,
					})
				}
				return report.WriteScanReport(scanResult, report.OutputFormat(format), output)
			}

			result, err := remote.HashRemoteFile(sshCfg, args[0], a)
			if err != nil {
				return err
			}

			fmt.Printf("%s  %s\n", result.Hash, result.Path)
			return nil
		},
	}

	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法")
	cmd.Flags().StringVarP(&host, "host", "H", "", "SSH 主机地址")
	cmd.Flags().IntVarP(&port, "port", "P", 22, "SSH 端口")
	cmd.Flags().StringVarP(&user, "user", "u", "", "SSH 用户名")
	cmd.Flags().StringVarP(&password, "password", "p", "", "SSH 密码")
	cmd.Flags().StringVarP(&keyPath, "key", "k", "", "SSH 私钥路径")
	cmd.Flags().IntVarP(&timeout, "timeout", "t", 30, "连接超时（秒）")
	cmd.Flags().IntVar(&maxRetries, "retries", 3, "最大重试次数")
	cmd.Flags().IntVar(&retryDelay, "retry-delay", 2, "重试延迟初始值（秒，指数退避）")
	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "输出格式")
	cmd.Flags().BoolVarP(&scan, "scan", "s", false, "扫描整个远程目录")

	return cmd
}

func remoteDiffCmd() *cobra.Command {
	var algo string
	var host string
	var port int
	var user string
	var password string
	var keyPath string
	var timeout int
	var maxRetries int
	var retryDelay int
	var output string
	var format string
	var workers int
	var ignoreDot bool
	var extFilter []string
	var excludes []string
	var exitOnDiff bool

	cmd := &cobra.Command{
		Use:   "remote-diff <local_dir> <remote_dir>",
		Short: "比对本地目录与远程服务器目录差异",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			a, ok := hasher.ParseAlgorithm(algo)
			if !ok {
				return fmt.Errorf("unsupported algorithm: %s", algo)
			}

			sshCfg := &remote.SSHConfig{
				Host:       host,
				Port:       port,
				User:       user,
				Password:   password,
				KeyPath:    keyPath,
				Timeout:    timeout,
				MaxRetries: maxRetries,
				RetryDelay: retryDelay,
			}

			localScanOpts := []scanner.ScanOption{
				scanner.WithAlgorithm(a),
				scanner.WithWorkers(workers),
				scanner.WithIgnoreDotFiles(ignoreDot),
			}
			if len(extFilter) > 0 {
				localScanOpts = append(localScanOpts, scanner.WithExtFilter(extFilter))
			}
			if len(excludes) > 0 {
				localScanOpts = append(localScanOpts, scanner.WithExcludes(excludes))
			}

			localResult, err := scanner.ScanDirectory(args[0], localScanOpts...)
			if err != nil {
				return fmt.Errorf("scan local directory: %w", err)
			}

			remoteResult, err := remote.ScanRemoteDirectory(sshCfg, args[1], a)
			if err != nil {
				return fmt.Errorf("scan remote directory: %w", err)
			}

			localMap := scanner.BuildHashMap(localResult)
			remoteMap := make(map[string]string)
			for _, rf := range remoteResult.Files {
				if rf.Error == "" {
					remoteMap[rf.Path] = rf.Hash
				}
			}

			diffResult := &comparer.DiffResult{
				SrcRoot:   args[0],
				DstRoot:   "ssh://" + host + ":" + strconv.Itoa(port) + args[1],
				Algorithm: a,
				Entries:   make([]comparer.DiffEntry, 0),
			}

			visited := make(map[string]bool)
			for rel, lhash := range localMap {
				visited[rel] = true
				entry := comparer.DiffEntry{RelPath: rel, SrcHash: lhash}
				if rhash, ok := remoteMap[rel]; ok {
					entry.DstHash = rhash
					if lhash == rhash {
						entry.Status = comparer.StatusMatch
						diffResult.MatchCount++
					} else {
						entry.Status = comparer.StatusMismatch
						diffResult.DiffCount++
					}
				} else {
					entry.Status = comparer.StatusOnlySrc
					diffResult.OnlySrc++
				}
				diffResult.Entries = append(diffResult.Entries, entry)
			}

			for rel, rhash := range remoteMap {
				if !visited[rel] {
					diffResult.Entries = append(diffResult.Entries, comparer.DiffEntry{
						RelPath: rel,
						Status:  comparer.StatusOnlyDst,
						DstHash: rhash,
					})
					diffResult.OnlyDst++
				}
			}

			diffResult.Total = len(diffResult.Entries)

			if err := report.WriteDiffReport(diffResult, report.OutputFormat(format), output); err != nil {
				return err
			}

			if exitOnDiff && comparer.HasDifferences(diffResult) {
				os.Exit(1)
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法")
	cmd.Flags().StringVarP(&host, "host", "H", "", "SSH 主机地址")
	cmd.Flags().IntVarP(&port, "port", "P", 22, "SSH 端口")
	cmd.Flags().StringVarP(&user, "user", "u", "", "SSH 用户名")
	cmd.Flags().StringVarP(&password, "password", "p", "", "SSH 密码")
	cmd.Flags().StringVarP(&keyPath, "key", "k", "", "SSH 私钥路径")
	cmd.Flags().IntVarP(&timeout, "timeout", "t", 30, "连接超时（秒）")
	cmd.Flags().IntVar(&maxRetries, "retries", 3, "最大重试次数")
	cmd.Flags().IntVar(&retryDelay, "retry-delay", 2, "重试延迟初始值（秒，指数退避）")
	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径")
	cmd.Flags().StringVarP(&format, "format", "f", "text", "输出格式")
	cmd.Flags().IntVarP(&workers, "workers", "w", 8, "并发工作数")
	cmd.Flags().BoolVarP(&ignoreDot, "ignore-dot", "i", false, "忽略隐藏文件")
	cmd.Flags().StringSliceVar(&extFilter, "ext", nil, "只比对指定扩展名")
	cmd.Flags().StringSliceVar(&excludes, "exclude", nil, "排除文件模式")
	cmd.Flags().BoolVar(&exitOnDiff, "exit-on-diff", false, "发现差异时以非零退出码退出")

	return cmd
}

func ruleCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "rule",
		Short: "校验规则管理（导入/导出/列表）",
		Long:  `管理文件校验规则，支持导入导出配置`,
	}

	cmd.AddCommand(ruleInitCmd())
	cmd.AddCommand(ruleListCmd())
	cmd.AddCommand(ruleAddCmd())
	cmd.AddCommand(ruleExportCmd())
	cmd.AddCommand(ruleImportCmd())
	cmd.AddCommand(ruleDeleteCmd())

	return cmd
}

func ruleInitCmd() *cobra.Command {
	var output string
	var yamlFmt bool

	cmd := &cobra.Command{
		Use:   "init",
		Short: "初始化示例规则配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg := rules.NewConfig()
			cfg.Notifiers = []*rules.NotifierConfig{
				{
					Type:    "console",
					Enabled: true,
				},
				{
					Type:    "file",
					Enabled: true,
					Config: map[string]string{"path": "./alerts.log"},
				},
			}

			rule := rules.NewWatchRule(
				"webroot_monitor",
				"网站根目录监控",
				[]string{"/var/www/html"},
			)
			rule.Description = "监控网站根目录文件完整性"
			rule.Interval = "30m"
			rule.Filter = rules.FileFilter{
				IncludeExts:    []string{".html", ".php", ".js", ".css"},
				IgnoreDotFiles: true,
			}
			rule.Notifiers = []string{"console", "file"}
			cfg.AddRule(rule)

			if output == "" {
				if yamlFmt {
					output = "fohash.yaml"
				} else {
					output = "fohash.json"
				}
			}

			return cfg.Save(output)
		},
	}

	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径")
	cmd.Flags().BoolVarP(&yamlFmt, "yaml", "y", false, "使用 YAML 格式")
	return cmd
}

func ruleListCmd() *cobra.Command {
	var configFile string

	cmd := &cobra.Command{
		Use:   "list",
		Short: "列出所有规则",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			fmt.Printf("规则总数: %d\n\n", len(cfg.Rules))
			for _, r := range cfg.Rules {
				status := "✓"
				if !r.Enabled {
					status = "✗"
				}
				fmt.Printf("[%s] %s (%s)\n", status, r.Name, r.ID)
				fmt.Printf("  路径:     %v\n", r.Paths)
				fmt.Printf("  算法:     %s\n", r.Algorithm)
				fmt.Printf("  间隔:     %s\n", r.Interval)
				if len(r.Filter.IncludeExts) > 0 {
					fmt.Printf("  包含类型: %v\n", r.Filter.IncludeExts)
				}
				fmt.Println()
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	return cmd
}

func ruleAddCmd() *cobra.Command {
	var configFile string
	var ruleID string
	var name string
	var paths []string
	var algo string
	var interval string
	var exts []string
	var minSize int64
	var maxSize int64

	cmd := &cobra.Command{
		Use:   "add",
		Short: "添加新规则",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				if os.IsNotExist(err) {
					cfg = rules.NewConfig()
				} else {
					return err
				}
			}

			a, _ := hasher.ParseAlgorithm(algo)
			rule := rules.NewWatchRule(ruleID, name, paths)
			rule.Algorithm = a
			rule.Interval = interval
			rule.Filter.IncludeExts = exts
			rule.Filter.MinSize = minSize
			rule.Filter.MaxSize = maxSize

			if err := rule.Validate(); err != nil {
				return err
			}

			cfg.AddRule(rule)
			if err := cfg.Save(configFile); err != nil {
				return err
			}

			fmt.Printf("规则已添加: %s\n", ruleID)
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	cmd.Flags().StringVar(&ruleID, "id", "", "规则ID (必填)")
	cmd.Flags().StringVarP(&name, "name", "n", "", "规则名称")
	cmd.Flags().StringSliceVarP(&paths, "path", "p", nil, "监控路径 (可多次指定)")
	cmd.Flags().StringVarP(&algo, "algo", "a", "sha256", "哈希算法")
	cmd.Flags().StringVarP(&interval, "interval", "i", "1h", "巡检间隔 (如 30m, 1h, 24h)")
	cmd.Flags().StringSliceVar(&exts, "ext", nil, "包含文件扩展名")
	cmd.Flags().Int64Var(&minSize, "min-size", 0, "最小文件大小 (字节)")
	cmd.Flags().Int64Var(&maxSize, "max-size", 0, "最大文件大小 (字节)")
	cmd.MarkFlagRequired("id")
	cmd.MarkFlagRequired("path")
	return cmd
}

func ruleExportCmd() *cobra.Command {
	var configFile string
	var output string
	var yamlFmt bool

	cmd := &cobra.Command{
		Use:   "export",
		Short: "导出规则配置",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			if output == "" {
				if yamlFmt {
					output = "fohash.yaml"
				} else {
					output = "fohash.json"
				}
			}

			return cfg.Save(output)
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "源配置文件")
	cmd.Flags().StringVarP(&output, "output", "o", "", "输出文件路径")
	cmd.Flags().BoolVarP(&yamlFmt, "yaml", "y", false, "导出为 YAML 格式")
	return cmd
}

func ruleImportCmd() *cobra.Command {
	var targetFile string

	cmd := &cobra.Command{
		Use:   "import <source_file>",
		Short: "导入规则配置",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			srcCfg, err := rules.LoadConfig(args[0])
			if err != nil {
				return err
			}

			dstCfg, err := rules.LoadConfig(targetFile)
			if err != nil && !os.IsNotExist(err) {
				return err
			}
			if dstCfg == nil {
				dstCfg = rules.NewConfig()
			}

			count := 0
			for _, r := range srcCfg.Rules {
				if existing := dstCfg.GetRule(r.ID); existing == nil {
					dstCfg.AddRule(r)
					count++
				}
			}

			if err := dstCfg.Save(targetFile); err != nil {
				return err
			}

			fmt.Printf("已导入 %d 条新规则\n", count)
			return nil
		},
	}

	cmd.Flags().StringVarP(&targetFile, "target", "t", "fohash.json", "目标配置文件")
	return cmd
}

func ruleDeleteCmd() *cobra.Command {
	var configFile string

	cmd := &cobra.Command{
		Use:   "delete <rule_id>",
		Short: "删除指定规则",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			if cfg.RemoveRule(args[0]) {
				cfg.Save(configFile)
				fmt.Printf("规则已删除: %s\n", args[0])
			} else {
				fmt.Printf("规则不存在: %s\n", args[0])
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	return cmd
}

func watchCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "watch",
		Short: "文件巡检与篡改告警",
		Long:  `定时巡检文件完整性，检测到篡改自动告警`,
	}

	cmd.AddCommand(watchStartCmd())
	cmd.AddCommand(watchRunCmd())
	cmd.AddCommand(watchBaselineCmd())
	cmd.AddCommand(watchStatusCmd())

	return cmd
}

func watchStartCmd() *cobra.Command {
	var configFile string
	var baselineDir string

	cmd := &cobra.Command{
		Use:   "start",
		Short: "启动定时巡检服务",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			if baselineDir == "" {
				baselineDir = cfg.Global.BaselineDir
			}
			if baselineDir == "" {
				baselineDir = "./baselines"
			}

			engine := watcher.NewEngine(cfg, baselineDir)
			engine.NotifierManager().Register(notifier.NewConsoleNotifier())

			if err := engine.LoadBaselines(); err != nil {
				return err
			}

			if err := engine.Start(); err != nil {
				return err
			}

			fmt.Println("巡检服务已启动，按 Ctrl+C 停止")
			fmt.Printf("基线目录: %s\n", baselineDir)

			jobs := engine.GetJobs()
			for id, job := range jobs {
				fmt.Printf("  - %s (%s) 间隔: %v\n", job.Rule.Name, id, job.Interval)
			}

			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			<-sigCh

			fmt.Println("\n正在停止...")
			engine.Stop()
			fmt.Println("已停止")
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	cmd.Flags().StringVarP(&baselineDir, "baseline", "b", "", "基线数据存储目录")
	return cmd
}

func watchRunCmd() *cobra.Command {
	var configFile string
	var baselineDir string
	var ruleID string

	cmd := &cobra.Command{
		Use:   "run",
		Short: "执行一次巡检",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			if baselineDir == "" {
				baselineDir = cfg.Global.BaselineDir
			}
			if baselineDir == "" {
				baselineDir = "./baselines"
			}

			engine := watcher.NewEngine(cfg, baselineDir)
			engine.NotifierManager().Register(notifier.NewConsoleNotifier())

			if err := engine.LoadBaselines(); err != nil {
				return err
			}

			targets := make([]string, 0)
			if ruleID != "" {
				targets = append(targets, ruleID)
			} else {
				for _, r := range cfg.Rules {
					if r.Enabled {
						targets = append(targets, r.ID)
					}
				}
			}

			totalDiffs := 0
			for _, id := range targets {
				diffs, err := engine.RunOnce(id)
				if err != nil {
					fmt.Printf("[%s] 错误: %v\n", id, err)
					continue
				}
				rule := cfg.GetRule(id)
				name := id
				if rule != nil {
					name = rule.Name
				}
				if diffs > 0 {
					fmt.Printf("[%s] 检测到 %d 处变更\n", name, diffs)
				} else {
					fmt.Printf("[%s] 无变更\n", name)
				}
				totalDiffs += diffs
			}

			if totalDiffs > 0 {
				os.Exit(1)
			}
			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	cmd.Flags().StringVarP(&baselineDir, "baseline", "b", "", "基线数据存储目录")
	cmd.Flags().StringVarP(&ruleID, "rule", "r", "", "只执行指定规则")
	return cmd
}

func watchBaselineCmd() *cobra.Command {
	var configFile string
	var baselineDir string
	var ruleID string
	var force bool

	cmd := &cobra.Command{
		Use:   "baseline",
		Short: "捕获文件基线",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			if baselineDir == "" {
				baselineDir = cfg.Global.BaselineDir
			}
			if baselineDir == "" {
				baselineDir = "./baselines"
			}

			engine := watcher.NewEngine(cfg, baselineDir)

			targets := make([]string, 0)
			if ruleID != "" {
				targets = append(targets, ruleID)
			} else {
				for _, r := range cfg.Rules {
					if r.Enabled {
						targets = append(targets, r.ID)
					}
				}
			}

			for _, id := range targets {
				bl := engine.GetBaseline(id)
				if bl != nil && !force {
					fmt.Printf("[%s] 基线已存在，使用 --force 覆盖\n", id)
					continue
				}
				if err := engine.CaptureBaseline(id); err != nil {
					fmt.Printf("[%s] 错误: %v\n", id, err)
					continue
				}
				bl = engine.GetBaseline(id)
				fileCount := 0
				if bl != nil {
					fileCount = len(bl.Files)
				}
				fmt.Printf("[%s] 已捕获基线，%d 个文件\n", id, fileCount)
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	cmd.Flags().StringVarP(&baselineDir, "baseline", "b", "", "基线数据存储目录")
	cmd.Flags().StringVarP(&ruleID, "rule", "r", "", "只捕获指定规则")
	cmd.Flags().BoolVarP(&force, "force", "f", false, "强制覆盖已有基线")
	return cmd
}

func watchStatusCmd() *cobra.Command {
	var configFile string
	var baselineDir string

	cmd := &cobra.Command{
		Use:   "status",
		Short: "查看基线状态",
		RunE: func(cmd *cobra.Command, args []string) error {
			cfg, err := rules.LoadConfig(configFile)
			if err != nil {
				return err
			}

			if baselineDir == "" {
				baselineDir = cfg.Global.BaselineDir
			}
			if baselineDir == "" {
				baselineDir = "./baselines"
			}

			engine := watcher.NewEngine(cfg, baselineDir)
			if err := engine.LoadBaselines(); err != nil {
				return err
			}

			fmt.Printf("基线目录: %s\n\n", baselineDir)

			for _, rule := range cfg.Rules {
				bl := engine.GetBaseline(rule.ID)
				if bl == nil {
					fmt.Printf("[%s] %s: 无基线\n", rule.ID, rule.Name)
				} else {
					fmt.Printf("[%s] %s: %d 个文件\n", rule.ID, rule.Name, len(bl.Files))
					fmt.Printf("  捕获时间: %s\n", bl.Timestamp.Format("2006-01-02 15:04:05"))
				}
				fmt.Println()
			}

			return nil
		},
	}

	cmd.Flags().StringVarP(&configFile, "config", "c", "fohash.json", "规则配置文件")
	cmd.Flags().StringVarP(&baselineDir, "baseline", "b", "", "基线数据存储目录")
	return cmd
}

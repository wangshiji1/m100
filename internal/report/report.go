package report

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/fohash/fohash/internal/comparer"
	"github.com/fohash/fohash/internal/hasher"
	"github.com/fohash/fohash/internal/scanner"
)

type OutputFormat string

const (
	FormatJSON OutputFormat = "json"
	FormatText OutputFormat = "text"
	FormatTable OutputFormat = "table"
	FormatCSV  OutputFormat = "csv"
)

type ChecksumFormat string

const (
	ChecksumBSD ChecksumFormat = "bsd"
	ChecksumGNU ChecksumFormat = "gnu"
)

type ChecksumWriter struct {
	root   string
	format ChecksumFormat
	file   *os.File
	writer *bufio.Writer
}

func NewChecksumWriter(root, output string, format ChecksumFormat) (*ChecksumWriter, error) {
	if output == "" || output == "-" {
		return &ChecksumWriter{
			root:   root,
			format: format,
			writer: bufio.NewWriter(os.Stdout),
		}, nil
	}

	dir := filepath.Dir(output)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return nil, err
	}

	f, err := os.Create(output)
	if err != nil {
		return nil, err
	}

	return &ChecksumWriter{
		root:   root,
		format: format,
		file:   f,
		writer: bufio.NewWriter(f),
	}, nil
}

func (w *ChecksumWriter) WriteFileHash(fh *hasher.FileHash) error {
	if fh.Error != "" {
		return nil
	}

	rel, _ := filepath.Rel(w.root, fh.Path)
	rel = filepath.ToSlash(rel)

	var line string
	switch w.format {
	case ChecksumBSD:
		line = fmt.Sprintf("%s (%s) = %s\n", strings.ToUpper(string(fh.Algo)), rel, fh.Hash)
	default:
		line = fmt.Sprintf("%s  %s\n", fh.Hash, rel)
	}

	_, err := w.writer.WriteString(line)
	return err
}

func (w *ChecksumWriter) Close() error {
	if err := w.writer.Flush(); err != nil {
		return err
	}
	if w.file != nil {
		return w.file.Close()
	}
	return nil
}

func MakeChecksumHandler(root, output string, format ChecksumFormat) (scanner.FileHandler, func() error, error) {
	cw, err := NewChecksumWriter(root, output, format)
	if err != nil {
		return nil, nil, err
	}

	handler := func(fh *hasher.FileHash) error {
		return cw.WriteFileHash(fh)
	}

	closer := func() error {
		return cw.Close()
	}

	return handler, closer, nil
}

func WriteScanReport(result *scanner.ScanResult, format OutputFormat, output string) error {
	var data []byte

	switch format {
	case FormatJSON:
		data, _ = json.MarshalIndent(result, "", "  ")
	case FormatTable:
		data = formatScanTable(result)
	case FormatCSV:
		data = formatScanCSV(result)
	default:
		data = formatScanText(result)
	}

	if output == "" || output == "-" {
		fmt.Println(string(data))
		return nil
	}

	dir := filepath.Dir(output)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(output, data, 0644)
}

func WriteDiffReport(result *comparer.DiffResult, format OutputFormat, output string) error {
	var data []byte

	switch format {
	case FormatJSON:
		data, _ = json.MarshalIndent(result, "", "  ")
	case FormatTable:
		data = formatDiffTable(result)
	case FormatCSV:
		data = formatDiffCSV(result)
	default:
		data = formatDiffText(result)
	}

	if output == "" || output == "-" {
		fmt.Println(string(data))
		return nil
	}

	dir := filepath.Dir(output)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(output, data, 0644)
}

func WriteChecksumFile(result *scanner.ScanResult, format ChecksumFormat, output string) error {
	var lines []string

	for _, fh := range result.Files {
		if fh.Error != "" {
			continue
		}
		rel, _ := filepath.Rel(result.Root, fh.Path)
		rel = filepath.ToSlash(rel)

		switch format {
		case ChecksumBSD:
			lines = append(lines, fmt.Sprintf("%s (%s) = %s", strings.ToUpper(string(fh.Algo)), rel, fh.Hash))
		default:
			lines = append(lines, fmt.Sprintf("%s  %s", fh.Hash, rel))
		}
	}

	data := []byte(strings.Join(lines, "\n") + "\n")
	if output == "" || output == "-" {
		fmt.Print(string(data))
		return nil
	}

	dir := filepath.Dir(output)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}
	return os.WriteFile(output, data, 0644)
}

func formatScanTable(result *scanner.ScanResult) []byte {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "PATH\tALGO\tHASH\tSIZE\tERROR\n")
	for _, fh := range result.Files {
		rel, _ := filepath.Rel(result.Root, fh.Path)
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\n", rel, fh.Algo, fh.Hash, fh.Size, fh.Error)
	}
	w.Flush()
	fmt.Fprintf(&b, "\nTotal: %d  Failed: %d\n", result.Total, result.Failed)
	return []byte(b.String())
}

func formatScanCSV(result *scanner.ScanResult) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "path,algorithm,hash,size,error\n")
	for _, fh := range result.Files {
		rel, _ := filepath.Rel(result.Root, fh.Path)
		fmt.Fprintf(&b, "%q,%q,%q,%d,%q\n", rel, fh.Algo, fh.Hash, fh.Size, fh.Error)
	}
	return []byte(b.String())
}

func formatScanText(result *scanner.ScanResult) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "Scan Report: %s\n", result.Root)
	fmt.Fprintf(&b, "Algorithm:   %s\n", result.Algo)
	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 60))
	for _, fh := range result.Files {
		rel, _ := filepath.Rel(result.Root, fh.Path)
		if fh.Error != "" {
			fmt.Fprintf(&b, "  [FAIL] %s: %s\n", rel, fh.Error)
		} else {
			fmt.Fprintf(&b, "  %s  %s\n", fh.Hash, rel)
		}
	}
	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 60))
	fmt.Fprintf(&b, "Total: %d  Failed: %d\n", result.Total, result.Failed)
	return []byte(b.String())
}

func formatDiffTable(result *comparer.DiffResult) []byte {
	var b strings.Builder
	w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "STATUS\tPATH\tSRC_HASH\tDST_HASH\n")
	for _, e := range result.Entries {
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", e.Status, e.RelPath, e.SrcHash, e.DstHash)
	}
	w.Flush()
	fmt.Fprintf(&b, "\nTotal: %d  Match: %d  Diff: %d  OnlySrc: %d  OnlyDst: %d\n",
		result.Total, result.MatchCount, result.DiffCount, result.OnlySrc, result.OnlyDst)
	return []byte(b.String())
}

func formatDiffCSV(result *comparer.DiffResult) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "status,path,src_hash,dst_hash,src_size,dst_size\n")
	for _, e := range result.Entries {
		fmt.Fprintf(&b, "%q,%q,%q,%q,%d,%d\n", e.Status, e.RelPath, e.SrcHash, e.DstHash, e.SrcSize, e.DstSize)
	}
	return []byte(b.String())
}

func formatDiffText(result *comparer.DiffResult) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "Diff Report\n")
	fmt.Fprintf(&b, "  Source: %s\n", result.SrcRoot)
	fmt.Fprintf(&b, "  Target: %s\n", result.DstRoot)
	fmt.Fprintf(&b, "  Algorithm: %s\n", result.Algorithm)
	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 60))

	for _, e := range result.Entries {
		switch e.Status {
		case comparer.StatusMatch:
		case comparer.StatusMismatch:
			fmt.Fprintf(&b, "  [DIFF]  %s\n    src: %s\n    dst: %s\n", e.RelPath, e.SrcHash, e.DstHash)
		case comparer.StatusOnlySrc:
			fmt.Fprintf(&b, "  [SRC]   %s\n", e.RelPath)
		case comparer.StatusOnlyDst:
			fmt.Fprintf(&b, "  [DST]   %s\n", e.RelPath)
		}
	}

	fmt.Fprintf(&b, "%s\n", strings.Repeat("=", 60))
	fmt.Fprintf(&b, "Total: %d  Match: %d  Diff: %d  OnlySrc: %d  OnlyDst: %d\n",
		result.Total, result.MatchCount, result.DiffCount, result.OnlySrc, result.OnlyDst)
	return []byte(b.String())
}

func WriteMultiHashReport(results []*hasher.FileHashMulti, format OutputFormat, output string) error {
	var data []byte

	switch format {
	case FormatJSON:
		data, _ = json.MarshalIndent(results, "", "  ")
	default:
		var b strings.Builder
		for _, r := range results {
			fmt.Fprintf(&b, "File: %s\n", r.Path)
			for _, algo := range hasher.SupportedAlgorithms {
				if h, ok := r.Hashes[algo]; ok {
					fmt.Fprintf(&b, "  %s: %s\n", strings.ToUpper(string(algo)), h)
				}
			}
			fmt.Fprintf(&b, "\n")
		}
		data = []byte(b.String())
	}

	if output == "" || output == "-" {
		fmt.Println(string(data))
		return nil
	}
	return os.WriteFile(output, data, 0644)
}

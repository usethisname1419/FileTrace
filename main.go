package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/klauspost/compress/zstd"
	"github.com/pmezard/go-difflib/difflib"
)

type EventLog struct {
	Timestamp   string `json:"ts"`
	Op          string `json:"op"`
	Path        string `json:"path"`
	AbsPath     string `json:"abs_path"`
	Size        int64  `json:"size"`
	SHA256      string `json:"sha256"`
	WasText     bool   `json:"was_text"`
	BeforeRef   string `json:"before_ref,omitempty"`
	AfterRef    string `json:"after_ref,omitempty"`
	DiffRef     string `json:"diff_ref,omitempty"`
	Error       string `json:"error,omitempty"`
	Host        string `json:"host"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	SessionID   string `json:"session_id"`
	WatchRoot   string `json:"watch_root"`
	RelFromRoot string `json:"rel_from_root"`

	// AI note plumbing (blank spot)
	AIEnabled bool   `json:"ai_enabled"`
	AIMode    string `json:"ai_mode,omitempty"`    // "stub" | "cmd"
	NotesRef  string `json:"notes_ref,omitempty"`  // filename in notes/
	NotesErr  string `json:"notes_error,omitempty"`// non-fatal AI error
}

type FileState struct {
	Hash   string
	Size   int64
	IsText bool
	Bytes  []byte // only kept if needed for text diff or full snapshot
}

type Config struct {
	OutDir          string
	SessionID       string
	Paths           []string
	ExcludeRegex    []*regexp.Regexp
	MaxFileBytes    int64
	StoreFullText   bool
	TextMaxBytes    int64
	Debounce        time.Duration
	IgnoreDotGit    bool
	IgnoreNode      bool

	// AI
	AIEnabled bool
	AICmd     string // optional local engine hook
	AITimeout time.Duration
}

type AIPayload struct {
	SessionID string `json:"session_id"`
	Timestamp string `json:"ts"`
	Op        string `json:"op"`
	AbsPath   string `json:"abs_path"`
	RelPath   string `json:"rel_path"`
	SHA256    string `json:"sha256"`
	WasText   bool   `json:"was_text"`
	Size      int64  `json:"size"`

	// Optional content fields (kept small)
	Before string `json:"before,omitempty"`
	After  string `json:"after,omitempty"`
	Diff   string `json:"diff,omitempty"`
}

func main() {
	var outDir = flag.String("out", "./session-out", "Output directory")
	var sessionID = flag.String("session", "", "Session ID (default: timestamp)")
	var pathsArg = flag.String("paths", "", "Comma-separated list of directories/files to watch (required)")
	var excludeArg = flag.String("exclude", "", "Comma-separated regex patterns to exclude paths")
	var maxFileMB = flag.Int("max-mb", 20, "Max file size to snapshot/diff (MB). Larger files are logged by hash only.")
	var storeFullText = flag.Bool("store-full-text", false, "If true, store full before/after snapshots for text files too")
	var textMaxKB = flag.Int("text-max-kb", 512, "Max bytes of a text file to diff (KB). Beyond this logs hash+size only unless --store-full-text")
	var debounceMS = flag.Int("debounce-ms", 350, "Debounce window for repeated fs events (ms)")
	var ignoreDotGit = flag.Bool("ignore-git", true, "Ignore .git directories")
	var ignoreNode = flag.Bool("ignore-node", true, "Ignore node_modules directories")

	// AI wiring (blank spot)
	var aiEnabled = flag.Bool("ai", false, "Enable AI notes (default stub unless --ai-cmd is set)")
	var aiCmd = flag.String("ai-cmd", "", "Optional: command to run local AI notes engine (reads JSON from stdin, returns markdown/text to stdout)")
	var aiTimeoutSec = flag.Int("ai-timeout-sec", 4, "Timeout for --ai-cmd execution (seconds)")

	flag.Parse()

	if strings.TrimSpace(*pathsArg) == "" {
		fmt.Fprintln(os.Stderr, "Missing -paths. Example: -paths /etc,/opt/lthlite")
		os.Exit(2)
	}

	cfg := Config{
		OutDir:        *outDir,
		SessionID:     *sessionID,
		Paths:         splitCSV(*pathsArg),
		MaxFileBytes:  int64(*maxFileMB) * 1024 * 1024,
		StoreFullText: *storeFullText,
		TextMaxBytes:  int64(*textMaxKB) * 1024,
		Debounce:      time.Duration(*debounceMS) * time.Millisecond,
		IgnoreDotGit:  *ignoreDotGit,
		IgnoreNode:    *ignoreNode,

		AIEnabled: *aiEnabled,
		AICmd:     strings.TrimSpace(*aiCmd),
		AITimeout: time.Duration(*aiTimeoutSec) * time.Second,
	}

	if cfg.SessionID == "" {
		cfg.SessionID = time.Now().UTC().Format("20060102_150405Z")
	}

	if strings.TrimSpace(*excludeArg) != "" {
		for _, pat := range splitCSV(*excludeArg) {
			re, err := regexp.Compile(pat)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Bad exclude regex %q: %v\n", pat, err)
				os.Exit(2)
			}
			cfg.ExcludeRegex = append(cfg.ExcludeRegex, re)
		}
	}

	if err := run(cfg); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func run(cfg Config) error {
	base := filepath.Join(cfg.OutDir, "session_"+cfg.SessionID)
	snapDir := filepath.Join(base, "snapshots")
	diffDir := filepath.Join(base, "diffs")
	notesDir := filepath.Join(base, "notes")

	if err := os.MkdirAll(snapDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(diffDir, 0o755); err != nil {
		return err
	}
	if err := os.MkdirAll(notesDir, 0o755); err != nil {
		return err
	}

	logFilePath := filepath.Join(base, "timeline.jsonl")
	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return err
	}
	defer logFile.Close()
	logW := bufio.NewWriterSize(logFile, 256*1024)
	defer logW.Flush()

	host, _ := os.Hostname()

	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return err
	}
	defer enc.Close()

	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer w.Close()

	// In-memory last-seen state (prototype)
	var mu sync.Mutex
	state := make(map[string]*FileState)

	// Debounce map to coalesce repeated events
	var debMu sync.Mutex
	lastEvent := make(map[string]time.Time)

	// Add watch roots recursively
	for _, p := range cfg.Paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return fmt.Errorf("stat %s: %w", abs, err)
		}

		if info.IsDir() {
			if err := addRecursive(w, abs, cfg); err != nil {
				return err
			}
			// initial baseline scan for text diff “before”
			_ = baselineScan(abs, cfg, func(file string) {
				if st, e := readFileState(file, cfg); e == nil {
					mu.Lock()
					state[file] = st
					mu.Unlock()
				}
			})
		} else {
			if !excluded(abs, cfg) {
				if err := w.Add(abs); err != nil {
					return err
				}
				if st, e := readFileState(abs, cfg); e == nil {
					mu.Lock()
					state[abs] = st
					mu.Unlock()
				}
			}
		}
	}

	fmt.Println("[*] Session:", cfg.SessionID)
	fmt.Println("[*] Output :", base)
	fmt.Println("[*] Logging:", logFilePath)
	fmt.Println("[*] Notes  :", notesDir)
	fmt.Println("[*] AI     :", aiMode(cfg))
	fmt.Println("[*] Watching:")
	for _, p := range cfg.Paths {
		fmt.Println("   -", p)
	}
	fmt.Println("[*] Stop with Ctrl+C")

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-stop:
			fmt.Println("[*] Stopping…")
			return nil

		case ev := <-w.Events:
			abs := ev.Name
			if abs == "" || excluded(abs, cfg) {
				continue
			}

			// If a new directory appears, start watching it.
			if ev.Op&(fsnotify.Create) != 0 {
				if info, e := os.Stat(abs); e == nil && info.IsDir() {
					_ = addRecursive(w, abs, cfg)
					continue
				}
			}

			// Only handle files
			info, e := os.Stat(abs)
			if e != nil || info.IsDir() {
				continue
			}

			// Debounce
			debMu.Lock()
			t0 := lastEvent[abs]
			now := time.Now()
			if now.Sub(t0) < cfg.Debounce {
				lastEvent[abs] = now
				debMu.Unlock()
				continue
			}
			lastEvent[abs] = now
			debMu.Unlock()

			// Slight delay to allow editor writes to settle
			time.Sleep(80 * time.Millisecond)

			after, err := readFileState(abs, cfg)

			var before *FileState
			mu.Lock()
			before = state[abs]
			// update state on success
			if err == nil {
				state[abs] = after
			}
			mu.Unlock()

			root, rel := bestRootRel(abs, cfg.Paths)
			elog := EventLog{
				Timestamp:   time.Now().UTC().Format(time.RFC3339Nano),
				Op:          ev.Op.String(),
				Path:        rel,
				AbsPath:     abs,
				Host:        host,
				OS:          runtime.GOOS,
				Arch:        runtime.GOARCH,
				SessionID:   cfg.SessionID,
				WatchRoot:   root,
				RelFromRoot: rel,

				AIEnabled: cfg.AIEnabled,
				AIMode:    aiMode(cfg),
			}

			if err != nil {
				elog.Error = err.Error()
				writeJSONL(logW, elog)
				continue
			}

			elog.Size = after.Size
			elog.SHA256 = after.Hash
			elog.WasText = after.IsText

			// Large files: hash only by default
			if after.Size > cfg.MaxFileBytes {
				// still allow a stub AI note if enabled (no content)
				maybeWriteNotes(notesDir, cfg, &elog, AIPayload{
					SessionID: cfg.SessionID,
					Timestamp: elog.Timestamp,
					Op:        elog.Op,
					AbsPath:   abs,
					RelPath:   rel,
					SHA256:    elog.SHA256,
					WasText:   elog.WasText,
					Size:      elog.Size,
				})
				writeJSONL(logW, elog)
				continue
			}

			// Binary: snapshot after only (and before if we had it)
			if !after.IsText || before == nil || !before.IsText {
				if before != nil && len(before.Bytes) > 0 {
					ref, _ := writeZstdSnapshot(snapDir, enc, abs, "before", before.Bytes)
					elog.BeforeRef = ref
				}
				ref, _ := writeZstdSnapshot(snapDir, enc, abs, "after", after.Bytes)
				elog.AfterRef = ref

				// AI note plumbing: no content by default for binary; your engine can decide later
				maybeWriteNotes(notesDir, cfg, &elog, AIPayload{
					SessionID: cfg.SessionID,
					Timestamp: elog.Timestamp,
					Op:        elog.Op,
					AbsPath:   abs,
					RelPath:   rel,
					SHA256:    elog.SHA256,
					WasText:   elog.WasText,
					Size:      elog.Size,
				})

				writeJSONL(logW, elog)
				continue
			}

			// Text files
			if after.Size > cfg.TextMaxBytes && !cfg.StoreFullText {
				// Too big for diff; log hash only
				maybeWriteNotes(notesDir, cfg, &elog, AIPayload{
					SessionID: cfg.SessionID,
					Timestamp: elog.Timestamp,
					Op:        elog.Op,
					AbsPath:   abs,
					RelPath:   rel,
					SHA256:    elog.SHA256,
					WasText:   elog.WasText,
					Size:      elog.Size,
				})
				writeJSONL(logW, elog)
				continue
			}

			// Build diff
			var diffText string
			diffPath, derr := writeUnifiedDiff(diffDir, abs, before.Bytes, after.Bytes)
			if derr == nil {
				elog.DiffRef = filepath.Base(diffPath)
				// read diff for AI payload (smallish)
				if b, e := os.ReadFile(diffPath); e == nil {
					diffText = string(b)
				}
			}

			// If requested, store full before/after for text too
			if cfg.StoreFullText {
				refB, _ := writeZstdSnapshot(snapDir, enc, abs, "before", before.Bytes)
				refA, _ := writeZstdSnapshot(snapDir, enc, abs, "after", after.Bytes)
				elog.BeforeRef = refB
				elog.AfterRef = refA
			}

			// AI payload (bounded)
			payload := AIPayload{
				SessionID: cfg.SessionID,
				Timestamp: elog.Timestamp,
				Op:        elog.Op,
				AbsPath:   abs,
				RelPath:   rel,
				SHA256:    elog.SHA256,
				WasText:   true,
				Size:      elog.Size,
				Diff:      trimBytes(diffText, 64*1024), // keep bounded
			}

			// (Optional) if you want to feed before/after snippets later
			// payload.Before = trimBytes(string(before.Bytes), 16*1024)
			// payload.After  = trimBytes(string(after.Bytes), 16*1024)

			maybeWriteNotes(notesDir, cfg, &elog, payload)

			writeJSONL(logW, elog)

		case err := <-w.Errors:
			elog := EventLog{
				Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
				Op:        "watch_error",
				Error:     err.Error(),
				Host:      host,
				OS:        runtime.GOOS,
				Arch:      runtime.GOARCH,
				SessionID: cfg.SessionID,

				AIEnabled: cfg.AIEnabled,
				AIMode:    aiMode(cfg),
			}
			writeJSONL(logW, elog)
		}
	}
}

func aiMode(cfg Config) string {
	if !cfg.AIEnabled {
		return "off"
	}
	if cfg.AICmd != "" {
		return "cmd"
	}
	return "stub"
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func excluded(path string, cfg Config) bool {
	clean := filepath.Clean(path)

	if cfg.IgnoreDotGit && strings.Contains(clean, string(filepath.Separator)+".git"+string(filepath.Separator)) {
		return true
	}
	if cfg.IgnoreNode && strings.Contains(clean, string(filepath.Separator)+"node_modules"+string(filepath.Separator)) {
		return true
	}
	for _, re := range cfg.ExcludeRegex {
		if re.MatchString(clean) {
			return true
		}
	}
	return false
}

func addRecursive(w *fsnotify.Watcher, root string, cfg Config) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if excluded(p, cfg) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			_ = w.Add(p)
		}
		return nil
	})
}

func baselineScan(root string, cfg Config, onFile func(string)) error {
	return filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if excluded(p, cfg) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			onFile(p)
		}
		return nil
	})
}

func readFileState(path string, cfg Config) (*FileState, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	size := info.Size()

	// Read content up to max snapshot size; if bigger, read for hashing only.
	var data []byte
	if size <= cfg.MaxFileBytes {
		data, err = io.ReadAll(f)
		if err != nil {
			return nil, err
		}
	} else {
		// hash streaming (no full read)
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return nil, err
		}
		return &FileState{
			Hash:   hex.EncodeToString(h.Sum(nil)),
			Size:   size,
			IsText: false,
			Bytes:  nil,
		}, nil
	}

	sum := sha256.Sum256(data)
	isText := looksText(data)

	return &FileState{
		Hash:   hex.EncodeToString(sum[:]),
		Size:   size,
		IsText: isText,
		Bytes:  data,
	}, nil
}

func looksText(b []byte) bool {
	if bytes.IndexByte(b, 0x00) >= 0 {
		return false
	}
	var bad int
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 0x20 || c == 0x7f {
			bad++
		}
	}
	if len(b) == 0 {
		return true
	}
	return float64(bad)/float64(len(b)) < 0.02
}

func writeZstdSnapshot(outDir string, enc *zstd.Encoder, path, which string, data []byte) (string, error) {
	sum := sha256.Sum256(data)
	short := hex.EncodeToString(sum[:])[:16]
	base := sanitizeFilename(filepath.Base(path))
	name := fmt.Sprintf("%s.%s.%s.zst", base, which, short)
	full := filepath.Join(outDir, name)

	if _, err := os.Stat(full); err == nil {
		return name, nil
	}

	tmp := full + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o640)
	if err != nil {
		return "", err
	}
	defer f.Close()

	z := enc.EncodeAll(data, nil)
	if _, err := f.Write(z); err != nil {
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, full); err != nil {
		return "", err
	}
	return name, nil
}

func writeUnifiedDiff(diffDir, path string, before, after []byte) (string, error) {
	a := string(before)
	b := string(after)

	ud := difflib.UnifiedDiff{
		A:        difflib.SplitLines(a),
		B:        difflib.SplitLines(b),
		FromFile: "before:" + path,
		ToFile:   "after:" + path,
		Context:  3,
	}
	text, err := difflib.GetUnifiedDiffString(ud)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("empty diff")
	}

	name := fmt.Sprintf("%s.%d.patch", sanitizeFilename(filepath.Base(path)), time.Now().UnixNano())
	full := filepath.Join(diffDir, name)
	return full, os.WriteFile(full, []byte(text), 0o640)
}

func sanitizeFilename(s string) string {
	s = strings.ReplaceAll(s, " ", "_")
	s = strings.ReplaceAll(s, string(filepath.Separator), "_")
	return s
}

func writeJSONL(w *bufio.Writer, v any) {
	b, _ := json.Marshal(v)
	_, _ = w.Write(b)
	_, _ = w.WriteString("\n")
	_ = w.Flush()
}

func bestRootRel(abs string, roots []string) (root string, rel string) {
	abs = filepath.Clean(abs)
	bestLen := -1
	for _, r := range roots {
		ar, err := filepath.Abs(r)
		if err != nil {
			continue
		}
		ar = filepath.Clean(ar)
		if strings.HasPrefix(abs, ar) && len(ar) > bestLen {
			bestLen = len(ar)
			root = ar
		}
	}
	if root == "" {
		return "", abs
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return root, abs
	}
	return root, rel
}

// -------- AI notes plumbing (blank spot) --------

func maybeWriteNotes(notesDir string, cfg Config, elog *EventLog, payload AIPayload) {
	if !cfg.AIEnabled {
		return
	}

	note, mode, err := generateNotes(cfg, payload)
	elog.AIMode = mode
	if err != nil {
		elog.NotesErr = err.Error()
	}

	// Always write a notes file when AI is enabled (even if stub/empty),
	// so your later pipeline can assume it exists.
	name := fmt.Sprintf("%s.%d.md", sanitizeFilename(filepath.Base(payload.AbsPath)), time.Now().UnixNano())
	full := filepath.Join(notesDir, name)

	var buf strings.Builder
	buf.WriteString("# Change Notes\n\n")
	buf.WriteString(fmt.Sprintf("- ts: %s\n", payload.Timestamp))
	buf.WriteString(fmt.Sprintf("- op: %s\n", payload.Op))
	buf.WriteString(fmt.Sprintf("- file: %s\n", payload.RelPath))
	buf.WriteString(fmt.Sprintf("- sha256: %s\n", payload.SHA256))
	buf.WriteString(fmt.Sprintf("- ai_mode: %s\n\n", mode))

	if strings.TrimSpace(note) == "" {
		// blank spot placeholder
		buf.WriteString("> (AI notes placeholder — empty)\n")
	} else {
		buf.WriteString(note)
		if !strings.HasSuffix(note, "\n") {
			buf.WriteString("\n")
		}
	}

	_ = os.WriteFile(full, []byte(buf.String()), 0o640)
	elog.NotesRef = filepath.Base(full)
}

func generateNotes(cfg Config, payload AIPayload) (note string, mode string, err error) {
	if !cfg.AIEnabled {
		return "", "off", nil
	}
	if strings.TrimSpace(cfg.AICmd) == "" {
		// Stub mode: your pipeline is wired, but no heavy engine.
		return "", "stub", nil
	}

	// Command mode: run local engine. Reads JSON payload on stdin.
	mode = "cmd"
	b, _ := json.Marshal(payload)

	parts := splitCommand(cfg.AICmd)
	if len(parts) == 0 {
		return "", mode, fmt.Errorf("ai-cmd empty after parsing")
	}

	cmd := exec.Command(parts[0], parts[1:]...)
	cmd.Stdin = bytes.NewReader(b)

	var out bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &stderr

	// Timeout via goroutine + kill (simple/portable)
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return "", mode, err
	}
	go func() { done <- cmd.Wait() }()

	select {
	case e := <-done:
		if e != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = e.Error()
			}
			return "", mode, fmt.Errorf("ai-cmd failed: %s", msg)
		}
		return strings.TrimSpace(out.String()), mode, nil

	case <-time.After(cfg.AITimeout):
		_ = cmd.Process.Kill()
		return "", mode, fmt.Errorf("ai-cmd timeout after %s", cfg.AITimeout)
	}
}

func splitCommand(s string) []string {
	// Minimal shell-less splitting: supports quoted segments "like this"
	// Good enough for prototype; replace with a proper parser later if needed.
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}

	var out []string
	var cur strings.Builder
	inQ := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"':
			inQ = !inQ
		case ' ':
			if inQ {
				cur.WriteByte(c)
			} else if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteByte(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func trimBytes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n…(truncated)…\n"
}

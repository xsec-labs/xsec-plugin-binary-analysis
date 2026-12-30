// Package journal keeps what the workbench did, per project and assignment, under PLUGIN_DATA.
package journal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"time"
)

// Status of one step.
const (
	StatusQueued      = "queued"
	StatusRunning     = "running"
	StatusDone        = "done"
	StatusFailed      = "failed"
	StatusCancelled   = "cancelled"
	StatusInterrupted = "interrupted"
)

const (
	maxSteps    = 100
	maxProgress = 60
	dirPerm     = 0o700
	filePerm    = 0o600
)

var stepIDPattern = regexp.MustCompile(`^st_[0-9a-f]{16}$`)

// ErrNoStep means the step is not in this assignment's investigation.
var ErrNoStep = errors.New("这个会话里没有这一步")

// Scope selects one investigation.
type Scope struct {
	ProjectID    string
	AssignmentID string
}

// Progress is one phase REA reported.
type Progress struct {
	AtMs    int64  `json:"atMs"`
	Message string `json:"message"`
}

// Row is one line of a result digest.
type Row struct {
	Key   string `json:"k"`
	Value string `json:"v"`
}

// Digest is the part of a result the panel shows.
type Digest struct {
	Headline string   `json:"headline,omitempty"`
	Rows     []Row    `json:"rows,omitempty"`
	Gaps     []string `json:"gaps,omitempty"`
}

// Step is one request from the Agent and what came of it.
type Step struct {
	ID          string          `json:"id"`
	Seq         int             `json:"seq"`
	Actor       string          `json:"actor,omitempty"` // subagent ID; empty for the main Agent
	Purpose     string          `json:"purpose"`
	Tool        string          `json:"tool"`
	Arguments   json.RawMessage `json:"arguments"`
	Target      string          `json:"target,omitempty"`
	Status      string          `json:"status"`
	RequestedAt time.Time       `json:"requestedAt"`
	StartedAt   time.Time       `json:"startedAt"`
	DurationMs  int64           `json:"durationMs,omitempty"`
	Progress    []Progress      `json:"progress,omitempty"`
	EvidenceID  string          `json:"evidenceId,omitempty"`
	Digest      *Digest         `json:"digest,omitempty"`
	Error       string          `json:"error,omitempty"`
	// NeedsEngine marks a step that failed for want of a decompile engine.
	NeedsEngine bool `json:"needsEngine,omitempty"`
	ResultSize  int  `json:"resultBytes,omitempty"`
	// DeliveredAt is when the Agent was first given the finished step.
	DeliveredAt *time.Time `json:"deliveredAt,omitempty"`
}

// Finished reports whether the step will not change any more.
func (s Step) Finished() bool {
	return s.Status != StatusQueued && s.Status != StatusRunning
}

// Conclusion is what the Agent wrote back, with the steps it rests on.
type Conclusion struct {
	Text  string    `json:"text"`
	Steps []int     `json:"steps"`
	At    time.Time `json:"at"`
}

// Investigation is everything recorded for one assignment.
type Investigation struct {
	Steps      []Step      `json:"steps"`
	NextSeq    int         `json:"nextSeq"`
	Conclusion *Conclusion `json:"conclusion,omitempty"`
}

// Journal stores investigations. One sidecar process owns the directory.
type Journal struct {
	root string
	mu   sync.Mutex
	// live holds the steps this process is running. A step on disk that says running but is not here
	// was cut off by a restart.
	live map[string]bool
}

// New binds a journal to dataDir/workbench.
func New(dataDir string) *Journal {
	return &Journal{root: filepath.Join(dataDir, "workbench"), live: map[string]bool{}}
}

func (j *Journal) dir(scope Scope) string {
	return filepath.Join(j.root, digestName(scope.ProjectID), digestName(scope.AssignmentID))
}

func digestName(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:12])
}

// Read returns the investigation, empty when nothing was recorded.
func (j *Journal) Read(scope Scope) (Investigation, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.readLocked(scope)
}

func (j *Journal) readLocked(scope Scope) (Investigation, error) {
	inv := Investigation{Steps: []Step{}, NextSeq: 1}
	raw, err := os.ReadFile(filepath.Join(j.dir(scope), "investigation.json"))
	if errors.Is(err, os.ErrNotExist) {
		return inv, nil
	}
	if err != nil {
		return inv, fmt.Errorf("读取逆向记录: %w", err)
	}
	if err := json.Unmarshal(raw, &inv); err != nil {
		return inv, fmt.Errorf("逆向记录损坏: %w", err)
	}
	for i := range inv.Steps {
		if !inv.Steps[i].Finished() && !j.live[inv.Steps[i].ID] {
			inv.Steps[i].Status = StatusInterrupted
			inv.Steps[i].Error = "软件关闭或插件重启，这一步没有做完"
		}
	}
	return inv, nil
}

func (j *Journal) writeLocked(scope Scope, inv Investigation) error {
	return writeJSON(filepath.Join(j.dir(scope), "investigation.json"), inv)
}

// Add records a new step, assigning its ID and sequence number, and marks it live.
func (j *Journal) Add(scope Scope, step Step) (Step, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	inv, err := j.readLocked(scope)
	if err != nil {
		return Step{}, err
	}
	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		return Step{}, err
	}
	step.ID = "st_" + hex.EncodeToString(random[:])
	step.Seq = inv.NextSeq
	inv.NextSeq++
	inv.Steps = append(inv.Steps, step)
	for len(inv.Steps) > maxSteps {
		_ = os.Remove(j.resultPath(scope, inv.Steps[0].ID))
		inv.Steps = inv.Steps[1:]
	}
	// A new step means the earlier conclusion no longer covers the whole investigation.
	inv.Conclusion = nil
	if err := j.writeLocked(scope, inv); err != nil {
		return Step{}, err
	}
	if !step.Finished() {
		j.live[step.ID] = true
	}
	return step, nil
}

// Update changes one step in place.
func (j *Journal) Update(scope Scope, id string, change func(*Step)) (Step, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	inv, err := j.readLocked(scope)
	if err != nil {
		return Step{}, err
	}
	i := slices.IndexFunc(inv.Steps, func(s Step) bool { return s.ID == id })
	if i < 0 {
		return Step{}, ErrNoStep
	}
	change(&inv.Steps[i])
	if extra := len(inv.Steps[i].Progress) - maxProgress; extra > 0 {
		inv.Steps[i].Progress = inv.Steps[i].Progress[extra:]
	}
	if err := j.writeLocked(scope, inv); err != nil {
		return Step{}, err
	}
	if inv.Steps[i].Finished() {
		delete(j.live, id)
	}
	return inv.Steps[i], nil
}

// Step returns one step of this investigation.
func (j *Journal) Step(scope Scope, id string) (Step, error) {
	inv, err := j.Read(scope)
	if err != nil {
		return Step{}, err
	}
	i := slices.IndexFunc(inv.Steps, func(s Step) bool { return s.ID == id })
	if i < 0 {
		return Step{}, ErrNoStep
	}
	return inv.Steps[i], nil
}

// Conclude records the Agent's conclusion. Every step it cites must exist.
func (j *Journal) Conclude(scope Scope, text string, seqs []int, at time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	inv, err := j.readLocked(scope)
	if err != nil {
		return err
	}
	for _, seq := range seqs {
		if !slices.ContainsFunc(inv.Steps, func(s Step) bool { return s.Seq == seq }) {
			return fmt.Errorf("结论引用了不存在的第 %d 步", seq)
		}
	}
	inv.Conclusion = &Conclusion{Text: text, Steps: seqs, At: at}
	return j.writeLocked(scope, inv)
}

func (j *Journal) resultPath(scope Scope, id string) string {
	return filepath.Join(j.dir(scope), "results", id+".json")
}

// SaveResult keeps a step's full result.
func (j *Journal) SaveResult(scope Scope, id string, result json.RawMessage) error {
	path := j.resultPath(scope, id)
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return err
	}
	return os.WriteFile(path, result, filePerm)
}

// Result reads a step's full result. The ID is checked before it becomes part of a path.
func (j *Journal) Result(scope Scope, id string) (json.RawMessage, error) {
	if !stepIDPattern.MatchString(id) {
		return nil, ErrNoStep
	}
	raw, err := os.ReadFile(j.resultPath(scope, id))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("这一步没有结果")
	}
	return raw, err
}

func writeJSON(path string, value any) error {
	if err := os.MkdirAll(filepath.Dir(path), dirPerm); err != nil {
		return err
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, filePerm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

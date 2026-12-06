// audit_repair_row_original.go reads the rows `admin audit repair-row`
// restores from the operator's copy of the original (--original): an `admin
// backup` archive, a SQLite database file copy, a plain-format pg_dump, or a
// JSON row export. The copy is never trusted: core recomputes each row's
// canonical hash (store.ComputeAuditEntryHash) and refuses one that is not the
// certified hash. The copy is read only; a SQLite copy and an archive are
// staged in a private temporary directory that is removed afterwards.
package admin

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/backupfmt"
	"github.com/keyorixhq/keyorix/internal/config"
	"github.com/keyorixhq/keyorix/internal/core"
	"github.com/keyorixhq/keyorix/internal/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
)

// repairOriginal is what --original held for the named ids.
type repairOriginal struct {
	Kind   string // "admin backup archive", "SQLite database copy", "pg_dump (plain format)", "JSON row export"
	Path   string
	Digest string
	Rows   map[uint]*models.AuditEvent
}

func (o *repairOriginal) describe() string { return fmt.Sprintf("%s %s", o.Kind, o.Path) }

// readRepairOriginal reads the rows ids from the copy at path.
func readRepairOriginal(path string, ids []uint) (*repairOriginal, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("--original: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("--original: %s is not a regular file", path)
	}
	f, err := os.Open(path) // #nosec G304 -- the operator's own --original copy, read only
	if err != nil {
		return nil, fmt.Errorf("--original: %w", err)
	}
	defer f.Close() //nolint:errcheck
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, fmt.Errorf("--original: read %s: %w", path, err)
	}
	head := make([]byte, 16)
	n, err := f.ReadAt(head, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("--original: read %s: %w", path, err)
	}
	head = head[:n]
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("--original: %w", err)
	}
	o := &repairOriginal{Path: path, Digest: hex.EncodeToString(h.Sum(nil)), Rows: map[uint]*models.AuditEvent{}}
	want := map[uint]bool{}
	for _, id := range ids {
		want[id] = true
	}
	keep := func(e *models.AuditEvent) {
		if want[e.ID] && o.Rows[e.ID] == nil {
			o.Rows[e.ID] = e
		}
	}
	trimmed := bytes.TrimLeft(head, " \t\r\n")
	switch {
	case bytes.HasPrefix(head, []byte{0x1f, 0x8b}):
		o.Kind = "admin backup archive"
		err = readRepairOriginalArchive(f, keep)
	case bytes.HasPrefix(head, []byte("SQLite format 3\x00")):
		o.Kind = "SQLite database copy"
		err = readRepairOriginalSQLite(path, ids, keep)
	case bytes.HasPrefix(head, []byte("PGDMP")):
		return nil, fmt.Errorf("--original: %s is a pg_dump custom-format archive; convert it to plain SQL first (pg_restore -f dump.sql %s) and pass that file", path, path)
	case bytes.HasPrefix(trimmed, []byte("{")) || bytes.HasPrefix(trimmed, []byte("[")):
		o.Kind = "JSON row export"
		err = readRepairOriginalJSON(f, keep)
	default:
		o.Kind = "pg_dump (plain format)"
		err = readRepairOriginalPGDump(f, keep)
	}
	if err != nil {
		return nil, fmt.Errorf("--original (%s): %w", o.Kind, err)
	}
	for _, id := range ids {
		if o.Rows[id] == nil {
			return nil, fmt.Errorf("--original: the %s holds no audit event #%d", o.Kind, id)
		}
	}
	return o, nil
}

// readRepairOriginalArchive stages a v2 `admin backup` archive and reads its
// audit_events table (NDJSON keyed by Go field names). The manifest signature
// is not checked: each row's hash is.
func readRepairOriginalArchive(r io.Reader, keep func(*models.AuditEvent)) error {
	dir, err := os.MkdirTemp("", "keyorix-repair-row-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir) //nolint:errcheck
	m, err := backupfmt.ExtractArchive(r, dir, 0, 0)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(m.Tables, func(t backupfmt.TableEntry) bool { return t.Name == "audit_events" })
	if i < 0 {
		return errors.New("the archive has no audit_events table")
	}
	tf, err := os.Open(filepath.Join(dir, filepath.FromSlash(m.Tables[i].TarName))) // #nosec G304 -- a staged entry ExtractArchive checked against the manifest
	if err != nil {
		return err
	}
	defer tf.Close() //nolint:errcheck
	return readRepairNDJSON(tf, func(line []byte) error {
		e := &models.AuditEvent{}
		if err := json.Unmarshal(line, e); err != nil {
			return fmt.Errorf("decode an audit_events row: %w", err)
		}
		e.EventTime = e.EventTime.UTC()
		keep(e)
		return nil
	})
}

// readRepairNDJSON calls fn for each non-empty line of r.
func readRepairNDJSON(r io.Reader, fn func([]byte) error) error {
	br := bufio.NewReader(r)
	for {
		line, err := br.ReadBytes('\n')
		if t := bytes.TrimSpace(line); len(t) > 0 {
			if ferr := fn(t); ferr != nil {
				return ferr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

// readRepairOriginalSQLite copies the database file (and its -wal) into a
// private directory and reads the rows from the copy, so the operator's file
// is never opened for writing.
func readRepairOriginalSQLite(path string, ids []uint, keep func(*models.AuditEvent)) error {
	dir, err := os.MkdirTemp("", "keyorix-repair-row-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir) //nolint:errcheck
	dst := filepath.Join(dir, "original.db")
	for _, sfx := range []string{"", "-wal"} {
		if err := copyRepairFile(path+sfx, dst+sfx); err != nil {
			if sfx != "" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return err
		}
	}
	cfg := &config.Config{}
	cfg.Storage.Type = "local"
	cfg.Storage.Database.Path = dst
	db, err := storage.OpenGormDB(cfg)
	if err != nil {
		return err
	}
	if sqlDB, err := db.DB(); err == nil {
		defer sqlDB.Close() //nolint:errcheck
	}
	var evs []*models.AuditEvent
	if err := db.Where("id IN ?", ids).Find(&evs).Error; err != nil {
		return fmt.Errorf("read audit_events: %w", err)
	}
	for _, e := range evs {
		e.EventTime = e.EventTime.UTC()
		keep(e)
	}
	return nil
}

func copyRepairFile(src, dst string) error {
	in, err := os.Open(src) // #nosec G304 -- the operator's --original copy (and its -wal)
	if err != nil {
		return err
	}
	defer in.Close()                                                       //nolint:errcheck
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 -- inside this run's private temporary directory
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// readRepairOriginalJSON reads a JSON object, an array of objects or NDJSON.
// An object is either an audit_events row keyed by Go field names (the backup
// archive's row form) or the canonical row form a repair record keeps
// (core.AuditRowContent: snake_case keys, event_time_us).
func readRepairOriginalJSON(r io.Reader, keep func(*models.AuditEvent)) error {
	data, err := io.ReadAll(io.LimitReader(r, repairJSONMaxBytes+1))
	if err != nil {
		return err
	}
	if len(data) > repairJSONMaxBytes {
		return fmt.Errorf("the JSON export is larger than %d bytes: export only the rows to repair", repairJSONMaxBytes)
	}
	t := bytes.TrimSpace(data)
	var objs []json.RawMessage
	switch {
	case len(t) > 0 && t[0] == '[':
		if err := json.Unmarshal(t, &objs); err != nil {
			return fmt.Errorf("decode the JSON array: %w", err)
		}
	case json.Valid(t):
		objs = append(objs, t)
	default: // NDJSON: one object per line
		if err := readRepairNDJSON(bytes.NewReader(t), func(line []byte) error {
			if !json.Valid(line) {
				return errors.New("not one JSON object, an array of them, or one object per line")
			}
			objs = append(objs, line)
			return nil
		}); err != nil {
			return err
		}
	}
	for _, raw := range objs {
		e, err := repairRowFromJSON(raw)
		if err != nil {
			return err
		}
		keep(e)
	}
	return nil
}

// repairJSONMaxBytes caps a JSON row export (the rows to repair, not a full
// table: use a backup archive, a database copy or a dump for that).
const repairJSONMaxBytes = 64 << 20

func repairRowFromJSON(raw json.RawMessage) (*models.AuditEvent, error) {
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(raw, &keys); err != nil {
		return nil, fmt.Errorf("decode a JSON object: %w", err)
	}
	if _, ok := keys["event_time_us"]; ok {
		var c core.AuditRowContent
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, fmt.Errorf("decode a canonical audit row: %w", err)
		}
		return &models.AuditEvent{ID: c.ID, EventType: c.EventType, UserID: c.UserID, SecretNodeID: c.SecretNodeID, ProjectID: c.ProjectID,
			IPAddress: c.IPAddress, Description: c.Description, Success: c.Success, EventTime: time.UnixMicro(c.EventTimeMicros).UTC(), Diff: c.Diff,
			ImpersonatedBy: c.ImpersonatedBy, ActingAs: c.ActingAs, Impersonation: c.Impersonation, ActorType: c.ActorType,
			MachineIdentityID: c.MachineIdentityID, PrevHash: c.PrevHash, EntryHash: c.EntryHash}, nil
	}
	e := &models.AuditEvent{}
	if err := json.Unmarshal(raw, e); err != nil {
		return nil, fmt.Errorf("decode an audit_events row: %w", err)
	}
	e.EventTime = e.EventTime.UTC()
	return e, nil
}

var pgDumpAuditCopyRE = regexp.MustCompile(`^COPY (?:"?[A-Za-z0-9_]+"?\.)?"?audit_events"? \(([^)]*)\) FROM stdin;$`)

// readRepairOriginalPGDump reads the COPY block of audit_events from a plain
// SQL pg_dump (the default -Fp output; --inserts dumps are not read).
func readRepairOriginalPGDump(r io.Reader, keep func(*models.AuditEvent)) error {
	br := bufio.NewReader(r)
	var cols []string
	for {
		line, err := br.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		switch {
		case cols == nil:
			if m := pgDumpAuditCopyRE.FindStringSubmatch(line); m != nil {
				for c := range strings.SplitSeq(m[1], ",") {
					cols = append(cols, strings.Trim(strings.TrimSpace(c), `"`))
				}
			}
		case line == `\.`:
			return nil
		default:
			e, perr := pgDumpAuditRow(cols, strings.Split(line, "\t"))
			if perr != nil {
				return perr
			}
			keep(e)
		}
		if errors.Is(err, io.EOF) {
			if cols == nil {
				return errors.New("no COPY block for audit_events found (pass a plain-format pg_dump, an admin backup archive, a SQLite copy or a JSON row export)")
			}
			return errors.New("the audit_events COPY block is not terminated (a truncated dump)")
		}
		if err != nil {
			return err
		}
	}
}

// pgDumpAuditRow decodes one COPY text-format line into a row.
func pgDumpAuditRow(cols, vals []string) (*models.AuditEvent, error) {
	if len(vals) != len(cols) {
		return nil, fmt.Errorf("a COPY line has %d fields for %d columns", len(vals), len(cols))
	}
	e := &models.AuditEvent{}
	for i, col := range cols {
		raw := vals[i]
		null := raw == `\N`
		v, err := pgCopyUnescape(raw)
		if err != nil {
			return nil, fmt.Errorf("column %s: %w", col, err)
		}
		uptr := func(dst **uint) error {
			if null {
				return nil
			}
			n, err := strconv.ParseUint(v, 10, 32)
			if err != nil {
				return err
			}
			u := uint(n)
			*dst = &u
			return nil
		}
		switch col {
		case "id":
			var p *uint
			err = uptr(&p)
			if p != nil {
				e.ID = *p
			}
		case "event_type":
			e.EventType = v
		case "user_id":
			err = uptr(&e.UserID)
		case "secret_node_id":
			err = uptr(&e.SecretNodeID)
		case "project_id":
			err = uptr(&e.ProjectID)
		case "ip_address":
			e.IPAddress = v
		case "description":
			e.Description = v
		case "success":
			if !null {
				b := v == "t"
				e.Success = &b
			}
		case "event_time":
			if !null {
				e.EventTime, err = parsePGTimestamp(v)
			}
		case "diff":
			e.Diff = v
		case "impersonated_by":
			err = uptr(&e.ImpersonatedBy)
		case "acting_as":
			err = uptr(&e.ActingAs)
		case "impersonation":
			e.Impersonation = v == "t"
		case "actor_type":
			e.ActorType = v
		case "machine_identity_id":
			err = uptr(&e.MachineIdentityID)
		case "request_id":
			if !null {
				s := v
				e.RequestID = &s
			}
		case "prev_hash":
			e.PrevHash = v
		case "entry_hash":
			e.EntryHash = v
		}
		if err != nil {
			return nil, fmt.Errorf("column %s: %w", col, err)
		}
	}
	return e, nil
}

// parsePGTimestamp parses a timestamptz (or timestamp, read as UTC) in
// PostgreSQL's text output.
func parsePGTimestamp(s string) (time.Time, error) {
	for _, layout := range []string{"2006-01-02 15:04:05.999999-07", "2006-01-02 15:04:05.999999-07:00", "2006-01-02 15:04:05.999999-07:00:00"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), nil
		}
	}
	t, err := time.Parse("2006-01-02 15:04:05.999999", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("not a PostgreSQL timestamp: %q", s)
	}
	return t.UTC(), nil
}

// pgCopyUnescape decodes COPY text-format escapes (\\, \b \f \n \r \t \v, an
// octal \ooo and a hex \xhh byte).
func pgCopyUnescape(s string) (string, error) {
	if !strings.Contains(s, `\`) {
		return s, nil
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch c := s[i]; c {
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'v':
			b.WriteByte('\v')
		case 'x':
			j := i + 1
			for j < len(s) && j < i+3 && strings.IndexByte("0123456789abcdefABCDEF", s[j]) >= 0 {
				j++
			}
			if j == i+1 {
				b.WriteByte('x')
				continue
			}
			n, err := strconv.ParseUint(s[i+1:j], 16, 8)
			if err != nil {
				return "", err
			}
			b.WriteByte(byte(n))
			i = j - 1
		case '0', '1', '2', '3', '4', '5', '6', '7':
			j := i
			for j < len(s) && j < i+3 && s[j] >= '0' && s[j] <= '7' {
				j++
			}
			n, err := strconv.ParseUint(s[i:j], 8, 8)
			if err != nil {
				return "", err
			}
			b.WriteByte(byte(n))
			i = j - 1
		default:
			b.WriteByte(c)
		}
	}
	return b.String(), nil
}

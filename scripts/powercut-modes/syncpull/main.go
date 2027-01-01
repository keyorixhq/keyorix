// Command syncpull commits small transactions through modernc.org/sqlite and
// checks after a power cut that every acknowledged one is still there.
//
//	syncpull write  -db F -acks F -mode M -fdatasync=BOOL   until killed
//	syncpull verify -db F -acks F -mode M -fdatasync=BOOL
//	syncpull bench  -db F -mode M -fdatasync=BOOL -n N
//
// Each transaction inserts row i, whose content is derived from i, and sets a
// counter to i. So a lost commit, half a transaction and a damaged row all show.
//
// Modes: wal, walgrow (the WAL is cut to zero after every checkpoint, so
// commits keep extending it), delete, delete-extra (synchronous=EXTRA),
// truncate, persist. All but delete-extra use synchronous=FULL.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"modernc.org/sqlite"
)

func die(what string, err error) {
	if err != nil {
		fmt.Println("FAIL", what, err)
		os.Exit(2)
	}
}

// body is 400 bytes derived from i.
func body(i int64) []byte {
	var b []byte
	for k := range 13 {
		h := sha256.Sum256(fmt.Appendf(nil, "%d/%d", i, k))
		b = append(b, h[:]...)
	}
	return b[:400]
}

// settings are the statements that put a connection into a mode. The first one
// answers with the journal mode that is in effect, which must be journal.
type settings struct {
	journal, setJournal string
	more                []string
}

var modes = map[string]settings{
	"wal":          {"wal", "pragma journal_mode=wal", []string{"pragma synchronous=FULL"}},
	"walgrow":      {"wal", "pragma journal_mode=wal", []string{"pragma synchronous=FULL", "pragma wal_autocheckpoint=20", "pragma journal_size_limit=0"}},
	"delete":       {"delete", "pragma journal_mode=delete", []string{"pragma synchronous=FULL"}},
	"delete-extra": {"delete", "pragma journal_mode=delete", []string{"pragma synchronous=EXTRA"}},
	"truncate":     {"truncate", "pragma journal_mode=truncate", []string{"pragma synchronous=FULL"}},
	"persist":      {"persist", "pragma journal_mode=persist", []string{"pragma synchronous=FULL"}},
}

func open(path, mode string, fd bool) *sql.DB {
	set, ok := modes[mode]
	if !ok {
		die("mode", fmt.Errorf("unknown mode %q", mode))
	}
	_, err := sqlite.Fdatasync(fd)
	die("switch", err)
	db, err := sql.Open("sqlite", path)
	die("open", err)
	db.SetMaxOpenConns(1)
	var got string
	die("journal_mode", db.QueryRow(set.setJournal).Scan(&got))
	if got != set.journal {
		die("journal_mode", fmt.Errorf("asked %s, got %s", set.journal, got))
	}
	for _, q := range set.more {
		_, err := db.Exec(q)
		die(q, err)
	}
	return db
}

func commit(db *sql.DB, i int64) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	if _, err = tx.Exec("insert into t(id,body) values(?,?)", i, body(i)); err == nil {
		_, err = tx.Exec("update c set n=?", i)
	}
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func create(db *sql.DB) {
	_, err := db.Exec("create table t(id integer primary key, body blob not null); create index ti on t(body); create table c(n int); insert into c values(0)")
	die("create", err)
}

func main() {
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	path, acks, mode := fs.String("db", "", ""), fs.String("acks", "", ""), fs.String("mode", "wal", "")
	fd, n := fs.Bool("fdatasync", false, ""), fs.Int64("n", 500, "")
	_ = fs.Parse(os.Args[2:])
	db := open(*path, *mode, *fd)
	switch os.Args[1] {
	case "write":
		f, err := os.Create(filepath.Clean(*acks)) // #nosec G703 -- the operator's own -acks flag to this hand-run test tool, no remote input
		die("acks", err)
		create(db)
		for i := int64(1); ; i++ {
			if err := commit(db, i); err != nil {
				fmt.Println("STOPPED at", i, err)
				return
			}
			_, err := fmt.Fprintln(f, i)
			die("acks", err)
		}
	case "bench":
		create(db)
		lat := make([]time.Duration, *n)
		t0 := time.Now()
		for i := range *n {
			t := time.Now()
			die("commit", commit(db, i+1))
			lat[i] = time.Since(t)
		}
		el := time.Since(t0)
		slices.Sort(lat)
		fmt.Printf("fdatasync=%v p50=%.2f p99=%.2f mean=%.2f\n", sqlite.FdatasyncEnabled(), float64(lat[*n/2].Microseconds())/1e3, float64(lat[*n*99/100].Microseconds())/1e3, float64(el.Microseconds())/1e3/float64(*n))
	case "verify":
		f, err := os.Open(filepath.Clean(*acks)) // #nosec G703 -- the operator's own -acks flag to this hand-run test tool, no remote input
		die("acks", err)
		var last int64
		for s := bufio.NewScanner(f); s.Scan(); {
			_, _ = fmt.Sscan(s.Text(), &last)
		}
		var ic string
		if err := db.QueryRow("pragma integrity_check").Scan(&ic); err != nil {
			ic = "ERR " + err.Error()
		}
		var c, rows, top, bad int64
		err = db.QueryRow("select n from c").Scan(&c)
		if err == nil {
			var rs *sql.Rows
			if rs, err = db.Query("select id,body from t order by id"); err == nil {
				for rs.Next() {
					var id int64
					var b []byte
					if err = rs.Scan(&id, &b); err != nil {
						break
					}
					rows++
					top = id
					if !bytes.Equal(b, body(id)) {
						bad++
					}
				}
				if err == nil {
					err = rs.Err()
				}
				_ = rs.Close()
			}
		}
		// Missing counts acknowledged ids above the last one present: one
		// writer, ids in order, so a hole shows as rows != top.
		res := "PASS"
		switch {
		case err != nil:
			res = "UNREADABLE"
		case ic != "ok" || bad > 0 || rows != top || c != top:
			res = "DAMAGED"
		case top < last:
			res = "LOST"
		}
		fmt.Printf("RESULT=%s acked=%d top=%d rows=%d counter=%d bad=%d integrity=%q err=%v\n", res, last, top, rows, c, bad, strings.ReplaceAll(ic, "\n", "|"), err)
	}
}

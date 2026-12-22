package http

// Red proofs for the non-interference oracle (KNONINT-1). Each plant is a test-only wrapper
// around the real router that adds a deliberately leaky endpoint; the probe script already
// asks for it (the real router answers 404 on both runs, which is why the oracle is green
// on the unplanted server). The oracle must name the right class.

import (
	"fmt"
	"net/http"
	"strconv"
	"testing"

	"gorm.io/gorm"
)

func niPlantServe(next http.Handler, path string, h func(w http.ResponseWriter, r *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == path {
			h(w, r)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// A list endpoint that counts every project's rows, whoever asks.
func niPlantCountAll(next http.Handler, db *gorm.DB) http.Handler {
	return niPlantServe(next, "/api/v1/ni/projects-summary", func(w http.ResponseWriter, _ *http.Request) {
		var n int64
		db.Table("projects").Count(&n)
		w.WriteHeader(200)
		_, _ = fmt.Fprintf(w, `{"data":{"projects":[],"total":%d}}`, n)
	})
}

// A denial whose text names the project it refuses.
func niPlantErrorNamesProject(next http.Handler, db *gorm.DB) http.Handler {
	return niPlantServe(next, "/api/v1/ni/probe", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		var name string
		db.Table("projects").Where("id = ?", id).Limit(1).Pluck("name", &name)
		w.WriteHeader(403)
		if name != "" {
			_, _ = fmt.Fprintf(w, `{"error":"no access to project %s"}`, name)
			return
		}
		_, _ = fmt.Fprint(w, `{"error":"no access"}`)
	})
}

// A denial status that differs for an existing project (403) and an absent one (404).
func niPlantExistenceSplit(next http.Handler, db *gorm.DB) http.Handler {
	return niPlantServe(next, "/api/v1/ni/probe", func(w http.ResponseWriter, r *http.Request) {
		id, _ := strconv.Atoi(r.URL.Query().Get("id"))
		var n int64
		db.Table("projects").Where("id = ?", id).Count(&n)
		if n > 0 {
			w.WriteHeader(403)
		} else {
			w.WriteHeader(404)
		}
		_, _ = fmt.Fprint(w, `{"error":"denied"}`)
	})
}

func TestNonInterference_RedProof(t *testing.T) {
	w := niTemplate(t)
	create := niSeeds["create"] // A adds secrets only: no new project row
	proj := niSeeds["mixed"]    // includes "create another project": adds project rows
	for _, tc := range []struct {
		name    string
		plant   niPlant
		program []byte
		want    niClass
		probe   string
	}{
		{"count-all-projects", niPlantCountAll, proj, niCount, "ni.summary"},
		{"error-text-names-project", niPlantErrorNamesProject, proj, niErrorText, "ni.probe."},
		{"existence-split", niPlantExistenceSplit, proj, niExistence, "ni.probe."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs, _ := niCompare(t, w, tc.program, tc.plant)
			found := false
			for _, f := range fs {
				if f.class == tc.want && len(f.probe) >= len(tc.probe) && f.probe[:len(tc.probe)] == tc.probe {
					found = true
				}
			}
			if !found {
				t.Fatalf("planted defect not caught as %s on %s*; findings:\n%s", tc.want, tc.probe, niReport(fs))
			}
			// the same plant with a sequence that adds no project row must stay quiet for
			// the count plant: proves the oracle compares, it does not just flag the plant.
			if tc.name == "count-all-projects" {
				if fs2, _ := niCompare(t, w, create, tc.plant); len(fs2) != 0 {
					t.Fatalf("count plant flagged although A added no project row:\n%s", niReport(fs2))
				}
			}
		})
	}
}

// Unit proof of the classifier and the masking rule on hand-built observations.
func TestNonInterference_Classify(t *testing.T) {
	o := func(code int, body string) niObs { return niObs{status: code, body: body} }
	for _, tc := range []struct {
		name string
		a, b niObs
		want niClass
	}{
		{"same", o(200, `{"data":[{"id":1,"name":"x"}]}`), o(200, `{"data":[{"id":1,"name":"x"}]}`), niNone},
		{"ids-masked", o(200, `{"data":[{"id":1,"name":"x"}]}`), o(200, `{"data":[{"id":9,"name":"x"}]}`), niNone},
		{"timestamps-masked", o(200, `{"created_at":"2026-01-01T00:00:00Z"}`), o(200, `{"created_at":"2027-02-02T01:02:03Z"}`), niNone},
		{"count", o(200, `{"data":[1,2]}`), o(200, `{"data":[1]}`), niCount},
		{"total", o(200, `{"total":2}`), o(200, `{"total":1}`), niCount},
		{"existence", o(403, `{"error":"x"}`), o(404, `{"error":"x"}`), niExistence},
		{"error-text", o(403, `{"error":"x"}`), o(403, `{"error":"y"}`), niErrorText},
		{"order", o(200, `{"data":["a","b"]}`), o(200, `{"data":["b","a"]}`), niOrder},
		{"content", o(200, `{"name":"a"}`), o(200, `{"name":"b"}`), niContent},
	} {
		if got := niClassify(tc.a, tc.b); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
}

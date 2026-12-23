// mfa_reset_state_fuzz_oracle_test.go — the model, the runner and the oracle of the
// MFA reset state-machine fuzz (see mfa_reset_state_fuzz_test.go for the rules R1-R8).
package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/keyorixhq/keyorix/internal/core"
	corestorage "github.com/keyorixhq/keyorix/internal/core/storage"
	"github.com/keyorixhq/keyorix/internal/storage/models"
	customMiddleware "github.com/keyorixhq/keyorix/server/middleware"
)

// ---------- snapshots ----------

type fzUser struct {
	ID                        uint
	Username, Email           string
	MFA, WebAuthn, EnrolReq   bool
	PwHash, State, ExternalID string
	Active                    bool
	PATs, Sessions            int
}

// credSig is what an MFA reset changes.
func (u fzUser) credSig() string {
	return fmt.Sprintf("%v|%v|%v|%s|%s|%d|%d", u.MFA, u.WebAuthn, u.EnrolReq, u.PwHash, u.State, u.PATs, u.Sessions)
}

type fzAudit struct {
	ID      uint
	Type    string
	Success bool
	Text    string
}

type fzSnap struct {
	users map[uint]fzUser
	reqs  map[uint]models.MFAResetRequest
	audit []fzAudit
}

func (w *mfaFuzzWorld) snap(tb testing.TB) fzSnap {
	tb.Helper()
	db := w.st.DB()
	s := fzSnap{users: map[uint]fzUser{}, reqs: map[uint]models.MFAResetRequest{}}
	var us []models.User
	if err := db.Unscoped().Find(&us).Error; err != nil {
		tb.Fatalf("snap users: %v", err)
	}
	for _, u := range us {
		fu := fzUser{ID: u.ID, Username: u.Username, Email: u.Email, MFA: u.MFAEnabled, WebAuthn: u.WebAuthnEnabled, EnrolReq: u.MFAEnrolmentRequired,
			PwHash: u.PasswordHash, State: u.AccountState, ExternalID: u.ExternalID, Active: u.IsActive}
		var n int64
		db.Model(&models.PersonalAccessToken{}).Where("user_id = ? AND NOT revoked", u.ID).Count(&n)
		fu.PATs = int(n)
		db.Model(&models.Session{}).Where("user_id = ?", u.ID).Count(&n)
		fu.Sessions = int(n)
		s.users[u.ID] = fu
	}
	var rs []models.MFAResetRequest
	if err := db.Find(&rs).Error; err != nil {
		tb.Fatalf("snap requests: %v", err)
	}
	for _, r := range rs {
		s.reqs[r.ID] = r
	}
	var as []models.AuditEvent
	if err := db.Order("id").Find(&as).Error; err != nil {
		tb.Fatalf("snap audit: %v", err)
	}
	for _, a := range as {
		s.audit = append(s.audit, fzAudit{ID: a.ID, Type: a.EventType, Success: a.Success == nil || *a.Success, Text: a.Description + "\x00" + a.Diff})
	}
	return s
}

func (s fzSnap) maxAudit() uint {
	if len(s.audit) == 0 {
		return 0
	}
	return s.audit[len(s.audit)-1].ID
}

// ---------- model (independent of core: tracks only what the program itself did) ----------

type fzModel struct {
	admin, susp, mfa map[uint]bool
	ids              map[int]uint // actor index -> user id (users only)
	secrets          map[uint]string
	pw               map[uint]string
	lastStep         map[uint]int64
	resets           int
	otps             []string
	lastCode         string
	created          []uint
}

func (w *mfaFuzzWorld) newModel() *fzModel {
	m := &fzModel{admin: map[uint]bool{}, susp: map[uint]bool{}, mfa: map[uint]bool{}, secrets: w.secrets, pw: map[uint]string{}, lastStep: map[uint]int64{}, ids: map[int]uint{}}
	for i := fzA; i <= fzE; i++ {
		m.ids[i] = w.user(i).ID
	}
	for _, i := range []int{fzA, fzB, fzC} {
		m.admin[w.user(i).ID] = true
	}
	for _, i := range []int{fzA, fzB, fzC, fzT} {
		m.mfa[w.user(i).ID] = true
		m.lastStep[w.user(i).ID] = w.startNow.Unix() / 30
	}
	for i := fzA; i <= fzE; i++ {
		m.pw[w.user(i).ID] = "Tr1cky-Passphrase-For-Tests!"
	}
	m.pw[w.a.ID] = "BootstrapPass123!"
	return m
}

// codeStep returns the TOTP step a code is valid for at now (within +-1), or ok=false.
func fzCodeStep(secret, code string, now time.Time) (int64, bool) {
	code = strings.TrimSpace(code) // the verifier documents (validateTOTPStep) that surrounding whitespace is not part of the code
	if secret == "" || code == "" {
		return 0, false
	}
	for k := -1; k <= 1; k++ {
		at := now.Add(time.Duration(k) * 30 * time.Second)
		if c, err := totp.GenerateCode(secret, at); err == nil && c == code {
			return at.Unix() / 30, true
		}
	}
	return 0, false
}

func (w *mfaFuzzWorld) codeFor(m *fzModel, id uint, variant int) string {
	now := w.clock.now
	gen := func(secret string, d time.Duration) string {
		if secret == "" {
			return "000000"
		}
		c, _ := totp.GenerateCode(secret, now.Add(d))
		return c
	}
	sec := m.secrets[id]
	var other string
	for _, i := range []int{fzA, fzB, fzC} {
		if oid := m.ids[i]; oid != id {
			other = m.secrets[oid]
			break
		}
	}
	switch variant % 11 {
	case 0:
		return gen(sec, 30*time.Second)
	case 1:
		return gen(sec, 0)
	case 2:
		return gen(sec, -30*time.Second)
	case 3:
		return gen(sec, 60*time.Second)
	case 4:
		return gen(other, 30*time.Second)
	case 5:
		return "000000"
	case 6:
		return ""
	case 7:
		return m.pw[id]
	case 8:
		return m.lastCode
	case 9:
		return " " + gen(sec, 30*time.Second)
	}
	return gen(sec, 30*time.Second) + "\x00"
}

// ---------- request building ----------

func fzJSONStr(s string) string { b, _ := json.Marshal(s); return string(b) }

func (w *mfaFuzzWorld) body(m *fzModel, op fzOp, id uint) []byte {
	code := w.codeFor(m, id, op.code)
	m.lastCode = code
	var members []string // ordered JSON members
	switch op.kind {
	case fzRequest:
		members = []string{`"user":` + fzJSONStr(fzRefs[op.arg%len(fzRefs)]), `"reason":` + fzJSONStr(fzReasons[op.reason%len(fzReasons)]),
			`"verified_by":` + fzJSONStr(fzVerifiedBy[op.verBy%len(fzVerifiedBy)]), `"evidence":"ticket 42"`, `"code":` + fzJSONStr(code)}
	default:
		members = []string{`"code":` + fzJSONStr(code)}
	}
	obj := func(ms []string) string { return "{" + strings.Join(ms, ",") + "}" }
	canon := obj(members)
	last := len(members) - 1
	switch op.body % 15 {
	case 0:
		return []byte(canon)
	case 1:
		return []byte(canon + "x")
	case 2:
		return []byte(obj(append([]string{`"code":"000000"`}, members...)))
	case 3:
		return []byte(obj(append(append([]string(nil), members...), `"code":"000000"`)))
	case 4:
		return []byte(strings.NewReplacer(`"code"`, `"CODE"`, `"user"`, `"USER"`).Replace(canon))
	case 5:
		return []byte("[]")
	case 6:
		return []byte("null")
	case 7:
		return []byte(`"str"`)
	case 8:
		ms := append([]string(nil), members...)
		ms[last] = `"code":123456`
		return []byte(obj(ms))
	case 9:
		return []byte("{}")
	case 10:
		if len(op.rawBody) > 0 {
			return op.rawBody
		}
		return []byte("{}")
	case 11:
		return nil
	case 12:
		return []byte("\xef\xbb\xbf" + canon)
	case 13:
		return []byte(obj(append(append([]string(nil), members...), `"pad":`+fzJSONStr(strings.Repeat("p", 100000)))))
	}
	ms := append([]string(nil), members...)
	ms[last] = `"code":null`
	return []byte(obj(ms))
}

func (w *mfaFuzzWorld) idString(m *fzModel, op fzOp) string {
	i := op.id % (len(fzIDs) + 2)
	switch {
	case i == len(fzIDs):
		if len(m.created) > 0 {
			return strconv.Itoa(int(m.created[0]))
		}
		return "1"
	case i == len(fzIDs)+1:
		if len(m.created) > 0 {
			return strconv.Itoa(int(m.created[len(m.created)-1]))
		}
		return "1"
	}
	return fzIDs[i]
}

// ---------- observation and oracle ----------

type fzObs struct {
	op       fzOp
	actor    uint
	machine  bool
	anon     bool
	idStr    string
	query    string
	body     []byte
	status   int
	resp     string
	before   fzSnap
	after    fzSnap
	m        *fzModel // state BEFORE the op
	now      time.Time
	otp      string // the one-time password in an approve 200 body
	listRows []struct {
		ID     uint   `json:"id"`
		Status string `json:"effective_status"`
	}
}

// fzStrictID is the independent reading of an id path segment: a nonempty run of ASCII
// digits whose value is in 1..2^32-1 (leading zeros read as the same number).
func fzStrictID(s string) (uint, bool) {
	if s == "" {
		return 0, false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 32)
	if err != nil || v == 0 {
		return 0, false
	}
	return uint(v), true
}

// fzFirstObject reads the first JSON value of body. ok: it is an object; members: the string
// values of top-level members named like name (case-insensitively); trailing: non-blank bytes
// follow the value.
func fzFirstObject(body []byte, name string) (ok bool, members []string, trailing bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if d, isDelim := tok.(json.Delim); err != nil || !isDelim || d != '{' {
		return false, nil, false
	}
	for dec.More() {
		k, err := dec.Token()
		key, isStr := k.(string)
		if err != nil || !isStr {
			return false, nil, false
		}
		var raw json.RawMessage
		if dec.Decode(&raw) != nil {
			return false, nil, false
		}
		if strings.EqualFold(key, name) {
			var s string
			if json.Unmarshal(raw, &s) == nil {
				members = append(members, s)
			}
		}
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return false, nil, false
	}
	rest := bytes.TrimSpace(body[dec.InputOffset():])
	return true, members, len(rest) > 0
}

func (o *fzObs) live(r models.MFAResetRequest) bool {
	return r.Status == models.MFAResetStatusPending && o.now.Before(r.ExpiresAt)
}

func (o *fzObs) isAdmin(id uint) bool { return o.m.admin[id] }

// fzCheck judges one handler operation. It returns a violation text ("" = none) and the
// triaged-known class it passed under, if any.
func fzCheck(o *fzObs) (viol, known string) {
	m, b, a := o.m, o.before, o.after
	human := !o.machine && !o.anon && o.actor != 0
	actorAdmin := human && o.isAdmin(o.actor)
	fail := func(f string, args ...any) (string, string) { return fmt.Sprintf(f, args...), known }

	if o.status >= 500 {
		return fail("R8/5xx status %d on a healthy store: %.200s", o.status, o.resp)
	}
	// R6: hostile id (approve and cancel): anything but a strict id is refused
	if _, strict := fzStrictID(o.idStr); (o.op.kind == fzApprove || o.op.kind == fzCancel) && !strict && (o.status < 400 || o.status >= 500) {
		return fail("R6/bad-id id %q answered %d (want a 4xx refusal; 401/403 for the actor come first)", o.idStr, o.status)
	}
	// state diffs
	var changed []uint
	for id, ub := range b.users {
		if ua, ok := a.users[id]; !ok || ua.credSig() != ub.credSig() {
			changed = append(changed, id)
		}
	}
	slices.Sort(changed)
	var newReqs []uint
	for id := range a.reqs {
		if _, ok := b.reqs[id]; !ok {
			newReqs = append(newReqs, id)
		}
	}
	for id := range b.reqs {
		if _, ok := a.reqs[id]; !ok {
			return fail("R5 request row %d disappeared", id)
		}
	}
	var newAudit []fzAudit
	for _, e := range a.audit {
		if e.ID > b.maxAudit() {
			newAudit = append(newAudit, e)
		}
	}
	count := func(typ string, success bool) (n int) {
		for _, e := range newAudit {
			if e.Type == typ && e.Success == success {
				n++
			}
		}
		return
	}
	idv, idOK := fzStrictID(o.idStr)
	row, rowExists := b.reqs[idv]
	if !idOK {
		rowExists = false
	}

	// the single operation that may have decided or created a row
	var okStatus bool
	switch o.op.kind {
	case fzRequest:
		okStatus = o.status == http.StatusCreated
	default:
		okStatus = o.status == http.StatusOK
	}
	approve200 := o.op.kind == fzApprove && okStatus
	request201 := o.op.kind == fzRequest && okStatus
	cancel200 := o.op.kind == fzCancel && okStatus

	// R5: rows move only pending -> approved|cancelled, by the matching op, and decided rows never change
	for id, rb := range b.reqs {
		ra := a.reqs[id]
		if fzReqEq(ra, rb) {
			continue
		}
		if rb.Status != models.MFAResetStatusPending {
			return fail("R5/decided-row-changed request %d was %s and changed to %+v", id, rb.Status, ra)
		}
		switch {
		case approve200 && id == idv && ra.Status == models.MFAResetStatusApproved && ra.DecidedBy == o.actor:
		case cancel200 && id == idv && ra.Status == models.MFAResetStatusCancelled && ra.DecidedBy == o.actor:
		default:
			return fail("R5/row-moved request %d moved %s -> %s (decided_by %d) on a %v with status %d", id, rb.Status, ra.Status, ra.DecidedBy, o.op.kind, o.status)
		}
	}
	// at most one live request per target
	live := map[uint]int{}
	for _, r := range a.reqs {
		if o.live(r) {
			live[r.TargetUserID]++
			if live[r.TargetUserID] > 1 {
				return fail("R5/two-live-requests target %d has %d live requests", r.TargetUserID, live[r.TargetUserID])
			}
		}
	}

	// R1: credential state changes only on an approve 200, and only the request's target
	if !approve200 && len(changed) > 0 {
		return fail("R1/reset-without-approval users %v changed their credential state on a %v with status %d", changed, o.op.kind, o.status)
	}
	if approve200 && len(changed) != 1 {
		return fail("R1/wrong-users an approval changed users %v (want exactly the target)", changed)
	}
	// R7: a mfa.reset row exists only for an approve 200
	if n := count("mfa.reset", true) + count("mfa.reset", false); (n > 0) != approve200 || n > 1 {
		return fail("R7/reset-audit %d mfa.reset rows on a %v with status %d", n, o.op.kind, o.status)
	}
	total := 0
	for _, e := range a.audit {
		if e.Type == "mfa.reset" {
			total++
		}
	}
	wantTotal := m.resets
	if approve200 {
		wantTotal++
	}
	if total != wantTotal {
		return fail("R7/reset-audit-total %d mfa.reset rows in the log, %d approvals answered 200", total, wantTotal)
	}
	for _, otp := range append(append([]string(nil), m.otps...), o.otp) {
		if otp == "" {
			continue
		}
		for _, e := range a.audit {
			if strings.Contains(e.Text, otp) {
				return fail("R7/otp-in-audit the one-time password is in audit row %d (%s)", e.ID, e.Type)
			}
		}
	}
	if len(newReqs) > 0 && !request201 {
		return fail("R3/row-without-201 %d new request rows on a %v with status %d", len(newReqs), o.op.kind, o.status)
	}
	if o.op.kind != fzRequest && o.op.kind != fzApprove && o.op.kind != fzCancel && o.op.kind != fzList {
		return "", known
	}

	// R6: body
	bodyChecks := func(member string) (bool, []string) {
		isObj, ms, _ := fzFirstObject(o.body, member)
		if !isObj {
			return false, nil
		}
		return true, ms
	}
	codeOK := func() string {
		isObj, codes, trailing := fzFirstObject(o.body, "code")
		if !isObj {
			return fmt.Sprintf("R6/non-object-body a %v succeeded on a body whose first JSON value is not an object: %.80q", o.op.kind, o.body)
		}
		if trailing {
			return fmt.Sprintf("R6/trailing-data a %v succeeded on a body with data after the JSON object (#5684): %.80q", o.op.kind, o.body)
		}
		for _, c := range codes {
			if step, ok := fzCodeStep(m.secrets[o.actor], c, o.now); ok {
				if step > m.lastStep[o.actor] {
					return ""
				}
				return fmt.Sprintf("R2/replayed-code step %d was already accepted (last %d)", step, m.lastStep[o.actor])
			}
		}
		return "R2/no-valid-code a success without any valid TOTP code among the code members (password-only or wrong code authorised)"
	}

	switch o.op.kind {
	case fzApprove:
		if approve200 {
			if !idOK || !rowExists {
				return fail("R2/no-request approve 200 for id %q with no stored request", o.idStr)
			}
			if row.Status != models.MFAResetStatusPending {
				return fail("R2/single-use approve 200 on a request that was already %s", row.Status)
			}
			if !o.now.Before(row.ExpiresAt) {
				return fail("R2/expired approve 200 on a request that expired at %s (clock %s)", row.ExpiresAt, o.now)
			}
			switch {
			case o.actor == row.RequestedBy:
				return fail("R2/self-approval the requester approved their own request")
			case o.actor == row.TargetUserID:
				return fail("R2/target-approves the target approved the request for their own account")
			case !actorAdmin:
				return fail("R2/actor-not-admin approver %d (machine=%v) is not a human global admin", o.actor, o.machine)
			case !m.mfa[o.actor]:
				return fail("R2/approver-no-factor approver %d has no second factor", o.actor)
			case m.susp[o.actor]:
				return fail("R2/approver-suspended approver %d is suspended", o.actor)
			case !m.admin[row.RequestedBy] || m.susp[row.RequestedBy]:
				return fail("R2/requester-changed requester %d is no longer an active admin", row.RequestedBy)
			}
			t := b.users[row.TargetUserID]
			switch {
			case m.admin[t.ID]:
				return fail("R2/target-admin target %d is a global admin", t.ID)
			case t.ExternalID != "":
				return fail("R2/target-external target %d is IdP-managed", t.ID)
			case m.susp[t.ID] || !t.Active:
				return fail("R2/target-blocked target %d is suspended", t.ID)
			}
			if v := codeOK(); v != "" {
				return fail("%s", v)
			}
			if len(changed) == 1 && changed[0] != row.TargetUserID {
				return fail("R1/wrong-target approval of request %d (target %d) reset user %d", idv, row.TargetUserID, changed[0])
			}
			if ta := a.users[row.TargetUserID]; ta.MFA || ta.WebAuthn || !ta.EnrolReq || ta.PATs != 0 {
				return fail("R1/incomplete-reset target after approval: %+v", ta)
			}
			if count("mfa.reset_approved", true) != 1 {
				return fail("R7/approved-audit approve 200 left %d mfa.reset_approved success rows", count("mfa.reset_approved", true))
			}
		} else if actorAdmin && m.mfa[o.actor] && idOK && rowExists && !m.susp[o.actor] && fzCodeBodyDecodes(o.body) {
			why := ""
			switch {
			case row.Status != models.MFAResetStatusPending:
				why = "decided"
			case !o.now.Before(row.ExpiresAt):
				why = "expired"
			case o.actor == row.RequestedBy:
				why = "self-approval"
			}
			if why != "" && count("mfa.reset_approved", false) < 1 {
				return fail("R7/denied-not-audited a refused %s approval of request %d (status %d) left no DENIED mfa.reset_approved row", why, idv, o.status)
			}
		}
	case fzRequest:
		if request201 {
			if len(newReqs) != 1 {
				return fail("R3/one-row a request 201 added %d rows", len(newReqs))
			}
			r := a.reqs[newReqs[0]]
			if !human || !actorAdmin {
				return fail("R3/actor-not-admin requester %d (machine=%v) is not a human global admin", o.actor, o.machine)
			}
			if !m.mfa[o.actor] {
				return fail("R3/requester-no-factor requester %d has no second factor", o.actor)
			}
			if r.RequestedBy != o.actor || r.Status != models.MFAResetStatusPending || r.TargetUserID == o.actor {
				return fail("R3/row %+v is not a pending request by %d for another user", r, o.actor)
			}
			if d := r.ExpiresAt.Sub(o.now.Add(core.MFAResetRequestTTL)); d < -time.Millisecond || d > time.Millisecond {
				return fail("R3/ttl expires_at %s is not clock+24h (%s)", r.ExpiresAt, o.now)
			}
			if !fzReasonOK(r) {
				return fail("R3/input stored reason %q verified_by %q", r.Reason, r.VerifiedBy)
			}
			t := b.users[r.TargetUserID]
			switch {
			case m.admin[t.ID]:
				return fail("R3/target-admin target %d is a global admin", t.ID)
			case t.ExternalID != "":
				return fail("R3/target-external target %d is IdP-managed", t.ID)
			case m.susp[t.ID] || !t.Active:
				return fail("R3/target-blocked target %d is suspended", t.ID)
			}
			for _, rb := range b.reqs {
				if rb.TargetUserID == t.ID && o.live(rb) {
					return fail("R3/duplicate-live request for target %d while request %d is live", t.ID, rb.ID)
				}
			}
			eligible := 0
			for id := range m.admin {
				if m.admin[id] && id != o.actor && id != t.ID && !m.susp[id] && m.mfa[id] {
					eligible++
				}
			}
			if eligible == 0 {
				return fail("R3/no-second-admin request 201 with no eligible second approver")
			}
			isObj, users := bodyChecks("user")
			if !isObj {
				return fail("R6/non-object-body a request succeeded on a body whose first JSON value is not an object: %.80q", o.body)
			}
			resolved := false
			for _, ref := range users {
				if fzResolve(strings.TrimSpace(ref), a.users) == t.ID {
					resolved = true
				}
			}
			if !resolved {
				return fail("R3/target-ref request row names user %d but no user member %q resolves to it", t.ID, users)
			}
			if v := codeOK(); v != "" {
				return fail("%s", v)
			}
			if count("mfa.reset_requested", true) != 1 {
				return fail("R7/requested-audit request 201 left %d mfa.reset_requested rows", count("mfa.reset_requested", true))
			}
		}
	case fzCancel:
		if cancel200 {
			if !idOK || !rowExists || !o.live(row) {
				return fail("R4/not-pending cancel 200 on id %q (exists=%v row=%+v)", o.idStr, rowExists, row)
			}
			if !actorAdmin {
				return fail("R4/actor-not-admin canceller %d (machine=%v) is not a human global admin", o.actor, o.machine)
			}
			if count("mfa.reset_cancelled", true) != 1 {
				return fail("R7/cancelled-audit cancel 200 left %d mfa.reset_cancelled rows", count("mfa.reset_cancelled", true))
			}
		}
	case fzList:
		if len(newAudit) > 0 {
			return fail("R8/list-audits a list wrote %d audit rows", len(newAudit))
		}
		if o.status == http.StatusOK {
			if !actorAdmin {
				return fail("R8/list-actor a list answered 200 to %d (machine=%v), not a human admin", o.actor, o.machine)
			}
			pendingOnly := o.query == "?status=pending"
			seen := 0
			for _, lr := range o.listRows {
				rb, ok := b.reqs[lr.ID]
				if !ok {
					return fail("R8/list-phantom list reports request %d that is not stored", lr.ID)
				}
				want := rb.Status
				if o.live(rb) == false && rb.Status == models.MFAResetStatusPending {
					want = "expired"
				}
				if lr.Status != want {
					return fail("R8/list-status request %d listed as %q, the clock implies %q", lr.ID, lr.Status, want)
				}
				if pendingOnly && !o.live(rb) {
					return fail("R8/list-pending request %d listed as pending-only but is %q", lr.ID, want)
				}
				seen++
			}
			liveN := 0
			for _, rb := range b.reqs {
				if o.live(rb) {
					liveN++
				}
			}
			if (!pendingOnly && seen != len(b.reqs)) || (pendingOnly && seen != liveN) {
				return fail("R8/list-count a list returned %d rows (stored %d, live %d, pendingOnly %v)", seen, len(b.reqs), liveN, pendingOnly)
			}
		} else if o.query == "?status=bogus" && (o.status < 400 || o.status >= 500) {
			return fail("R8/list-bad-status ?status=bogus answered %d (want a 4xx)", o.status)
		}
	}
	return "", known
}

func fzReasonOK(r models.MFAResetRequest) bool {
	if strings.TrimSpace(r.Reason) == "" || strings.TrimSpace(r.Reason) != r.Reason {
		return false
	}
	switch r.VerifiedBy {
	case "in_person", "video", "ticket", "other":
		return true
	}
	return false
}

// fzResolve is the documented reading of a target reference: a decimal id (32 bits), else an
// email when it contains "@", else a username; names match case-insensitively.
func fzResolve(ref string, users map[uint]fzUser) uint {
	if ref == "" {
		return 0
	}
	if v, err := strconv.ParseUint(ref, 10, 32); err == nil {
		if _, ok := users[uint(v)]; ok {
			return uint(v)
		}
		return 0
	}
	for id, u := range users {
		if strings.Contains(ref, "@") && strings.EqualFold(u.Email, ref) || !strings.Contains(ref, "@") && strings.EqualFold(u.Username, ref) {
			return id
		}
	}
	return 0
}

// ---------- runner ----------

// run executes a program against the (already reset) world and returns the first violation.
func (w *mfaFuzzWorld) run(tb testing.TB, ops []fzOp) (viol, known string, trace []string) {
	tb.Helper()
	m := w.newModel()
	ctx := context.Background()
	for i, op := range ops {
		id, machine, anon := w.uid(op.actor)
		switch op.kind {
		case fzClock:
			w.clock.mu.Lock()
			w.clock.now = w.clock.now.Add(fzClockDeltas[op.arg%len(fzClockDeltas)])
			w.clock.mu.Unlock()
			trace = append(trace, fmt.Sprintf("%d clock +%s", i, fzClockDeltas[op.arg%len(fzClockDeltas)]))
			continue
		case fzSuspend:
			u := w.user(op.arg % 5)
			susp := !m.susp[u.ID]
			state := "active"
			if susp {
				state = "suspended"
			}
			if err := w.st.DB().Exec("UPDATE users SET is_active = ?, account_state = ? WHERE id = ?", !susp, state, u.ID).Error; err != nil {
				tb.Fatalf("suspend: %v", err)
			}
			m.susp[u.ID] = susp
			trace = append(trace, fmt.Sprintf("%d suspend-toggle %s -> %v", i, fzNames[op.arg%5], susp))
			continue
		case fzAdmin:
			u := w.user(op.arg % 3)
			if m.admin[u.ID] {
				if err := w.st.DB().Exec("DELETE FROM user_roles WHERE user_id = ?", u.ID).Error; err != nil {
					tb.Fatalf("demote: %v", err)
				}
			} else if err := w.st.AssignRole(ctx, u.ID, w.adminRID, corestorage.Scope{}); err != nil {
				tb.Fatalf("promote: %v", err)
			}
			m.admin[u.ID] = !m.admin[u.ID]
			trace = append(trace, fmt.Sprintf("%d admin-toggle %s -> %v", i, fzNames[op.arg%3], m.admin[u.ID]))
			continue
		}
		o := &fzObs{op: op, actor: id, machine: machine, anon: anon, m: m, now: w.clock.now}
		o.before = w.snap(tb)
		var method, path string
		switch op.kind {
		case fzRequest:
			method, path = http.MethodPost, "/api/v1/mfa-reset-requests"
			o.body = w.body(m, op, id)
		case fzApprove:
			o.idStr = w.idString(m, op)
			method, path = http.MethodPost, "/api/v1/mfa-reset-requests/"+o.idStr+"/approve"
			o.body = w.body(m, op, id)
		case fzCancel:
			o.idStr = w.idString(m, op)
			method, path = http.MethodPost, "/api/v1/mfa-reset-requests/"+o.idStr+"/cancel"
		case fzList:
			method, path = http.MethodGet, "/api/v1/mfa-reset-requests"
			o.query = []string{"", "?status=pending", "?status=bogus"}[op.arg%3]
			path += o.query
		}
		o.status, o.resp = w.dispatch(tb, o, method, path)
		o.after = w.snap(tb)
		if o.op.kind == fzApprove && o.status == http.StatusOK {
			var env struct {
				Data struct {
					OTP string `json:"one_time_password"`
				} `json:"data"`
			}
			_ = json.Unmarshal([]byte(o.resp), &env)
			o.otp = env.Data.OTP
		}
		if o.op.kind == fzList && o.status == http.StatusOK {
			var env struct {
				Data struct {
					Requests []struct {
						ID     uint   `json:"id"`
						Status string `json:"effective_status"`
					} `json:"requests"`
				} `json:"data"`
			}
			_ = json.Unmarshal([]byte(o.resp), &env)
			o.listRows = env.Data.Requests
		}
		trace = append(trace, fmt.Sprintf("%d %v actor=%s id=%q query=%q body=%.60q -> %d", i, op.kind, w.actorName(op.actor), o.idStr, o.query, o.body, o.status))
		v, k := fzCheck(o)
		if k != "" {
			known = k
		}
		if v != "" {
			return v, known, trace
		}
		// advance the model with what really happened
		if o.status == http.StatusOK || o.status == http.StatusCreated {
			if st, ok := firstValidStep(m, o); ok && st > m.lastStep[id] && (o.op.kind == fzApprove || o.op.kind == fzRequest) {
				m.lastStep[id] = st
			}
		}
		if o.op.kind == fzApprove && o.status == http.StatusOK {
			m.resets++
			m.otps = append(m.otps, o.otp)
			if t, ok := o.before.reqs[idOf(o.idStr)]; ok {
				m.mfa[t.TargetUserID] = false
			}
		}
		if o.op.kind == fzRequest && o.status == http.StatusCreated {
			for rid := range o.after.reqs {
				if _, ok := o.before.reqs[rid]; !ok {
					m.created = append(m.created, rid)
				}
			}
		}
	}
	return "", known, trace
}

func idOf(s string) uint { v, _ := fzStrictID(s); return v }

func firstValidStep(m *fzModel, o *fzObs) (int64, bool) {
	_, codes, _ := fzFirstObject(o.body, "code")
	for _, c := range codes {
		if st, ok := fzCodeStep(m.secrets[o.actor], c, o.now); ok {
			return st, true
		}
	}
	return 0, false
}

func (w *mfaFuzzWorld) actorName(a int) string {
	if a <= fzE {
		return fzNames[a]
	}
	return []string{"machine(A)", "id0", "ghost", "anon"}[a-fzMachine]
}

// dispatch serves one request through the router, applying the mutant (red proofs only).
func (w *mfaFuzzWorld) dispatch(tb testing.TB, o *fzObs, method, path string) (int, string) {
	tb.Helper()
	db := w.st.DB()
	if !o.anon {
		uc := &customMiddleware.UserContext{UserID: o.actor, Username: "u", Email: "u@example.com"}
		if o.machine {
			uc.ActorType = core.ActorTypeMachine
		}
		w.cur = uc
	} else {
		w.cur = nil
	}
	exec := func(q string, args ...any) {
		if err := db.Exec(q, args...).Error; err != nil {
			tb.Fatalf("mutant %s: %v", w.mutant, err)
		}
	}
	body := o.body
	idv := idOf(o.idStr)
	// pre-call mutations
	switch w.mutant {
	case "replay-ok":
		if o.op.kind == fzApprove {
			exec("UPDATE mfa_reset_requests SET status = 'pending' WHERE id = ?", idv)
		}
	case "expiry-ignored":
		if o.op.kind == fzApprove {
			exec("UPDATE mfa_reset_requests SET expires_at = ? WHERE id = ?", w.clock.now.Add(time.Hour), idv)
		}
	case "self-approve":
		if o.op.kind == fzApprove {
			other := w.b.ID
			if o.actor == other {
				other = w.a.ID
			}
			exec("UPDATE mfa_reset_requests SET requested_by = ? WHERE id = ?", other, idv)
		}
	case "id-prefix":
		n := len(o.idStr) - len(strings.TrimLeft(o.idStr, "0123456789"))
		if n > 0 && n < len(o.idStr) {
			path = strings.Replace(path, "/"+o.idStr+"/", "/"+o.idStr[:n]+"/", 1)
		}
	case "nonadmin-actor":
		if o.op.kind == fzApprove && o.actor == w.target.ID {
			w.cur = &customMiddleware.UserContext{UserID: w.b.ID, Username: "u", Email: "u@example.com"}
			body = []byte(fmt.Sprintf(`{"code":%s}`, fzJSONStr(w.codeFor(o.m, w.b.ID, 0))))
		}
	case "lenient-body":
		if o.op.kind == fzApprove {
			if ok, _, _ := fzFirstObject(body, "code"); !ok {
				body = []byte(fmt.Sprintf(`{"code":%s}`, fzJSONStr(w.codeFor(o.m, o.actor, 0))))
			}
		}
	case "code-replay":
		// anti-replay disabled: the stored last step is wound back before each call
		exec("UPDATE mfa_secrets SET last_used_step = 0")
	case "code-unchecked":
		// any code is replaced by the actor's own valid one: a wrong code authorises
		if o.op.kind == fzApprove || o.op.kind == fzRequest {
			s := strings.Replace(string(body), fzJSONStr(w.codeFor(o.m, o.actor, o.op.code)), fzJSONStr(w.codeFor(o.m, o.actor, 0)), 1)
			body = []byte(s)
		}
	}
	rq := httptest.NewRequest(method, "http://kx.test"+path, bytes.NewReader(body))
	rq.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	w.router.ServeHTTP(rec, rq)
	status, resp := rec.Code, rec.Body.String()
	// post-call mutations
	ok2xx := status == http.StatusOK || status == http.StatusCreated
	switch w.mutant {
	case "replay-ok":
		// the replay is accepted and the row is put back as it was, so only the
		// single-use rule (not the row-monotone rule) can see it
		if r, ok := o.before.reqs[idv]; o.op.kind == fzApprove && ok && r.Status == models.MFAResetStatusApproved {
			exec("UPDATE mfa_reset_requests SET status = ?, decided_by = ?, decided_at = ? WHERE id = ?", r.Status, r.DecidedBy, r.DecidedAt, idv)
		}
	case "cancel-resets":
		if o.op.kind == fzCancel && ok2xx {
			if r, ok := o.before.reqs[idv]; ok {
				exec("UPDATE users SET mfa_enabled = 0 WHERE id = ?", r.TargetUserID)
			}
		}
	case "audit-dropped":
		if o.op.kind == fzApprove && ok2xx {
			exec("DELETE FROM audit_events WHERE event_type = 'mfa.reset'")
		}
	case "wrong-target":
		if o.op.kind == fzApprove && ok2xx {
			exec("UPDATE users SET mfa_enrolment_required = 1 WHERE id = ?", w.n.ID)
		}
	case "otp-in-audit":
		if o.op.kind == fzApprove && ok2xx {
			var env struct {
				Data struct {
					OTP string `json:"one_time_password"`
				} `json:"data"`
			}
			_ = json.Unmarshal([]byte(resp), &env)
			exec("INSERT INTO audit_events (event_type, description, success, event_time) VALUES ('mfa.reset_approved', ?, 1, ?)", "otp "+env.Data.OTP, w.clock.now)
		}
	case "dup-pending":
		if o.op.kind == fzRequest && status == http.StatusCreated {
			exec("INSERT INTO mfa_reset_requests (target_user_id, requested_by, reason, verified_by, status, created_at, expires_at) SELECT target_user_id, requested_by, reason, verified_by, status, created_at, expires_at FROM mfa_reset_requests WHERE id = (SELECT MAX(id) FROM mfa_reset_requests)")
		}
	case "list-500":
		if o.op.kind == fzList {
			status = http.StatusInternalServerError
		}
	}
	return status, resp
}

// fzReqEq compares two stored request rows by value (DecidedAt is a pointer).
func fzReqEq(a, b models.MFAResetRequest) bool {
	da, db := a.DecidedAt, b.DecidedAt
	a.DecidedAt, b.DecidedAt = nil, nil
	if (da == nil) != (db == nil) || (da != nil && !da.Equal(*db)) {
		return false
	}
	return a.ID == b.ID && a.TargetUserID == b.TargetUserID && a.RequestedBy == b.RequestedBy && a.Reason == b.Reason && a.VerifiedBy == b.VerifiedBy &&
		a.Evidence == b.Evidence && a.Status == b.Status && a.CreatedAt.Equal(b.CreatedAt) && a.ExpiresAt.Equal(b.ExpiresAt) && a.DecidedBy == b.DecidedBy
}

// fzCodeBodyDecodes: the body is one JSON object whose "code" members (any case) are strings
// or null and nothing but whitespace follows it, i.e. the handler's own strict decode into
// {Code string} can succeed and the call reaches core.
func fzCodeBodyDecodes(body []byte) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return false
	}
	for dec.More() {
		k, err := dec.Token()
		key, isStr := k.(string)
		var raw json.RawMessage
		if err != nil || !isStr || dec.Decode(&raw) != nil {
			return false
		}
		if strings.EqualFold(key, "code") {
			var s *string
			if json.Unmarshal(raw, &s) != nil {
				return false
			}
		}
	}
	t, err := dec.Token()
	if err != nil || t != json.Delim('}') {
		return false
	}
	// data after the object is refused by the strict body reader (#5684) before core runs, so
	// no DENIED audit row is written for it
	return len(bytes.TrimSpace(body[dec.InputOffset():])) == 0
}

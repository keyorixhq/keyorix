package probes

import (
	"encoding/binary"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/keyorixhq/keyorix/internal/auditverify"
	"github.com/keyorixhq/keyorix/internal/core/ports"
	"github.com/keyorixhq/keyorix/internal/fuzzutil/archdiff"
	"github.com/keyorixhq/keyorix/internal/identity"
	"github.com/keyorixhq/keyorix/internal/keyfiles"
	"github.com/keyorixhq/keyorix/internal/logging"
	"github.com/keyorixhq/keyorix/internal/netutil"
	"github.com/keyorixhq/keyorix/internal/recoverykey"
	"github.com/keyorixhq/keyorix/internal/secrettemplate"
	"github.com/keyorixhq/keyorix/internal/secrettemplate/yamlescape"
)

// resolver is a pure, total Resolver: the value depends only on the reference name.
func resolver(name string) (string, error) {
	if strings.HasPrefix(name, "missing") {
		return "", errors.New("not found")
	}
	return "v<" + name + ">\"'\n", nil
}

func ownProbes() []archdiff.Probe {
	return []archdiff.Probe{
		{
			Target:  "recoverykey.hash-verify",
			Corpora: []string{"internal/recoverykey/testdata/fuzz/FuzzHashAndVerify"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				raw := s.Str(0)
				n := recoverykey.Normalize(raw)
				h := recoverykey.Hash(raw)
				o.Str(n)
				o.Str(h)
				o.Bool(recoverykey.Verify(raw, h))
				o.Str(recoverykey.HashNormalized([]byte(n)))
			},
		},
		{
			Target:  "identity.fold",
			Corpora: []string{"internal/identity/testdata/fuzz/FuzzIdentityFoldVsPrecis"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				for i := range 2 {
					raw := s.Str(i)
					fn, err := identity.NewFoldedName(raw)
					o.Err(err)
					if err == nil {
						o.Str(fn.Folded())
					}
					an, err := identity.NewAddressName(raw)
					o.Err(err)
					if err == nil {
						o.Str(an.String())
					}
					o.Str(identity.FoldForSearch(raw))
					o.Str(identity.FoldProjectName(raw))
				}
			},
		},
		{
			Target:  "keyfiles.load-manifest",
			Corpora: []string{"internal/keyfiles/testdata/fuzz/FuzzManifestRoundTrip"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				dir, err := os.MkdirTemp("", "archdiff-*")
				if err != nil {
					panic(err)
				}
				defer func() { _ = os.RemoveAll(dir) }()
				dir = filepath.Clean(dir)
				p := filepath.Join(dir, "keyset.manifest.json")
				if err := os.WriteFile(p, s.Bytes(0), 0o600); err != nil {
					panic(err)
				}
				m, err := keyfiles.LoadManifest(p)
				// the error text names the temporary directory: mask it
				if err != nil {
					o.Str(archdiff.MaskErrText(strings.ReplaceAll(err.Error(), dir, "<dir>")))
				} else {
					o.Nil()
				}
				o.Any(m)
			},
		},
		{
			Target: "keyfiles.safe-path-hash",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				clean, err := keyfiles.SafePath("seed", s.Str(0))
				o.Str(clean)
				o.Err(err)
				o.Str(keyfiles.HashBytes(s.Bytes(0)))
			},
		},
		{
			Target:  "ports.unwrap-notification-url",
			Corpora: []string{"internal/core/ports/testdata/fuzz/FuzzNotificationChannelURL"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				stored := append([]byte{byte(s.Arg(0).U)}, s.Bytes(1)...) // #nosec G115 -- a seed byte, truncation is the probed behaviour
				if len(s.Args) < 2 {
					stored = s.Bytes(0)
				}
				tag, payload, err := ports.UnwrapNotificationChannelURL(stored)
				o.Uint(uint64(tag))
				o.Bytes(payload)
				o.Err(err)
			},
		},
		{
			Target:  "logging.redact",
			Corpora: []string{"internal/logging/testdata/fuzz/FuzzLogRedaction"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				o.Str(logging.Redact(s.Str(0)))
				o.Str(logging.SanitizeID(s.Str(0)))
			},
		},
		{
			Target:  "secrettemplate.render",
			Corpora: []string{"internal/secrettemplate/testdata/fuzz/FuzzSecretTemplateRenderStructure"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				t := s.Str(0)
				out, err := secrettemplate.Render(t, resolver)
				o.Str(out)
				o.Err(err)
				out, err = secrettemplate.RenderJSON(t, resolver)
				o.Str(out)
				o.Err(err)
				refs, err := secrettemplate.References(t)
				o.Any(refs)
				o.Err(err)
				o.Str(secrettemplate.EscapeJSONString(t))
			},
		},
		{
			Target:  "yamlescape.render",
			Corpora: []string{"internal/secrettemplate/testdata/fuzz/FuzzSecretTemplateRenderStructure"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				t := s.Str(0)
				o.Str(yamlescape.EscapeYAMLString(t))
				out, err := yamlescape.RenderYAML(t, resolver)
				o.Str(out)
				o.Err(err)
			},
		},
		{
			Target: "auditverify.parse-seals",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				seals, err := auditverify.ParseSeals(s.Str(0))
				o.Any(seals)
				o.Err(err)
			},
		},
		{
			Target: "auditverify.parse-high-water",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				cp, sig, ok := auditverify.ParseHighWater(s.Str(0))
				o.Any(cp)
				o.Str(sig)
				o.Bool(ok)
				if ok {
					o.Str(auditverify.EncodeHighWater(cp, sig))
				}
			},
		},
		{
			Target: "auditverify.parse-retention-anchor",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				a, ok := auditverify.ParseRetentionAnchorValue(s.Str(0))
				o.Any(a)
				o.Bool(ok)
				id, prev, entry, kv, sig, ok2 := auditverify.ParseRetentionAnchor(s.Str(0))
				o.Uint(id)
				o.Str(prev)
				o.Str(entry)
				o.Str(kv)
				o.Str(sig)
				o.Bool(ok2)
			},
		},
		{
			Target: "auditverify.parse-key-transitions",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				kt, err := auditverify.ParseKeyTransitions(s.Str(0))
				o.Any(kt)
				o.Err(err)
			},
		},
		{
			Target: "auditverify.parse-anchor-bundle",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b, err := auditverify.ParseExternalAnchorBundle(s.Bytes(0))
				o.Any(b)
				o.Err(err)
			},
		},
		{
			Target: "auditverify.deployment-id",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				o.Bool(auditverify.ValidDeploymentID(s.Str(0)))
				o.Str(auditverify.DeploymentFingerprint(s.Str(0)))
			},
		},
		{
			Target: "auditverify.retention-anchor-sign",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b := s.Bytes(0)
				id := uint64(len(b)) * 0x0101010101010101
				o.Str(auditverify.SignRetentionAnchorV2(id, "p"+s.Str(0), "e", int64(len(b))-5, "v1", b))
				o.Str(auditverify.SignRetentionAnchorV3("dep", id, "p", "e"+s.Str(0), int64(id>>33), "v1", b))
			},
		},
		{
			Target: "auditverify.entry-hash",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				b := s.Bytes(0)
				var pad [16]byte
				copy(pad[:], b)
				id := binary.BigEndian.Uint64(pad[:8])
				uid := binary.LittleEndian.Uint64(pad[8:])
				ok := len(b)%2 == 0
				row := &auditverify.AuditEventRow{
					ID: id, EventType: s.Str(0), UserID: &uid, IPAddress: "10.0.0.1",
					Description: s.Str(0), Success: &ok,
					EventTime: time.Unix(int64(id>>20), int64(uid>>40)).UTC(),
					Diff:      s.Str(0), ActorType: "user",
				}
				o.Str(auditverify.ComputeEntryHash(row, "prev"))
				o.Str(auditverify.ComputeEntryHashPre1452(row, "prev"))
				o.Bool(auditverify.EntryHashMatchesAnyKnownEncoding(row))
			},
		},
		{
			Target: "auditverify.derive-manifest-key",
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				key, id, err := auditverify.DeriveBackupManifestKey(s.Bytes(0))
				o.Bytes(key)
				o.Str(id)
				o.Err(err)
			},
		},
		{
			Target:  "netutil.ip-classify",
			Corpora: []string{"internal/netutil/testdata/fuzz/FuzzSSRFGuardDifferential"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				for i := range max(1, min(len(s.Args), 2)) {
					ip := net.ParseIP(strings.TrimSpace(s.Str(i)))
					if ip == nil && (len(s.Bytes(i)) == 4 || len(s.Bytes(i)) == 16) {
						ip = net.IP(s.Bytes(i))
					}
					o.Bool(ip != nil)
					if ip == nil {
						continue
					}
					o.Bool(netutil.IsPrivateOrLinkLocal(ip))
					o.Bool(netutil.IsPrivateOrLinkLocalExceptLoopback(ip))
					o.Bool(netutil.IsLinkLocal(ip))
					o.Str(ip.String())
					o.Str(netutil.EmbeddedIPv4(ip).String())
				}
			},
		},
		{
			Target:  "netutil.redact-url",
			Corpora: []string{"internal/netutil/testdata/fuzz/FuzzSSRFGuardDifferential"},
			Run: func(s *archdiff.Seed, o *archdiff.Observer) {
				o.Str(netutil.RedactURLHost(s.Str(0)))
				// Hostnames are never passed to the validators: they would resolve
				// them, and a DNS answer depends on the host's resolver, not on the
				// architecture.
				if resolvesWithoutLookup(s.Str(0)) {
					o.Err(netutil.ValidateAdminDSNSingleHost(s.Str(0)))
				} else {
					o.Label("hostname-unresolved")
				}
				var hosts []string
				for h := range strings.SplitSeq(s.Str(0), ",") {
					if resolvesWithoutLookup(h) {
						hosts = append(hosts, h)
					} else {
						o.Label("hostname-unresolved")
					}
				}
				o.Err(netutil.ValidateAdminDSNHosts(hosts))
			},
		},
	}
}

// resolvesWithoutLookup reports whether netutil.ValidateAdminDSNSingleHost can
// decide on host without a DNS query: an empty host, an IP literal or a
// zone-qualified IP literal.
func resolvesWithoutLookup(host string) bool {
	h := host
	if hh, _, err := net.SplitHostPort(host); err == nil {
		h = hh
	}
	if strings.Trim(h, "[] \t") == "" {
		return true
	}
	if net.ParseIP(host) != nil {
		return true
	}
	if zoneHost, _, hasZone := strings.Cut(host, "%"); hasZone && net.ParseIP(zoneHost) != nil {
		return true
	}
	return false
}

package admin

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/keyorixhq/keyorix/internal/recoverykey"
)

// requireNoKeyOnScreen fails if any group of key appears in out.
func requireNoKeyOnScreen(t *testing.T, out string, key []byte) {
	t.Helper()
	for i := 0; i+recoverykey.GroupSize <= len(key); i += recoverykey.GroupSize {
		assert.NotContains(t, out, string(key[i:i+recoverykey.GroupSize]), "group %d of the key is on the screen", i/recoverykey.GroupSize+1)
	}
	assert.NotContains(t, out, "▀", "a QR code is on the screen")
}

// ADR-108 Amendment 1, F2: in a container or a Kubernetes pod what the ceremony
// prints goes to the container log, and the working directory is deleted with
// the container. With a terminal, the ceremony shows neither the key nor its
// QR code, offers no default save path, refuses a relative one, and refuses
// to go on without a saved sheet. Without a sheet the run ends with nothing
// stored, nothing written under the working directory, and the old key valid.
func TestRotateCeremony_Container_NoMountedPath_KeyNeverShownStoresNothing(t *testing.T) {
	for _, tc := range []struct {
		name  string
		enter func(t *testing.T)
	}{
		{"docker or podman", func(t *testing.T) { setInContainer(t, true) }},
		{"kubernetes pod", func(t *testing.T) {
			setInContainer(t, false)
			t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newCeremonyEnv(t)
			tc.enter(t)
			key, _ := pinCeremonyKey(t)
			wd := t.TempDir()
			chdirTest(t, wd)

			out, err := rotateOnFakeTerminal(t, "q\nc\ns\n\ns\nsheet.txt\nc\n")
			require.Error(t, err, "output:\n%s", out)
			assert.Equal(t, 1, exitCodeOf(err))

			requireNoKeyOnScreen(t, out, key)
			assert.Contains(t, out, "the key and its QR code are not shown")
			assert.Contains(t, out, "No QR code in a container")
			assert.Contains(t, out, "Save the sheet first (s): it is the only copy of the key.")
			assert.Contains(t, out, "Not saved: no path given.")
			assert.Contains(t, out, "Not saved: sheet.txt is relative, so it is inside the container and deleted with it.")
			assert.Contains(t, out, "docker compose run --rm -v /media/usb/keyorix:/recovery backend ./keyorix-server admin recovery-key rotate")
			assert.NotContains(t, out, "Saved ")
			assert.Contains(t, out, "Stopped: nothing was changed.")

			entries, err := os.ReadDir(wd)
			require.NoError(t, err)
			assert.Empty(t, entries, "the ceremony wrote into the container's working directory")
			env.requireUnchanged(t)
		})
	}
}

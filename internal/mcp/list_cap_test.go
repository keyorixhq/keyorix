package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// countingListReader counts the listings that reached the reader (the server).
type countingListReader struct {
	fakeReader
	mu    sync.Mutex
	lists int
	err   error
}

func (c *countingListReader) ListSecrets(_ context.Context, _, _ string) ([]SecretInfo, bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.lists++
	if c.err != nil {
		return nil, false, c.err
	}
	return []SecretInfo{{Ref: "app/prod/db"}}, false, nil
}

func capListCall(id int) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"keyorix_list_secrets","arguments":{"project":"app"}}}`, id)
}

// INFOSEC-MCP-AUDIT-1: KEYORIX_MCP_MAX_LIST_CALLS bounds the keyorix_list_secrets
// calls one process serves. On main the counter was never incremented, so the
// third call of a cap of 2 still reached the server.
func TestServe_MaxListCallsCapEnforced(t *testing.T) {
	r := &countingListReader{}
	s := NewServer(r, "")
	s.SetMaxListCalls(2)

	resps := run(t, s, capListCall(1), capListCall(2), capListCall(3), capListCall(4))
	require.Len(t, resps, 4)
	assert.NotEqual(t, true, resultMap(t, resps[0])["isError"], "list 1 of 2 must be served")
	assert.NotEqual(t, true, resultMap(t, resps[1])["isError"], "list 2 of 2 must be served")
	for _, i := range []int{2, 3} {
		res := resultMap(t, resps[i])
		assert.Equal(t, true, res["isError"], "list %d must be refused: the cap is exhausted", i+1)
		assert.Equal(t, "session list limit reached (2); start a new session or raise KEYORIX_MCP_MAX_LIST_CALLS",
			res["content"].([]any)[0].(map[string]any)["text"].(string))
	}
	assert.Equal(t, 2, r.lists, "only the calls within the cap reach the server")
}

// A listing the server refuses still uses a slot: the cap bounds the calls sent,
// not only the successful ones.
func TestServe_MaxListCallsCountsFailedCalls(t *testing.T) {
	r := &countingListReader{err: fmt.Errorf("upstream 500")}
	s := NewServer(r, "")
	s.SetMaxListCalls(1)

	resps := run(t, s, capListCall(1), capListCall(2))
	require.Len(t, resps, 2)
	assert.Equal(t, genericListError, resultMap(t, resps[0])["content"].([]any)[0].(map[string]any)["text"])
	assert.Contains(t, resultMap(t, resps[1])["content"].([]any)[0].(map[string]any)["text"], "session list limit reached (1)")
	assert.Equal(t, 1, r.lists)
}

// Concurrent calls cannot both take the last slot (reserve, then compare).
func TestToolListSecrets_MaxListCallsConcurrent(t *testing.T) {
	r := &countingListReader{}
	s := NewServer(r, "")
	s.SetMaxListCalls(5)

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() { s.toolListSecrets(context.Background(), json.RawMessage(`{"project":"app"}`)) })
	}
	wg.Wait()
	assert.Equal(t, 5, r.lists, "exactly the cap reaches the server")
}

// Without a cap (SetMaxListCalls never called) listings are not bounded here.
func TestServe_MaxListCallsUnsetIsUnlimited(t *testing.T) {
	r := &countingListReader{}
	s := NewServer(r, "")
	var msgs []string
	for i := range 150 {
		msgs = append(msgs, capListCall(i+1))
	}
	resps := run(t, s, msgs...)
	require.Len(t, resps, 150)
	for _, resp := range resps {
		assert.NotEqual(t, true, resultMap(t, resp)["isError"])
	}
	assert.Equal(t, 150, r.lists)
}

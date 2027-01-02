package checkbase_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cerberauth/cache-detective/cache/checkbase"
	"github.com/cerberauth/harnessx"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestExchangeProofAndConfirm(t *testing.T) {
	var bodies []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodies = append(bodies, string(body))
		_, _ = w.Write([]byte("answer"))
	}))
	defer server.Close()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, server.URL, strings.NewReader("sent"))
	require.NoError(t, err)
	exchange, err := checkbase.Do(context.Background(), &checkbase.ProbeCtx{}, req)
	require.NoError(t, err)

	confidence, ok := exchange.Confirm(context.Background(), "", func(again checkbase.Exchange) bool { return string(again.Body) == "answer" })
	assert.True(t, ok)
	assert.Empty(t, confidence)
	_, ok = exchange.Confirm(context.Background(), "", func(checkbase.Exchange) bool { return false })
	assert.False(t, ok)
	assert.Equal(t, []string{"sent", "sent", "sent"}, bodies)

	assert.Equal(t, "answer", string(exchange.Proof().ResponseBody))
	assert.Equal(t, "(response body withheld)", string(exchange.Withheld().ResponseBody))

	unsent := checkbase.Exchange{}
	assert.Nil(t, unsent.Proof())
	confidence, ok = unsent.Confirm(context.Background(), "", nil)
	assert.True(t, ok)
	assert.Equal(t, harnessx.ConfidenceFirm, confidence)
}

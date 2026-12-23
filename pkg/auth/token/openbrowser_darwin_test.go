package token

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenBrowser(t *testing.T) {
	forTestMock = true

	const u = "https://example.com/authorize?challenge=a&challenge_method=S256"

	require.NoError(t, OpenBrowser(u, ""))
	assert.Equal(t, "open "+u, mockOpenBrowser)

	require.NoError(t, OpenBrowser(u, "/tmp/open-url"))
	assert.Equal(t, "/tmp/open-url "+u, mockOpenBrowser)
}

package token

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestOpenBrowser(t *testing.T) {
	const u = "https://example.com/authorize?challenge=a&challenge_method=S256"

	cases := []struct {
		name     string
		commands []string
		override string
		want     string
	}{
		{name: "Python", commands: []string{"python", "xdg-open"}, want: "python -m webbrowser " + u},
		{name: "WithoutPython", commands: []string{"xdg-open"}, want: "xdg-open " + u},
		{name: "Override", commands: []string{"python", "xdg-open"}, override: "/tmp/open-url", want: "/tmp/open-url " + u},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			forTestMock = true
			setCommands(t, tc.commands...)

			require.NoError(t, OpenBrowser(u, tc.override))
			assert.Equal(t, tc.want, mockOpenBrowser)
		})
	}

	t.Run("CommandNotFound", func(t *testing.T) {
		forTestMock = false
		t.Cleanup(func() { forTestMock = true })
		setCommands(t)

		err := OpenBrowser(u, "")
		require.ErrorIs(t, err, exec.ErrNotFound)
		assert.ErrorContains(t, err, "xdg-open")
	})
}

// setCommands makes PATH contain only the given commands.
func setCommands(t *testing.T, commands ...string) {
	t.Helper()

	dir := t.TempDir()
	for _, v := range commands {
		require.NoError(t, os.WriteFile(filepath.Join(dir, v), []byte("#!/bin/sh\n"), 0755))
	}
	t.Setenv("PATH", dir)
}

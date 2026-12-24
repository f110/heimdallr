package token

import "os/exec"

func OpenBrowser(u, commandOverride string) error {
	if commandOverride != "" {
		return execCommand(commandOverride, u)
	}
	if _, err := exec.LookPath("python"); err != nil {
		return execCommand("xdg-open", u)
	}
	return execCommand("python", "-m", "webbrowser", u)
}

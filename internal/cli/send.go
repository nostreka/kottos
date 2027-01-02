package cli

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/nostreka/kottos/internal/redact"
	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/worktree"
)

// checkSend refuses what the policy of this machine does not let out. It always
// reads the default policy, because --policy names one on the host. req is nil
// for a snapshot without a command.
func checkSend(ctx context.Context, host string, s *worktree.Snapshot, req *runRequest) error {
	policy, err := sandbox.LoadPolicy("")
	if err != nil {
		return err
	}
	if policy.Send == nil {
		return nil
	}
	refuse := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s. Nothing was sent, see \"send\" in %s", sandbox.ErrDenied, fmt.Sprintf(format, args...), policy.SourcePath)
	}
	if !slices.Contains(policy.Send.Hosts, host) {
		return refuse("files must not go to %s", host)
	}
	projects, err := s.Projects(ctx)
	if err != nil {
		return err
	}
	for _, project := range projects {
		if !policy.Send.AllowsProject(project) {
			return refuse("files of %s must not leave this machine", project)
		}
	}
	if req == nil {
		return nil
	}
	secrets := redact.New()
	for name, value := range req.Env {
		if redact.IsSensitiveKey(name) || secrets.Text(value) != value {
			return refuse("variable %s seems to hold a secret", name)
		}
	}
	if line := strings.Join(req.Command, " "); secrets.Text(line) != line {
		return refuse("the command seems to contain a secret")
	}
	return nil
}

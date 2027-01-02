package cli

import (
	"context"
	"fmt"
	"strconv"

	"github.com/nostreka/kottos/internal/session"
	"github.com/nostreka/kottos/internal/worktree"
)

func takeSnapshot(ctx context.Context, flags parsedFlags) (*worktree.Snapshot, error) {
	if len(flags.Args) > 1 || flags.Out == "" {
		return nil, fmt.Errorf("%w: usage: kottos snapshot [<dir>] --out <dir> [--max-bytes <n>] [--host <destination>] [--json]", session.ErrInvalidOption)
	}
	dir := "."
	if len(flags.Args) == 1 {
		dir = flags.Args[0]
	}
	maxBytes, err := parseMaxBytes(flags)
	if err != nil {
		return nil, err
	}
	return worktree.Take(ctx, dir, maxBytes)
}

func parseMaxBytes(flags parsedFlags) (int64, error) {
	if flags.MaxBytes == "" {
		return worktree.DefaultMaxBytes, nil
	}
	n, err := strconv.ParseInt(flags.MaxBytes, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("%w: invalid --max-bytes %q: expected positive integer", session.ErrInvalidOption, flags.MaxBytes)
	}
	return n, nil
}

func runSnapshot(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	s, err := takeSnapshot(ctx, flags)
	if err == nil {
		defer s.Close()
		err = s.Copy(ctx, flags.Out)
	}
	if err != nil {
		return writeError(streams, flags.JSON, "snapshot", reqID, errorCode(err), err)
	}
	return writeResult(streams, flags.JSON, jsonEnvelope{OK: true, RequestID: reqID, Command: "snapshot", Snapshot: s})
}

// snapshot copies a worktree of this machine to the host.
func (c hostClient) snapshot(ctx context.Context) (jsonEnvelope, error) {
	s, err := takeSnapshot(ctx, c.flags)
	if err != nil {
		return jsonEnvelope{}, err
	}
	defer s.Close()
	if err := checkSend(ctx, c.host, s, nil); err != nil {
		return jsonEnvelope{}, err
	}
	c.items = s.Items()
	env, err := c.call(ctx, c.cmd, parsedFlags{Out: c.flags.Out, Digest: s.SHA256}, nil)
	if err != nil {
		return env, err
	}
	s.Path = env.Snapshot.Path
	env.Snapshot = s
	return env, nil
}

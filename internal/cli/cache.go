package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"text/tabwriter"
	"time"

	"github.com/nostreka/kottos/internal/sandbox"
	"github.com/nostreka/kottos/internal/session"
)

// runCacheCommand shows and cleans what `kottos run` keeps for later runs.
func runCacheCommand(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	fail := func(code string, err error) int {
		return writeError(streams, flags.JSON, "cache", reqID, code, err)
	}
	if len(flags.Args) != 1 || flags.Args[0] != "list" && flags.Args[0] != "gc" {
		return fail("invalid_arguments", errors.New("usage: kottos cache list|gc [--max-bytes <n>] [--policy <file>]"))
	}
	policy, err := sandbox.LoadPolicy(flags.Policy)
	if err != nil {
		return fail(errorCode(err), err)
	}
	limits := policy.Cache.WithDefaults()
	if flags.MaxBytes != "" {
		if limits.MaxBytes, err = strconv.ParseInt(flags.MaxBytes, 10, 64); err != nil || limits.MaxBytes < 0 {
			return fail("invalid_arguments", fmt.Errorf("invalid --max-bytes %q: expected 0 or more", flags.MaxBytes))
		}
	}
	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return fail("state_error", err)
	}
	defer mgr.CloseStore()

	env := jsonEnvelope{OK: true, RequestID: reqID, Command: "cache"}
	if flags.Args[0] == "gc" {
		env.CacheGC, err = mgr.GCCaches(ctx, limits)
	} else {
		var caches []session.Cache
		caches, err = mgr.Caches(ctx)
		env.Caches = &caches
	}
	if err != nil {
		return fail(errorCode(err), err)
	}
	return writeResult(streams, flags.JSON, env)
}

func printCacheResult(w io.Writer, env jsonEnvelope) {
	if env.Caches != nil {
		printCaches(w, *env.Caches, "")
		return
	}
	printCaches(w, env.CacheGC.Removed, "removed")
	fmt.Fprintf(w, "removed:     %d caches\n", len(env.CacheGC.Removed))
	fmt.Fprintf(w, "store_bytes: %d in %d caches\n", env.CacheGC.StoreBytes, len(env.CacheGC.Kept))
	if env.CacheGC.OverBudget {
		fmt.Fprintln(w, "The remaining caches are in use and exceed the limit.")
	}
}

// printCaches writes one line per cache. An empty status shows whether it is used.
func printCaches(w io.Writer, caches []session.Cache, status string) {
	if len(caches) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PROJECT\tOWNER\tTOOLCHAIN\tBYTES\tLAST USED\tSTATUS")
	for _, c := range caches {
		s := status
		if s == "" {
			if s = "unused"; c.InUse {
				s = "in use"
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", c.Project, c.Owner, c.Toolchain, c.Bytes, c.UsedAt.Format(time.RFC3339), s)
	}
	_ = tw.Flush()
}

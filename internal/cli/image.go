package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/nostreka/kottos/internal/session"
)

func runImage(ctx context.Context, flags parsedFlags, reqID string, streams IO) int {
	fail := func(code string, err error) int {
		return writeError(streams, flags.JSON, "image", reqID, code, err)
	}
	usage := func(text string) int {
		return fail("invalid_arguments", errors.New("usage: kottos image "+text))
	}
	if len(flags.Args) == 0 {
		return usage("add|promote|list|gc ...")
	}
	sub, args := flags.Args[0], flags.Args[1:]
	var maxBytes int64
	switch sub {
	case "add":
		if len(args) != 1 {
			return usage("add <dir>")
		}
	case "promote":
		if len(args) != 1 || !strings.Contains(args[0], "@") {
			return usage("promote <name>@<id> [--if-latest <id>|none]")
		}
	case "list":
		if len(args) > 1 {
			return usage("list [<name>]")
		}
	case "gc":
		if len(args) != 0 {
			return usage("gc [--max-bytes <n>]")
		}
		if flags.MaxBytes != "" {
			n, err := strconv.ParseInt(flags.MaxBytes, 10, 64)
			if err != nil || n <= 0 {
				return fail("invalid_arguments", fmt.Errorf("invalid --max-bytes %q: expected positive integer", flags.MaxBytes))
			}
			maxBytes = n
		}
	default:
		return usage("add|promote|list|gc ...")
	}

	mgr, err := openManager(flags.StateDir)
	if err != nil {
		return fail("state_error", err)
	}
	defer mgr.CloseStore()

	env := jsonEnvelope{OK: true, RequestID: reqID, Command: "image"}
	switch sub {
	case "add":
		env.Image, env.Reused, err = mgr.AddImage(ctx, args[0])
	case "promote":
		env.Image, err = mgr.PromoteImage(ctx, args[0], flags.IfLatest)
	case "list":
		var images []session.Image
		images, err = mgr.Images(ctx, strings.Join(args, ""))
		env.Images = &images
	case "gc":
		env.GC, err = mgr.GCImages(ctx, maxBytes)
	}
	if err != nil {
		return fail(errorCode(err), err)
	}
	if flags.JSON {
		return writeJSON(streams.Out, env)
	}

	switch {
	case env.Image != nil:
		printImages(streams.Out, []session.Image{*env.Image}, "")
	case env.Images != nil:
		printImages(streams.Out, *env.Images, "")
	case env.GC != nil:
		printImages(streams.Out, env.GC.Removed, "removed")
		fmt.Fprintf(streams.Out, "removed:     %d images, %d leftovers\n", len(env.GC.Removed), env.GC.Leftovers)
		fmt.Fprintf(streams.Out, "freed_bytes: %d\n", env.GC.FreedBytes)
		fmt.Fprintf(streams.Out, "store_bytes: %d in %d images\n", env.GC.StoreBytes, len(env.GC.Kept))
		if env.GC.OverBudget {
			fmt.Fprintf(streams.Out, "The remaining images are in use, latest or previous, and exceed --max-bytes.\n")
		}
	}
	fmt.Fprintf(streams.Out, "request_id: %s\n", reqID)
	return 0
}

// printImages writes one line per image. An empty status shows what uses it.
func printImages(w io.Writer, images []session.Image, status string) {
	if len(images) == 0 {
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "IMAGE\tBYTES\tSTATUS")
	for _, img := range images {
		s := status
		if s == "" {
			s = strings.Join(append(append([]string{}, img.Channels...), img.Sessions...), ", ")
		}
		if s == "" {
			s = "unused"
		}
		fmt.Fprintf(tw, "%s@%s\t%d\t%s\n", img.Name, img.ID, img.Bytes, s)
	}
	_ = tw.Flush()
}

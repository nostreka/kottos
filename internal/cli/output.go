package cli

import (
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/nostreka/kottos/internal/session"
)

// writeResult prints a successful result as JSON or text.
func writeResult(streams IO, asJSON bool, env jsonEnvelope) int {
	if asJSON {
		return writeJSON(streams.Out, env)
	}
	switch env.Command {
	case "version":
		fmt.Fprintf(streams.Out, "kottos %s (commit %s, protocol v%d, profile contract v%d, source %s)\n",
			env.Build.Version, env.Build.Commit, env.Build.ProtocolVersion, env.Build.ProfileVersion, env.Build.SourceRepo)
		return 0
	case "open", "connect":
		printOpened(streams.Out, *env.Session, env.Reused)
	case "status":
		if env.Session != nil {
			printSessionDetail(streams.Out, *env.Session, env.RequestID)
			return 0
		}
		if len(*env.Sessions) == 0 {
			fmt.Fprintf(streams.Out, "No active sessions. (request_id: %s)\n", env.RequestID)
			return 0
		}
		printSessions(streams.Out, *env.Sessions)
		if env.Host != "" {
			fmt.Fprintf(streams.Out, "host: %s\n", env.Host)
		}
	case "close":
		printClosed(streams.Out, *env.Session, env.AlreadyClosed)
	case "evidence":
		switch {
		case env.Evidence != nil:
			printEvidenceReport(streams.Out, *env.Evidence, env.RequestID)
			return 0
		case env.Logs != nil:
			fmt.Fprint(streams.Out, *env.Logs)
			if *env.Logs != "" && !strings.HasSuffix(*env.Logs, "\n") {
				fmt.Fprintln(streams.Out)
			}
			return 0
		case env.Export != nil:
			res := env.Export
			fmt.Fprintf(streams.Out, "exported:   %s (%s)\n", res.OutputPath, res.Format)
			fmt.Fprintf(streams.Out, "files:      %d (%d bytes)\n", res.FilesCount, res.TotalBytes)
			fmt.Fprintf(streams.Out, "session:    %s (%s, outcome=%s)\n", res.Report.SessionID, res.Report.State, res.Report.Outcome)
		default:
			for _, a := range env.Artifacts {
				fmt.Fprintf(streams.Out, "added %s: %s (%d bytes, sha256=%s)\n", a.Kind, a.Path, a.SizeBytes, a.SHA256)
			}
		}
	case "snapshot":
		s := env.Snapshot
		fmt.Fprintf(streams.Out, "snapshot:   %s\n", s.Path)
		if env.Host != "" {
			fmt.Fprintf(streams.Out, "host:       %s\n", env.Host)
		}
		fmt.Fprintf(streams.Out, "source:     %s\n", s.Source)
		if s.Head != "" {
			fmt.Fprintf(streams.Out, "head:       %s\n", s.Head)
		}
		fmt.Fprintf(streams.Out, "files:      %d (%d bytes)\n", s.Files, s.Bytes)
		fmt.Fprintf(streams.Out, "sha256:     %s\n", s.SHA256)
	case "cache":
		printCacheResult(streams.Out, env)
	case "image":
		printImageResult(streams.Out, env)
	}
	fmt.Fprintf(streams.Out, "request_id: %s\n", env.RequestID)
	return 0
}

func printOpened(w io.Writer, s session.Session, reused bool) {
	statusNote := "opened"
	if reused {
		statusNote = "reused"
	}
	fmt.Fprintf(w, "session:    %s (%s)\n", s.ID, statusNote)
	printHost(w, s)
	fmt.Fprintf(w, "state:      %s\n", s.State)
	if s.Slot > 0 {
		fmt.Fprintf(w, "slot:       %d\n", s.Slot)
	}
	if s.Owner != "" {
		fmt.Fprintf(w, "owner:      %s\n", s.Owner)
	}
	fmt.Fprintf(w, "profile:    %s (v%d)\n", formatProfileRef(s), s.ProfileVersion)
	if s.Endpoint != "" {
		fmt.Fprintf(w, "endpoint:   %s\n", s.Endpoint)
	}
	if s.Network != "" {
		fmt.Fprintf(w, "network:    %s\n", s.Network)
	}
	if s.VolumeDir != "" {
		fmt.Fprintf(w, "volume:     %s\n", s.VolumeDir)
	}
	if s.ArtifactsDir != "" {
		fmt.Fprintf(w, "artifacts:  %s\n", s.ArtifactsDir)
	}
	if s.Overlay != "" {
		fmt.Fprintf(w, "overlay:    %s\n", s.Overlay)
	}
	if s.ExpiresAt != nil {
		fmt.Fprintf(w, "expires_at: %s\n", s.ExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "pid:        %d\n", s.PID)
	fmt.Fprintf(w, "log:        %s\n", s.LogPath)
}

// printHost says where a session on another machine runs.
func printHost(w io.Writer, s session.Session) {
	if s.Host != "" {
		fmt.Fprintf(w, "host:       %s\n", s.Host)
	}
	if s.Tunnel != "" {
		fmt.Fprintf(w, "tunnel:     %s\n", s.Tunnel)
	}
}

func printSessions(w io.Writer, sessions []session.Session) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "SESSION\tSLOT\tSTATE\tOWNER\tPROFILE\tENDPOINT\tPID\tREQUEST_ID")
	for _, s := range sessions {
		slotStr := "-"
		if s.Slot > 0 {
			slotStr = strconv.Itoa(s.Slot)
		}
		endpoint := s.Endpoint
		if s.Tunnel == tunnelDown {
			endpoint += " (no tunnel)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%d\t%s\n",
			s.ID, slotStr, s.State, s.Owner, formatProfileRef(s), endpoint, s.PID, s.RequestID)
	}
	_ = tw.Flush()
}

func printClosed(w io.Writer, s session.Session, already bool) {
	note := "closed"
	if already {
		note = "already closed"
	}
	fmt.Fprintf(w, "session:    %s (%s)\n", s.ID, note)
	fmt.Fprintf(w, "state:      %s\n", s.State)
	if s.Outcome != "" {
		fmt.Fprintf(w, "outcome:    %s\n", s.Outcome)
	}
	if s.EvidenceExpiresAt != nil && !s.EvidenceExpired {
		fmt.Fprintf(w, "evidence_until: %s\n", s.EvidenceExpiresAt.UTC().Format(time.RFC3339))
	}
}

func formatProfileRef(s session.Session) string {
	if s.ProfileChannel != "" {
		return s.ProfileName + "@" + s.ProfileChannel
	}
	return s.ProfileName
}

func printSessionDetail(w io.Writer, s session.Session, reqID string) {
	fmt.Fprintf(w, "session:    %s\n", s.ID)
	printHost(w, s)
	fmt.Fprintf(w, "state:      %s\n", s.State)
	if s.Slot > 0 {
		fmt.Fprintf(w, "slot:       %d\n", s.Slot)
	}
	if s.Owner != "" {
		fmt.Fprintf(w, "owner:      %s\n", s.Owner)
	}
	fmt.Fprintf(w, "profile:    %s (v%d)\n", formatProfileRef(s), s.ProfileVersion)
	if s.Endpoint != "" {
		fmt.Fprintf(w, "endpoint:   %s\n", s.Endpoint)
	}
	if s.Network != "" {
		fmt.Fprintf(w, "network:    %s\n", s.Network)
	}
	if s.VolumeDir != "" {
		fmt.Fprintf(w, "volume:     %s\n", s.VolumeDir)
	}
	if s.ArtifactsDir != "" {
		fmt.Fprintf(w, "artifacts:  %s\n", s.ArtifactsDir)
	}
	if s.Outcome != "" {
		fmt.Fprintf(w, "outcome:    %s\n", s.Outcome)
	}
	if s.EvidenceExpiresAt != nil && !s.EvidenceExpired {
		fmt.Fprintf(w, "evidence_until: %s\n", s.EvidenceExpiresAt.UTC().Format(time.RFC3339))
	}
	if s.Overlay != "" {
		fmt.Fprintf(w, "overlay:    %s\n", s.Overlay)
	}
	if s.ExpiresAt != nil {
		fmt.Fprintf(w, "expires_at: %s\n", s.ExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "pid:        %d\n", s.PID)
	fmt.Fprintf(w, "log:        %s\n", s.LogPath)
	fmt.Fprintf(w, "opened_by:  %s\n", s.RequestID)
	fmt.Fprintf(w, "request_id: %s\n", reqID)
}

func printEvidenceReport(w io.Writer, r session.EvidenceReport, reqID string) {
	fmt.Fprintf(w, "session:        %s\n", r.SessionID)
	fmt.Fprintf(w, "state:          %s\n", r.State)
	fmt.Fprintf(w, "outcome:        %s\n", r.Outcome)
	if r.Summary != "" {
		fmt.Fprintf(w, "summary:        %s\n", r.Summary)
	}
	if r.KottosVersion != "" {
		fmt.Fprintf(w, "kottos_version: %s\n", r.KottosVersion)
	}
	fmt.Fprintf(w, "profile:        %s (v%d, sha256=%s)\n", r.Profile.Name, r.Profile.Version, r.Profile.SHA256)
	if r.Overlay != nil {
		fmt.Fprintf(w, "overlay:        %s (sha256=%s)\n", r.Overlay.Path, r.Overlay.SHA256)
	}
	fmt.Fprintf(w, "opened_by:      %s\n", r.RequestID)
	if r.CloseRequestID != "" {
		fmt.Fprintf(w, "closed_by:      %s\n", r.CloseRequestID)
	}
	fmt.Fprintf(w, "duration_ms:    %d (startup_ms=%d)\n", r.Timings.DurationMS, r.Timings.StartupMS)
	if r.Timings.EvidenceExpiresAt != nil {
		fmt.Fprintf(w, "expires_at:     %s\n", r.Timings.EvidenceExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(w, "log:            %d bytes, %d lines (redacted)\n", r.Log.SizeBytes, r.Log.Lines)
	fmt.Fprintf(w, "artifacts:      %d (%d screenshots)\n", r.ArtifactsCount, r.ScreenshotsCount)
	for _, a := range r.Artifacts {
		fmt.Fprintf(w, "  - [%s] %s (%d bytes, sha256=%s)\n", a.Kind, a.Path, a.SizeBytes, a.SHA256)
	}
	fmt.Fprintf(w, "request_id:     %s\n", reqID)
}

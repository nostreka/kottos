package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/nostreka/kottos/internal/profile"
)

// Request describes an environment before its boundaries are checked.
type Request struct {
	Profile *profile.Profile
	Policy  *Policy
	// Overlay is a path that the caller, not the project, chose to expose.
	Overlay string
	// StateDir holds Kottos records and must stay out of the environment's reach.
	StateDir string
	// ReadOnlyProject withholds write access to the project directory.
	ReadOnlyProject bool
}

// Plan is the access an environment gets. Everything else stays out of reach.
type Plan struct {
	command     []string
	workdir     string
	mounts      []mount
	tools       []tool
	hostNetwork   bool
	resources     profile.Resources
	deadline      time.Time
	redactSecrets []string
}

type mount struct {
	path  string
	write bool
}

// tool makes the executable at target available as /usr/bin/<name>.
type tool struct {
	name   string
	target string
}

// NewPlan checks a request against the policy. It starts nothing, so a refusal
// leaves nothing to clean up.
func NewPlan(req Request) (*Plan, error) {
	policy := req.Policy
	if policy == nil {
		policy = &Policy{Version: PolicyVersion}
	}
	p := req.Profile
	plan := &Plan{command: slices.Clone(p.Command)}

	projectDir, err := realPath(filepath.Dir(p.SourcePath))
	if err != nil {
		return nil, fmt.Errorf("%w: project directory: %v", ErrDenied, err)
	}
	if err := checkImplicitGrant(projectDir); err != nil {
		return nil, fmt.Errorf("%w: project directory: %v", ErrDenied, err)
	}
	plan.addMount(projectDir, !req.ReadOnlyProject)

	if req.Overlay != "" {
		overlay, err := realPath(req.Overlay)
		if err != nil {
			return nil, fmt.Errorf("%w: overlay: %v", ErrDenied, err)
		}
		if err := checkImplicitGrant(overlay); err != nil {
			return nil, fmt.Errorf("%w: overlay: %v", ErrDenied, err)
		}
		plan.addMount(overlay, false)
	}

	for _, f := range p.Permissions.Files {
		if err := plan.addFile(f, projectDir, policy); err != nil {
			return nil, err
		}
	}

	if plan.workdir, err = realPath(p.ResolvedWorkdir); err != nil {
		return nil, fmt.Errorf("%w: workdir: %v", ErrDenied, err)
	}
	if !plan.covers(plan.workdir, false) {
		return nil, fmt.Errorf("%w: workdir %s is outside the project directory %s", ErrDenied, plan.workdir, projectDir)
	}

	if p.Permissions.Network == profile.NetworkHost {
		if policy.Network != profile.NetworkHost {
			return nil, fmt.Errorf("%w: the profile requests the host network, which the policy does not allow", ErrDenied)
		}
		plan.hostNetwork = true
	}

	if plan.resources, err = limitResources(p.Permissions.Resources, policy.Resources); err != nil {
		return nil, err
	}

	names := slices.Clone(p.Permissions.Tools)
	if !strings.Contains(p.Command[0], "/") {
		names = append(names, p.Command[0])
	} else {
		path := p.Command[0]
		if !filepath.IsAbs(path) {
			path = filepath.Join(plan.workdir, path)
		}
		if err := plan.addTool("", path, policy); err != nil {
			return nil, err
		}
		plan.command[0] = path
	}
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		path, err := exec.LookPath(name)
		if err != nil {
			return nil, fmt.Errorf("%w: tool %q: %v", ErrDenied, name, err)
		}
		if err := plan.addTool(name, path, policy); err != nil {
			return nil, err
		}
	}

	// A writable policy or session record would let a project change its own
	// boundaries or the records of other sessions.
	for what, path := range map[string]string{"policy": policy.SourcePath, "state directory": req.StateDir} {
		if path == "" {
			continue
		}
		real, err := realPath(path)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", ErrDenied, what, err)
		}
		if plan.covers(real, true) {
			return nil, fmt.Errorf("%w: the %s %s would be writable by the environment, keep it outside the project", ErrDenied, what, real)
		}
	}

	// Mount parents first so that a nested mount keeps its own access mode.
	slices.SortFunc(plan.mounts, func(a, b mount) int { return strings.Compare(a.path, b.path) })
	return plan, nil
}

// Resources returns the effective resource limits enforced for this plan.
func (plan *Plan) Resources() profile.Resources {
	return plan.resources
}

// Network returns the effective network mode ("loopback" or "host").
func (plan *Plan) Network() string {
	if plan.hostNetwork {
		return profile.NetworkHost
	}
	return profile.NetworkLoopback
}

// SetDeadline configures a hard expiration timestamp enforced inside the sandbox init process.
func (plan *Plan) SetDeadline(deadline time.Time) {
	plan.deadline = deadline.UTC()
}

// SetRedactSecrets configures literal secret values to redact from process logs.
func (plan *Plan) SetRedactSecrets(secrets []string) {
	plan.redactSecrets = slices.Clone(secrets)
}

// AddVolume mounts a dedicated per-session writable volume directory into the sandbox.
func (plan *Plan) AddVolume(volumeDir string) error {
	real, err := realPath(volumeDir)
	if err != nil {
		return fmt.Errorf("%w: volume directory: %v", ErrDenied, err)
	}
	if err := checkNeverGranted(real); err != nil {
		return fmt.Errorf("%w: volume directory: %v", ErrDenied, err)
	}
	plan.addMount(real, true)
	slices.SortFunc(plan.mounts, func(a, b mount) int { return strings.Compare(a.path, b.path) })
	return nil
}

// AddArtifacts mounts a dedicated per-session writable artifacts directory into the sandbox.
func (plan *Plan) AddArtifacts(artifactsDir string) error {
	real, err := realPath(artifactsDir)
	if err != nil {
		return fmt.Errorf("%w: artifacts directory: %v", ErrDenied, err)
	}
	if err := checkNeverGranted(real); err != nil {
		return fmt.Errorf("%w: artifacts directory: %v", ErrDenied, err)
	}
	plan.addMount(real, true)
	slices.SortFunc(plan.mounts, func(a, b mount) int { return strings.Compare(a.path, b.path) })
	return nil
}

func (plan *Plan) addFile(f profile.FileAccess, projectDir string, policy *Policy) error {
	path := f.Path
	if !filepath.IsAbs(path) {
		path = filepath.Join(projectDir, path)
	}
	real, err := realPath(path)
	if err != nil {
		return fmt.Errorf("%w: requested path: %v", ErrDenied, err)
	}
	write := f.Access == profile.AccessWrite
	if plan.covers(real, write) {
		return nil
	}
	if err := checkNeverGranted(real); err != nil {
		return fmt.Errorf("%w: requested path %s: %v", ErrDenied, f.Path, err)
	}
	for _, allowed := range policy.Files {
		root, err := realPath(allowed.Path)
		if err != nil || !within(real, root) || (write && allowed.Access != profile.AccessWrite) {
			continue
		}
		plan.addMount(real, write)
		return nil
	}
	access := profile.AccessRead
	if write {
		access = profile.AccessWrite
	}
	return fmt.Errorf("%w: the profile requests %s access to %s, which the policy does not allow", ErrDenied, access, real)
}

func (plan *Plan) addTool(name, path string, policy *Policy) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("%w: tool %q: %v", ErrDenied, name, err)
	}
	real, err := realPath(path)
	if err != nil {
		return fmt.Errorf("%w: tool %q: %v", ErrDenied, path, err)
	}
	if name == "" && within(real, "/usr") {
		// Keep the name it was called by, which tools like busybox rely on.
		name = filepath.Base(path)
	}
	if !within(real, "/usr") && !inCommandDir(real) && !plan.covers(real, false) {
		dir := ""
		for _, candidate := range policy.ToolDirs {
			if root, err := realPath(candidate); err == nil && within(real, root) {
				dir = root
				break
			}
		}
		if dir == "" {
			return fmt.Errorf("%w: tool %s is outside /usr and the policy's tool_dirs", ErrDenied, real)
		}
		if err := checkNeverGranted(dir); err != nil {
			return fmt.Errorf("%w: tool directory %s: %v", ErrDenied, dir, err)
		}
		plan.addMount(dir, false)
	}
	plan.tools = append(plan.tools, tool{name: name, target: real})
	return nil
}

func (plan *Plan) addMount(path string, write bool) {
	for i, m := range plan.mounts {
		if m.path == path {
			plan.mounts[i].write = m.write || write
			return
		}
	}
	plan.mounts = append(plan.mounts, mount{path: path, write: write})
}

// covers reports whether the innermost mount around path gives this access.
func (plan *Plan) covers(path string, write bool) bool {
	best := mount{}
	for _, m := range plan.mounts {
		if within(path, m.path) && len(m.path) > len(best.path) {
			best = m
		}
	}
	return best.path != "" && (best.write || !write)
}

func limitResources(asked, limit profile.Resources) (profile.Resources, error) {
	if limit.MemoryMB > 0 && asked.MemoryMB > limit.MemoryMB {
		return asked, fmt.Errorf("%w: the profile requests %d MB of memory, the policy allows %d", ErrDenied, asked.MemoryMB, limit.MemoryMB)
	}
	if limit.CPUs > 0 && asked.CPUs > limit.CPUs {
		return asked, fmt.Errorf("%w: the profile requests %g CPUs, the policy allows %g", ErrDenied, asked.CPUs, limit.CPUs)
	}
	if limit.Processes > 0 && asked.Processes > limit.Processes {
		return asked, fmt.Errorf("%w: the profile requests %d processes, the policy allows %d", ErrDenied, asked.Processes, limit.Processes)
	}
	if asked.MemoryMB == 0 {
		asked.MemoryMB = limit.MemoryMB
	}
	if asked.CPUs == 0 {
		asked.CPUs = limit.CPUs
	}
	if asked.Processes == 0 {
		asked.Processes = limit.Processes
	}
	return asked, nil
}

// CheckShared refuses directories that nobody wants to expose as a whole, such as
// a home directory, before they are sent to another machine.
func CheckShared(path string) error {
	real, err := realPath(path)
	if err == nil {
		err = checkImplicitGrant(real)
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrDenied, err)
	}
	return nil
}

// checkImplicitGrant guards paths exposed without a policy entry. A profile
// placed directly in the home directory must not expose all of it.
func checkImplicitGrant(path string) error {
	if home, err := os.UserHomeDir(); err == nil {
		if home, err = realPath(home); err == nil && within(home, path) {
			return fmt.Errorf("%s contains the home directory", path)
		}
	}
	for _, shared := range []string{"/tmp", "/var/tmp", os.TempDir()} {
		if real, err := realPath(shared); err == nil && within(real, path) {
			return fmt.Errorf("%s contains the shared temporary directory", path)
		}
	}
	return checkNeverGranted(path)
}

// checkNeverGranted refuses paths that would hand over control of the host,
// also when a policy lists them.
func checkNeverGranted(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket != 0 {
		return fmt.Errorf("%s is a socket", path)
	}
	for _, dir := range []string{"/run", "/proc", "/sys", "/dev"} {
		if within(path, dir) || within(dir, path) {
			return fmt.Errorf("%s exposes %s", path, dir)
		}
	}
	for _, socket := range engineSockets() {
		if real, err := realPath(socket); err == nil && within(real, path) {
			return fmt.Errorf("%s contains the container engine socket %s", path, real)
		}
	}
	return nil
}

// engineSockets lists container engine sockets that can live outside /run.
func engineSockets() []string {
	sockets := []string{"/var/run/docker.sock"}
	for _, name := range []string{"DOCKER_HOST", "CONTAINER_HOST"} {
		if path, ok := strings.CutPrefix(os.Getenv(name), "unix://"); ok {
			sockets = append(sockets, path)
		}
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		sockets = append(sockets, filepath.Join(dir, "docker.sock"), filepath.Join(dir, "podman", "podman.sock"))
	}
	if home, err := os.UserHomeDir(); err == nil {
		sockets = append(sockets, filepath.Join(home, ".docker/run/docker.sock"), filepath.Join(home, ".docker/desktop/docker.sock"))
	}
	return sockets
}

func realPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func within(path, root string) bool {
	return path == root || root == "/" || strings.HasPrefix(path, root+"/")
}

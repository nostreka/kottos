package remote

import (
	"archive/tar"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// ErrUnsafeArchive refuses an entry that does not belong in the target.
var ErrUnsafeArchive = errors.New("unsafe archive entry")

// Item is a file or directory to send.
type Item struct {
	// Name is the path in the archive. "." sends the content of a directory.
	Name string
	Path string
	// SkipSpecial leaves out sockets, pipes and devices instead of failing.
	SkipSpecial bool
	// Files limits a directory to these relative paths. They must be sorted and
	// include the directories above each file.
	Files []string
}

// archiveEnd follows a complete archive. A tar stream that is cut between two
// entries looks complete to the reader.
const archiveEnd = "kottos-archive-end\n"

// Pack writes items as a tar stream, followed by archiveEnd. Symbolic links below an item are sent as
// links and never followed.
func Pack(ctx context.Context, w io.Writer, items []Item) error {
	tw := tar.NewWriter(w)
	for _, item := range items {
		root, err := filepath.EvalSymlinks(item.Path)
		if err != nil {
			return err
		}
		if item.Files != nil {
			if err := packFiles(ctx, tw, item, root); err != nil {
				return err
			}
			continue
		}
		err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if err := ctx.Err(); err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			name := filepath.Join(item.Name, rel)
			if name == "." {
				return nil
			}
			return packEntry(tw, name, path, d, item.SkipSpecial)
		})
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	_, err := io.WriteString(w, archiveEnd)
	return err
}

func packFiles(ctx context.Context, tw *tar.Writer, item Item, root string) error {
	for _, name := range item.Files {
		if err := ctx.Err(); err != nil {
			return err
		}
		path := filepath.Join(root, name)
		info, err := os.Lstat(path)
		if err != nil {
			return err
		}
		if err := packEntry(tw, filepath.Join(item.Name, name), path, fs.FileInfoToDirEntry(info), item.SkipSpecial); err != nil {
			return err
		}
	}
	return nil
}

func packEntry(tw *tar.Writer, name, path string, d fs.DirEntry, skipSpecial bool) error {
	info, err := d.Info()
	if err != nil {
		return err
	}
	hdr := &tar.Header{Name: filepath.ToSlash(name), Mode: int64(info.Mode().Perm()), ModTime: info.ModTime()}
	switch {
	case d.IsDir():
		hdr.Typeflag = tar.TypeDir
		hdr.Name += "/"
		return tw.WriteHeader(hdr)
	case d.Type()&fs.ModeSymlink != 0:
		hdr.Typeflag = tar.TypeSymlink
		if hdr.Linkname, err = os.Readlink(path); err != nil {
			return err
		}
		return tw.WriteHeader(hdr)
	case d.Type().IsRegular():
		// The file may have been replaced since it was listed.
		f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer f.Close()
		if info, err = f.Stat(); err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s changed while it was read", path)
		}
		hdr.Typeflag = tar.TypeReg
		hdr.Mode, hdr.Size = int64(info.Mode().Perm()), info.Size()
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		n, err := io.CopyN(tw, f, hdr.Size)
		if errors.Is(err, io.EOF) {
			return fmt.Errorf("%s changed while it was read: %d of %d bytes", path, n, hdr.Size)
		}
		return err
	case skipSpecial:
		return nil
	}
	return fmt.Errorf("%s is not a file, directory or symbolic link", path)
}

// Unpack extracts what Pack wrote into the existing directory dir and fails when
// a part is missing. Nothing is written outside dir, and existing files are not
// replaced.
func Unpack(ctx context.Context, r io.Reader, dir string, allowLinks bool) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	type dirMode struct {
		name string
		perm fs.FileMode
	}
	var dirs []dirMode
	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}
		name := filepath.Clean(filepath.FromSlash(hdr.Name))
		if !filepath.IsLocal(filepath.FromSlash(hdr.Name)) || name == "." {
			return fmt.Errorf("%w: %q", ErrUnsafeArchive, hdr.Name)
		}
		perm := fs.FileMode(hdr.Mode).Perm()
		if err := root.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			return err
		}
		switch {
		case hdr.Typeflag == tar.TypeDir:
			if err := root.Mkdir(name, 0o700); err != nil {
				return err
			}
			dirs = append(dirs, dirMode{name, perm | 0o500})
		case hdr.Typeflag == tar.TypeReg:
			if err := unpackFile(root, name, perm|0o400, tr); err != nil {
				return err
			}
			if err := root.Chtimes(name, hdr.ModTime, hdr.ModTime); err != nil {
				return err
			}
		case hdr.Typeflag == tar.TypeSymlink && allowLinks:
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return err
			}
		default:
			return fmt.Errorf("%w: %q has type %q", ErrUnsafeArchive, hdr.Name, hdr.Typeflag)
		}
	}
	end := make([]byte, len(archiveEnd))
	if _, err := io.ReadFull(r, end); err != nil || string(end) != archiveEnd {
		return fmt.Errorf("read archive: %w", io.ErrUnexpectedEOF)
	}
	// Last and from the bottom, because a read-only directory accepts no files.
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := root.Chmod(dirs[i].name, dirs[i].perm); err != nil {
			return err
		}
	}
	return nil
}

func unpackFile(root *os.Root, name string, perm fs.FileMode, r io.Reader) error {
	f, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err = io.Copy(f, r); err == nil {
		err = f.Chmod(perm)
	}
	return errors.Join(err, f.Close())
}

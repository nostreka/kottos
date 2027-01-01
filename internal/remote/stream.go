package remote

import (
	"encoding/binary"
	"fmt"
	"io"
	"sync"
)

// Streams that a Mux carries over one connection.
const (
	StreamStdout byte = 'o'
	StreamStderr byte = 'e'
	// StreamAnswer holds the JSON envelope, which comes last.
	StreamAnswer byte = 'a'
)

const maxFrame = 1 << 20

// Mux sends several streams over one writer. Each write becomes a frame: the
// stream, the length in four bytes and the data.
type Mux struct {
	mu sync.Mutex
	w  io.Writer
}

func NewMux(w io.Writer) *Mux { return &Mux{w: w} }

// Stream returns the writer of one stream. Writers can be used in parallel.
func (m *Mux) Stream(stream byte) io.Writer { return muxWriter{m, stream} }

type muxWriter struct {
	mux    *Mux
	stream byte
}

func (w muxWriter) Write(p []byte) (int, error) {
	w.mux.mu.Lock()
	defer w.mux.mu.Unlock()
	written := 0
	for len(p) > 0 {
		part := p[:min(len(p), maxFrame)]
		frame := binary.BigEndian.AppendUint32([]byte{w.stream}, uint32(len(part)))
		if _, err := w.mux.w.Write(append(frame, part...)); err != nil {
			return written, err
		}
		written += len(part)
		p = p[len(part):]
	}
	return written, nil
}

// Demux passes on what a Mux has sent until the end and returns the answer. It
// fails when there is none.
func Demux(r io.Reader, stdout, stderr io.Writer) ([]byte, error) {
	var header [5]byte
	var answer []byte
	for {
		if _, err := io.ReadFull(r, header[:]); err == io.EOF && answer != nil {
			return answer, nil
		} else if err != nil {
			return nil, fmt.Errorf("read output: %w", err)
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size > maxFrame {
			return nil, fmt.Errorf("read output: unexpected frame of %d bytes", size)
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, fmt.Errorf("read output: %w", err)
		}
		var err error
		switch header[0] {
		case StreamStdout:
			_, err = stdout.Write(data)
		case StreamStderr:
			_, err = stderr.Write(data)
		case StreamAnswer:
			answer = append(answer, data...)
		default:
			err = fmt.Errorf("read output: unexpected stream %q", header[0])
		}
		if err != nil {
			return nil, err
		}
	}
}

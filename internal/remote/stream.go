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

const (
	maxFrame    = 1 << 20
	frameHeader = 5 // the stream and the length
)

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

// Demuxer passes on what a Mux has sent.
type Demuxer struct {
	Stdout, Stderr io.Writer
	// Offset counts the bytes of the stream up to the end of the last output
	// that was passed on. Another connection can continue there.
	Offset int64
}

// Receive reads until the end and returns the answer. When there is none, the
// other side was cut off and the error is ErrConnection.
func (d *Demuxer) Receive(r io.Reader) ([]byte, error) {
	var header [frameHeader]byte
	var answer []byte
	for {
		if _, err := io.ReadFull(r, header[:]); err == io.EOF && answer != nil {
			return answer, nil
		} else if err != nil {
			return nil, fmt.Errorf("%w: read output: %v", ErrConnection, err)
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size > maxFrame {
			return nil, fmt.Errorf("read output: unexpected frame of %d bytes", size)
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			return nil, fmt.Errorf("%w: read output: %v", ErrConnection, err)
		}
		var err error
		switch header[0] {
		case StreamStdout:
			_, err = d.Stdout.Write(data)
		case StreamStderr:
			_, err = d.Stderr.Write(data)
		case StreamAnswer:
			answer = append(answer, data...)
			continue
		default:
			err = fmt.Errorf("read output: unexpected stream %q", header[0])
		}
		if err != nil {
			return nil, err
		}
		d.Offset += frameHeader + int64(size)
	}
}

// CopyFrames copies the complete frames that a file with the output of a Mux has
// from offset on. It returns where it stopped and whether it saw the answer.
func CopyFrames(w io.Writer, file io.ReaderAt, offset int64) (next int64, answered bool, err error) {
	for {
		frame := make([]byte, frameHeader)
		if _, err := file.ReadAt(frame, offset); err == io.EOF {
			return offset, answered, nil
		} else if err != nil {
			return offset, answered, err
		}
		size := binary.BigEndian.Uint32(frame[1:])
		if size > maxFrame {
			return offset, answered, fmt.Errorf("unexpected frame of %d bytes", size)
		}
		frame = append(frame, make([]byte, size)...)
		if _, err := file.ReadAt(frame[frameHeader:], offset+frameHeader); err == io.EOF {
			return offset, answered, nil
		} else if err != nil {
			return offset, answered, err
		}
		if _, err := w.Write(frame); err != nil {
			return offset, answered, err
		}
		answered = answered || frame[0] == StreamAnswer
		offset += int64(len(frame))
	}
}

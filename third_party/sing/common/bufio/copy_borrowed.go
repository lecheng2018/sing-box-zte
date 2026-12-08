package bufio

import (
	"errors"
	"io"
	"net"

	N "github.com/sagernet/sing/common/network"
)

type borrowedStreamReader interface {
	io.Reader
	BorrowReadEnabled() bool
	ReadBorrowed([][]byte) (int, error)
	ReleaseReadBorrowed()
}

func copyBorrowed(session *CopySession) (bool, int64, error) {
	reader, ok := N.CastReader[borrowedStreamReader](session.source)
	if !ok || !reader.BorrowReadEnabled() {
		return false, 0, nil
	}
	writer := N.UnwrapWriter(session.destination)
	switch writer.(type) {
	case *net.TCPConn, *net.UnixConn:
	default:
		return false, 0, nil
	}
	n, err := copyBorrowedStream(session, reader, writer)
	return true, n, err
}

func copyBorrowedStream(session *CopySession, reader borrowedStreamReader, writer io.Writer) (int64, error) {
	var storage [16][]byte
	var buffers net.Buffers
	var total int64
	for {
		count, readErr := reader.ReadBorrowed(storage[:])
		if count < 0 || count > len(storage) {
			if count > 0 {
				reader.ReleaseReadBorrowed()
			}
			return total, io.ErrNoProgress
		}
		var expected int64
		for _, data := range storage[:count] {
			expected += int64(len(data))
		}
		buffers = storage[:count]
		var written int64
		var writeErr error
		if count > 0 {
			written, writeErr = buffers.WriteTo(writer)
		}
		if count > 0 {
			reader.ReleaseReadBorrowed()
		}
		clear(storage[:])
		buffers = nil
		if writeErr == nil && written != expected {
			writeErr = io.ErrShortWrite
		}
		total += written
		var transferErr error
		if written > 0 {
			transferErr = session.Transfer(written)
		}
		if writeErr != nil {
			if total == 0 {
				if reportErr := N.ReportHandshakeFailure(session.originSource, writeErr); reportErr != nil {
					writeErr = reportErr
				}
			}
			return total, writeErr
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				readErr = nil
			}
			return total, readErr
		}
		if transferErr != nil {
			return total, transferErr
		}
		if count == 0 {
			return total, io.ErrNoProgress
		}
	}
}

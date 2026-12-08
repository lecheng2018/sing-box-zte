package quic

import (
	"io"

	"github.com/sagernet/quic-go/internal/handshake"
)

// ReadBorrowed returns up to 16 read-only stream segments without copying them.
// A positive count must be released exactly once before the caller reads again,
// even on error. A zero count holds no lease and must not be released.
// A lease and its release belong to one reader; released data is invalid.
func (s *ReceiveStream) ReadBorrowed(buffers [][]byte) (int, error) {
	if len(buffers) == 0 {
		return 0, io.ErrShortBuffer
	}
	buffers = buffers[:min(len(buffers), len(s.borrowedReadDone))]
	s.readOnce <- struct{}{}
	s.mutex.Lock()
	if !s.borrowedReadObserved {
		s.borrowedReadObserved = true
		handshake.RecordStreamBorrowReader()
	}
	s.borrowedReadActive = true
	streamUpdate, connUpdate, _, err := s.readImpl(nil, buffers)
	n := s.borrowedReadCount
	completed := s.isNewlyCompleted()
	s.mutex.Unlock()
	if completed {
		s.sender.onStreamCompleted(s.streamID)
	}
	if streamUpdate {
		s.sender.onHasStreamControlFrame(s.streamID, s)
	}
	if connUpdate {
		s.sender.onHasConnectionData()
	}
	if n == 0 {
		s.ReleaseReadBorrowed()
	}
	return n, err
}

func (s *ReceiveStream) ReleaseReadBorrowed() {
	s.mutex.Lock()
	if !s.borrowedReadActive {
		s.mutex.Unlock()
		return
	}
	for i := range s.borrowedReadCount {
		if done := s.borrowedReadDone[i]; done != nil {
			done()
			s.borrowedReadDone[i] = nil
		}
	}
	s.borrowedReadCount = 0
	s.borrowedReadActive = false
	if s.readPosInFrame >= len(s.currentFrame) {
		s.currentFrame = nil
		s.currentFrameDone = nil
	}
	<-s.readOnce
	s.mutex.Unlock()
}

func (s *Stream) ReadBorrowed(buffers [][]byte) (int, error) {
	return s.receiveStr.ReadBorrowed(buffers)
}

func (s *Stream) ReleaseReadBorrowed() {
	s.receiveStr.ReleaseReadBorrowed()
}

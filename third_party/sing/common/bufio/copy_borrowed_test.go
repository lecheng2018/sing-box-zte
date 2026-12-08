package bufio

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"
)

type borrowedCopyReader struct {
	data     [][]byte
	err      error
	active   bool
	releases int
	calls    int
}

func (*borrowedCopyReader) Read([]byte) (int, error) { panic("ordinary Read") }
func (*borrowedCopyReader) BorrowReadEnabled() bool  { return true }
func (r *borrowedCopyReader) ReadBorrowed(dst [][]byte) (int, error) {
	if r.active {
		panic("outstanding borrow")
	}
	r.calls++
	if r.calls > 1 {
		return 0, io.EOF
	}
	r.active = true
	return copy(dst, r.data), r.err
}
func (r *borrowedCopyReader) ReleaseReadBorrowed() {
	if !r.active {
		panic("release without lease")
	}
	r.active = false
	r.releases++
	for _, data := range r.data {
		clear(data)
	}
}

type borrowedCopyWriter struct {
	bytes.Buffer
	limit int
	err   error
}

func (w *borrowedCopyWriter) Write(p []byte) (int, error) {
	if w.limit >= 0 && len(p) > w.limit {
		p = p[:w.limit]
	}
	n, _ := w.Buffer.Write(p)
	return n, w.err
}

func TestCopyBorrowedErrorsAndCounts(t *testing.T) {
	writeError := errors.New("write failed")
	readError := errors.New("read failed")
	for _, tc := range []struct {
		name                       string
		limit                      int
		readErr, writeErr, wantErr error
		want                       int64
	}{
		{"EOF", -1, io.EOF, nil, nil, 6},
		{"read error after data", -1, readError, nil, readError, 6},
		{"partial error", 2, nil, writeError, writeError, 2},
		{"short write", 2, nil, nil, io.ErrShortWrite, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &borrowedCopyReader{data: [][]byte{[]byte("abc"), []byte("def")}, err: tc.readErr}
			w := &borrowedCopyWriter{limit: tc.limit, err: tc.writeErr}
			var reads, writes int64
			s := NewCopySession(w, r, r, CopyOptions{ReadCounters: []N.CountFunc{func(n int64) { reads += n }}, WriteCounters: []N.CountFunc{func(n int64) { writes += n }}})
			n, err := copyBorrowedStream(s, r, w)
			if n != tc.want || !errors.Is(err, tc.wantErr) || r.active || r.releases != 1 || reads != n || writes != n {
				t.Fatalf("n=%d err=%v releases=%d counters=%d/%d", n, err, r.releases, reads, writes)
			}
		})
	}
}

func TestCopyBorrowedRealTCP(t *testing.T) {
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTCP("tcp", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client.SetDeadline(time.Now().Add(3 * time.Second))
	server.SetDeadline(time.Now().Add(3 * time.Second))
	var expected []byte
	var data [][]byte
	for i := range 16 {
		p := bytes.Repeat([]byte{byte(i)}, 1200)
		data = append(data, p)
		expected = append(expected, p...)
	}
	r := &borrowedCopyReader{data: data, err: io.EOF}
	result := make(chan []byte, 1)
	go func() {
		p := make([]byte, len(expected))
		_, err := io.ReadFull(server, p)
		if err != nil {
			result <- nil
			return
		}
		result <- p
	}()
	s := NewCopySession(client, r, r, CopyOptions{})
	handled, n, err := copyBorrowed(s)
	if !handled || err != nil || n != int64(len(expected)) || r.releases != 1 {
		t.Fatalf("handled=%v n=%d err=%v", handled, n, err)
	}
	if got := <-result; !bytes.Equal(got, expected) {
		t.Fatal("TCP content mismatch")
	}
}

func TestCopyBorrowedBatchAllocations(t *testing.T) {
	measure := func(batches int) float64 {
		r := &borrowedAllocationReader{batches: batches}
		w := io.Discard
		s := NewCopySession(w, r, r, CopyOptions{})
		return testing.AllocsPerRun(100, func() {
			r.remaining = r.batches
			if _, err := copyBorrowedStream(s, r, w); err != nil {
				panic(err)
			}
		})
	}
	one, many := measure(1), measure(1000)
	if many > one {
		t.Fatalf("allocs grow per batch: one=%g thousand=%g", one, many)
	}
	t.Logf("copy-loop allocations: one batch=%g thousand batches=%g", one, many)
}

type borrowedAllocationReader struct {
	batches   int
	remaining int
	data      [1200]byte
}

func (*borrowedAllocationReader) Read([]byte) (int, error) { panic("ordinary Read") }
func (*borrowedAllocationReader) BorrowReadEnabled() bool  { return true }
func (*borrowedAllocationReader) ReleaseReadBorrowed()     {}
func (r *borrowedAllocationReader) ReadBorrowed(out [][]byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	r.remaining--
	for i := range out {
		out[i] = r.data[:]
	}
	return len(out), nil
}

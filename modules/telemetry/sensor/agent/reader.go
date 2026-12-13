package agent

import (
	"errors"
	"io"

	"otsec.local/otsec/modules/telemetry/sensor/internal/pipe3"
)

// Reader reads pipe 3 strictly: the start record, then whole records,
// each checked by pipe3.Stream. Any error ends the stream, and Next
// returns it again after that. Any end of pipe 3, io.EOF included, ends
// the agent's run: every start of the frame stage begins a new run
// (SL-14; C13 0.7 §2.3), so a new stream is read by a new Reader, with a
// new Join and new Counts, never by this one.
type Reader struct {
	r       io.Reader
	s       pipe3.Stream
	started bool
	err     error
	buf     [pipe3.RecordLen]byte
}

// NewReader reads pipe 3 from r.
func NewReader(r io.Reader) *Reader { return &Reader{r: r} }

// Next returns the next record after the start record. io.EOF is a clean
// end between two records, after the start record; any other error,
// pipe3.ErrShort for an end inside a record included, is a refusal.
func (x *Reader) Next() (pipe3.Record, error) {
	if x.err != nil {
		return pipe3.Record{}, x.err
	}
	r, err := x.next()
	if err != nil {
		x.err = err
	}
	return r, err
}

func (x *Reader) next() (pipe3.Record, error) {
	if !x.started {
		b := x.buf[:pipe3.StartLen]
		if err := full(x.r, b); err != nil {
			if err == io.EOF {
				return pipe3.Record{}, pipe3.ErrStart // cover: a stream with no start record is refused
			}
			return pipe3.Record{}, err
		}
		if err := x.s.Start(b); err != nil {
			return pipe3.Record{}, err
		}
		x.started = true
	}
	if err := full(x.r, x.buf[:]); err != nil {
		return pipe3.Record{}, err
	}
	r, err := pipe3.Decode(x.buf[:])
	if err != nil {
		return pipe3.Record{}, err
	}
	if err := x.s.Add(r); err != nil {
		return pipe3.Record{}, err
	}
	return r, nil
}

// full reads len(b) octets: io.EOF only when none was read, pipe3.ErrShort
// when the input ends inside them.
func full(r io.Reader, b []byte) error {
	n, err := io.ReadFull(r, b)
	switch {
	case err == nil:
		return nil
	case n == 0 && errors.Is(err, io.EOF):
		return io.EOF
	case errors.Is(err, io.ErrUnexpectedEOF):
		return pipe3.ErrShort // cover: an end inside a record
	}
	return err
}

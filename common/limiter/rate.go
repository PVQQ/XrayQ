package limiter

import (
	"context"

	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"golang.org/x/time/rate"
)

type Writer struct {
	writer  buf.Writer
	limiter *rate.Limiter
}

func (l *Limiter) RateWriter(writer buf.Writer, limiter *rate.Limiter) buf.Writer {
	return &Writer{
		writer:  writer,
		limiter: limiter,
	}
}

func (w *Writer) Close() error {
	return common.Close(w.writer)
}

func (w *Writer) WriteMultiBuffer(mb buf.MultiBuffer) error {
	ctx := context.Background()
	if err := waitBytes(ctx, w.limiter, int(mb.Len())); err != nil {
		buf.ReleaseMulti(mb)
		return err
	}
	return w.writer.WriteMultiBuffer(mb)
}

type rateReader struct {
	ctx context.Context
	buf.Reader
	bucket *rate.Limiter
}

func RateReader(ctx context.Context, reader buf.Reader, bucket *rate.Limiter) buf.Reader {
	return &rateReader{ctx, reader, bucket}
}

func (r *rateReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	mb, err := r.Reader.ReadMultiBuffer()
	if waitErr := waitBytes(r.ctx, r.bucket, int(mb.Len())); waitErr != nil {
		buf.ReleaseMulti(mb)
		return nil, waitErr
	}
	return mb, err
}

func (r *rateReader) Interrupt() { common.Interrupt(r.Reader) }

// WaitN rejects a request larger than the bucket burst.
func waitBytes(ctx context.Context, bucket *rate.Limiter, n int) error {
	for n > 0 {
		size := min(n, bucket.Burst())
		if size <= 0 {
			return bucket.WaitN(ctx, n)
		}
		if err := bucket.WaitN(ctx, size); err != nil {
			return err
		}
		n -= size
	}
	return nil
}

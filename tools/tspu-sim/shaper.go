package main

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"time"
)

type ShaperConfig struct {
	RateBps int64
	Delay   time.Duration
	Jitter  time.Duration
}

func (c ShaperConfig) Enabled() bool {
	return c.RateBps > 0 || c.Delay > 0 || c.Jitter > 0
}

func validateShaperConfig(cfg ShaperConfig) error {
	if cfg.RateBps < 0 {
		return fmt.Errorf("shape-rate-bps must be >= 0, got %d", cfg.RateBps)
	}
	if cfg.Delay < 0 {
		return fmt.Errorf("shape-delay must be >= 0, got %s", cfg.Delay)
	}
	if cfg.Jitter < 0 {
		return fmt.Errorf("shape-jitter must be >= 0, got %s", cfg.Jitter)
	}
	return nil
}

type Shaper struct {
	cfg ShaperConfig
}

func NewShaper(cfg ShaperConfig) (*Shaper, error) {
	if err := validateShaperConfig(cfg); err != nil {
		return nil, err
	}
	return &Shaper{cfg: cfg}, nil
}

func (s *Shaper) Enabled() bool {
	return s != nil && s.cfg.Enabled()
}

func (s *Shaper) Config() ShaperConfig {
	if s == nil {
		return ShaperConfig{}
	}
	return s.cfg
}

func (s *Shaper) NextDelay() time.Duration {
	if s == nil {
		return 0
	}
	delay := s.cfg.Delay
	jitter := s.cfg.Jitter
	if jitter <= 0 {
		if delay <= 0 {
			return 0
		}
		return delay
	}
	if delay <= 0 {
		return time.Duration(rand.Int64N(int64(jitter) + 1))
	}
	span := int64(jitter)
	delta := rand.Int64N(2*span+1) - span
	result := delay + time.Duration(delta)
	if result < 0 {
		return 0
	}
	return result
}

func (s *Shaper) WaitLatency(ctx context.Context) error {
	return sleepContext(ctx, s.NextDelay())
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type directionPacer struct {
	rateBps     int64
	chunkSize   int
	nextAllowed time.Time
}

func (s *Shaper) NewDirectionPacer() *directionPacer {
	if s == nil || s.cfg.RateBps <= 0 {
		return &directionPacer{}
	}
	return &directionPacer{
		rateBps:   s.cfg.RateBps,
		chunkSize: shaperChunkSize(s.cfg.RateBps),
	}
}

func shaperChunkSize(rateBps int64) int {
	if rateBps < 256 {
		chunk := int(rateBps / 4)
		if chunk < 1 {
			return 1
		}
		return chunk
	}
	chunk := rateBps / 50
	if chunk < 256 {
		return 256
	}
	if chunk > 65536 {
		return 65536
	}
	return int(chunk)
}

func (p *directionPacer) Write(ctx context.Context, dst io.Writer, data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if p == nil || p.rateBps <= 0 {
		return dst.Write(data)
	}
	written := 0
	for written < len(data) {
		end := written + p.chunkSize
		if end > len(data) {
			end = len(data)
		}
		chunk := data[written:end]
		if err := p.pace(ctx, len(chunk)); err != nil {
			return written, err
		}
		n, err := dst.Write(chunk)
		written += n
		if err != nil {
			return written, err
		}
		if n != len(chunk) {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (p *directionPacer) Copy(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	if p == nil || p.rateBps <= 0 {
		return io.Copy(dst, src)
	}
	buf := make([]byte, p.chunkSize)
	var total int64
	for {
		nr, rerr := src.Read(buf)
		if nr > 0 {
			nw, werr := p.Write(ctx, dst, buf[:nr])
			total += int64(nw)
			if werr != nil {
				return total, werr
			}
		}
		if rerr != nil {
			if rerr == io.EOF {
				return total, nil
			}
			return total, rerr
		}
	}
}

func (p *directionPacer) pace(ctx context.Context, bytesLen int) error {
	if bytesLen <= 0 || p.rateBps <= 0 {
		return nil
	}
	now := time.Now()
	if p.nextAllowed.IsZero() || now.After(p.nextAllowed) {
		p.nextAllowed = now
	}
	dur := time.Duration(float64(bytesLen) * float64(time.Second) / float64(p.rateBps))
	if dur < 1 {
		dur = 1
	}
	target := p.nextAllowed.Add(dur)
	p.nextAllowed = target
	wait := target.Sub(now)
	if wait >= time.Millisecond {
		return sleepContext(ctx, wait)
	}
	return ctx.Err()
}

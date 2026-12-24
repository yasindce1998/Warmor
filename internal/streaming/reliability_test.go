package streaming

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/yasindce1998/warmor/pkg/api"
)

type blockingEnricher struct{ started, release chan struct{} }

func (e *blockingEnricher) Enrich(*SecurityEvent) {
	e.started <- struct{}{}
	<-e.release
}

func waitFor(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for condition")
		}
		time.Sleep(time.Millisecond)
	}
}

func TestPipelineIndependentBoundedSinkQueues(t *testing.T) {
	slow, good := newBlockingSink(), &mockSink{}
	p := NewPipeline(PipelineConfig{Sinks: []Sink{slow, good}, BufferSize: 16, SinkBufferSize: 1, WriteTimeout: time.Second})
	p.Emit(&api.Event{PID: 1}, nil)
	<-slow.started
	waitFor(t, func() bool { return good.count() == 1 })
	// The stalled sink can retain only event 2; it drops newest 3..6.
	for i := 2; i <= 6; i++ {
		p.Emit(&api.Event{PID: uint32(i)}, nil)
		waitFor(t, func() bool { return good.count() == i })
	}
	s := p.Stats()
	if s.EventsEmitted != 6 || s.EventsDropped != 0 || s.Sinks[0].QueueDropped != 4 {
		t.Fatalf("unexpected stalled stats: %+v", s)
	}
	close(slow.release)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if slow.count() != 2 || slow.events[0].PID != 1 || slow.events[1].PID != 2 {
		t.Fatalf("slow sink surviving FIFO = %+v", slow.events)
	}
	for i, ev := range good.events {
		if ev.PID != uint32(i+1) {
			t.Fatalf("healthy sink reordered events: %+v", good.events)
		}
	}
}

func TestPipelineSharedShutdownBudgetAndConcurrentClose(t *testing.T) {
	sinks := make([]Sink, 4)
	for i := range sinks {
		sinks[i] = newBlockingSink()
	}
	p := NewPipeline(PipelineConfig{Sinks: sinks, SinkBufferSize: 8, WriteTimeout: time.Hour, ShutdownTimeout: 40 * time.Millisecond})
	p.Emit(&api.Event{PID: 1}, nil)
	for _, s := range sinks {
		blocked, ok := s.(*blockingSink)
		if !ok {
			t.Fatalf("expected blocking sink, got %T", s)
		}
		<-blocked.started
	}
	for i := 2; i <= 6; i++ {
		p.Emit(&api.Event{PID: uint32(i)}, nil)
	}
	waitFor(t, func() bool { return p.Stats().EventsEmitted == 6 })
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := p.Close(); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("close: %v", err)
			}
		}()
	}
	wg.Wait()
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("shutdown took %v", elapsed)
	}
	for _, s := range p.Stats().Sinks {
		if s.ShutdownDropped != 5 || s.DeliveryDropped != 1 || s.Pending != 0 {
			t.Errorf("shutdown accounting: %+v", s)
		}
	}
	// Close joins every worker. These sinks are never released, so completion
	// also catches workers abandoned in unbounded calls on shutdown.
	select {
	case <-p.doneCh:
	default:
		t.Fatal("workers not joined")
	}
}

func TestPipelineShutdownIngressLossAccounting(t *testing.T) {
	enricher := &blockingEnricher{started: make(chan struct{}, 4), release: make(chan struct{})}
	p := NewPipeline(PipelineConfig{BufferSize: 8, Enrichers: []Enricher{enricher}, ShutdownTimeout: 20 * time.Millisecond})
	p.Emit(&api.Event{PID: 1}, nil)
	<-enricher.started
	for i := 2; i <= 4; i++ {
		p.Emit(&api.Event{PID: uint32(i)}, nil)
	}
	done := make(chan error, 1)
	go func() { done <- p.Close() }()
	// Enrichers are synchronous/cooperative; after the current one returns,
	// all remaining accepted ingress is accounted rather than enriched late.
	<-p.ctx.Done()
	close(enricher.release)
	if err := <-done; !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close: %v", err)
	}
	s := p.Stats()
	if s.EventsReceived != 4 || s.EventsEmitted != 1 || s.EventsDropped != 3 || s.ShutdownDropped != 3 {
		t.Fatalf("ingress accounting = %+v", s)
	}
}

type slowCloseSink struct {
	mockSink
	closeStarted chan struct{}
	release      chan struct{}
}

func (s *slowCloseSink) Close() error {
	close(s.closeStarted)
	<-s.release
	return nil
}

// A shared shutdown budget can expire during a clean but slow finalization
// (e.g. a final fsync). Every accepted event still drained and every sink
// closed successfully, so that late timer must not be reported as a failure.
func TestPipelineLateTimerDuringCleanDrainIsNotAnError(t *testing.T) {
	sink := &slowCloseSink{closeStarted: make(chan struct{}), release: make(chan struct{})}
	p := NewPipeline(PipelineConfig{Sinks: []Sink{sink}, ShutdownTimeout: 20 * time.Millisecond})
	p.Emit(&api.Event{PID: 1}, nil)
	waitFor(t, func() bool { return sink.count() == 1 })

	done := make(chan error, 1)
	go func() { done <- p.Close() }()
	<-sink.closeStarted
	<-p.ctx.Done() // the budget expires while finalization is still in progress
	close(sink.release)

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("clean drain reported failure: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return after clean finalization")
	}
	s := p.Stats()
	if s.EventsEmitted != 1 || s.ShutdownDropped != 0 || s.Sinks[0].Written != 1 || s.Sinks[0].ShutdownDropped != 0 {
		t.Fatalf("clean drain accounting: %+v %+v", s, s.Sinks[0])
	}
}

// releaseSink ignores cancellation while blocked in Write, so the only loss is
// in the sink queue after the shared shutdown budget expires.
type releaseSink struct {
	mockSink
	started chan struct{}
	release chan struct{}
}

func (s *releaseSink) Write(ctx context.Context, event *SecurityEvent) error {
	select {
	case s.started <- struct{}{}:
	default:
	}
	<-s.release
	return s.mockSink.Write(ctx, event)
}

func (s *releaseSink) Flush(context.Context) error { return nil }

func TestPipelineSinkShutdownDropsFailClose(t *testing.T) {
	sink := &releaseSink{started: make(chan struct{}, 1), release: make(chan struct{})}
	p := NewPipeline(PipelineConfig{
		Sinks: []Sink{sink}, SinkBufferSize: 8,
		WriteTimeout: time.Hour, ShutdownTimeout: 20 * time.Millisecond,
	})
	p.Emit(&api.Event{PID: 1}, nil)
	<-sink.started
	for i := 2; i <= 4; i++ {
		p.Emit(&api.Event{PID: uint32(i)}, nil)
	}
	waitFor(t, func() bool { return p.Stats().EventsEmitted == 4 })
	// Give the worker a moment to pick the first event and queue the rest.
	waitFor(t, func() bool { return p.Stats().Sinks[0].Pending == 3 })

	done := make(chan error, 1)
	go func() { done <- p.Close() }()
	<-p.ctx.Done()
	close(sink.release)
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Close = %v, want deadline exceeded after sink queue drops", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return")
	}
	s := p.Stats()
	if s.ShutdownDropped != 0 || s.SinkErrors != 0 || s.EventsDropped != 0 {
		t.Fatalf("unexpected ingress/sink error accounting: %+v", s)
	}
	if s.Sinks[0].ShutdownDropped != 3 || s.Sinks[0].Written != 1 {
		t.Fatalf("sink accounting = %+v, want written=1 shutdownDropped=3", s.Sinks[0])
	}
}

type flushBlockingSink struct {
	mockSink
	started chan struct{}
	active  atomic.Int64
}

func (s *flushBlockingSink) Flush(ctx context.Context) error {
	s.active.Add(1)
	defer s.active.Add(-1)
	select {
	case s.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

func TestPipelinePeriodicFlushIsolationAndCancellation(t *testing.T) {
	slow, good := &flushBlockingSink{started: make(chan struct{}, 1)}, &mockSink{}
	p := NewPipeline(PipelineConfig{Sinks: []Sink{slow, good}, FlushInterval: 5 * time.Millisecond, WriteTimeout: time.Hour, ShutdownTimeout: 30 * time.Millisecond})
	<-slow.started
	p.Emit(&api.Event{PID: 1}, nil)
	waitFor(t, func() bool { return good.count() == 1 })
	if err := p.Close(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close: %v", err)
	}
	if slow.active.Load() != 0 {
		t.Fatal("flush survived shutdown")
	}
}

func TestSyslogWriteDeadlineCancellationAndClose(t *testing.T) {
	for _, mode := range []string{"timeout", "cancel", "close"} {
		t.Run(mode, func(t *testing.T) {
			writer, reader := net.Pipe() // reader deliberately never reads
			defer reader.Close()
			entered := make(chan struct{})
			s := &SyslogSink{conn: writeObservedConn{Conn: writer, entered: entered}, timeout: 50 * time.Millisecond}
			defer s.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- s.Write(ctx, sampleEvent(1)) }()
			// Exercise interruption after SyslogSink has installed its deadline
			// and cancellation callback, not cancellation before Write starts.
			select {
			case <-entered:
			case <-time.After(time.Second):
				t.Fatal("syslog did not enter connection Write")
			}
			if mode == "cancel" {
				cancel()
			}
			if mode == "close" {
				_ = s.Close()
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("expected interrupted write")
				}
			case <-time.After(time.Second):
				t.Fatal("blocked syslog write leaked")
			}
			if s.Dropped() != 1 {
				t.Errorf("drops = %d", s.Dropped())
			}
		})
	}
}

type writeObservedConn struct {
	net.Conn
	entered chan struct{}
}

func (c writeObservedConn) Write(data []byte) (int, error) {
	close(c.entered)
	return c.Conn.Write(data)
}

type shortWriteConn struct{ net.Conn }

func (c shortWriteConn) Write(data []byte) (int, error) { return len(data) - 1, nil }

func TestSyslogShortWriteCountsLossAndDiscardsConnection(t *testing.T) {
	writer, reader := net.Pipe()
	defer reader.Close()
	s := &SyslogSink{conn: shortWriteConn{writer}}
	defer s.Close()
	if err := s.Write(context.Background(), sampleEvent(1)); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("short write: %v", err)
	}
	if s.Dropped() != 1 || s.conn != nil {
		t.Fatalf("short write: dropped=%d conn=%v", s.Dropped(), s.conn)
	}
}

func TestPipelineStalledSyslogDoesNotBlockHealthySinkOrShutdown(t *testing.T) {
	writer, reader := net.Pipe()
	defer reader.Close()
	syslog := &SyslogSink{conn: writer, timeout: time.Hour}
	good := &mockSink{}
	p := NewPipeline(PipelineConfig{Sinks: []Sink{syslog, good}, WriteTimeout: time.Hour, ShutdownTimeout: 40 * time.Millisecond})
	p.Emit(&api.Event{PID: 1}, nil)
	waitFor(t, func() bool { return good.count() == 1 })
	if err := p.Close(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close: %v", err)
	}
	if syslog.Dropped() != 1 {
		t.Errorf("syslog drops = %d", syslog.Dropped())
	}
}

func TestPipelineStalledWebhookIsolatedAndShutdownLossCounted(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(ended)
	}))
	defer ts.Close()
	webhook := NewWebhookSink(WebhookConfig{URL: ts.URL, BatchSize: 1, Timeout: time.Hour})
	good := &mockSink{}
	p := NewPipeline(PipelineConfig{Sinks: []Sink{webhook, good}, WriteTimeout: time.Hour, ShutdownTimeout: 40 * time.Millisecond})
	p.Emit(&api.Event{PID: 1}, nil)
	<-started
	for i := 2; i <= 5; i++ {
		p.Emit(&api.Event{PID: uint32(i)}, nil)
	}
	waitFor(t, func() bool { return good.count() == 5 })
	if err := p.Close(); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("HTTP request survived Close")
	}
	s := p.Stats().Sinks[0]
	if s.ShutdownDropped != 4 || s.DeliveryDropped != 1 || webhook.Dropped() != 1 {
		t.Fatalf("webhook shutdown loss: %+v", s)
	}
	if err := webhook.Write(context.Background(), sampleEvent(6)); err == nil {
		t.Error("write after close succeeded")
	}
}

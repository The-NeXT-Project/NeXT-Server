package nextserver

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/sagernet/sing/common/auth"
)

type captureLogger struct {
	debugs []string
	warns  []string
}

func (c *captureLogger) Trace(...any)                                {}
func (c *captureLogger) Debug(...any)                                {}
func (c *captureLogger) Info(...any)                                 {}
func (c *captureLogger) Warn(...any)                                 {}
func (c *captureLogger) Error(...any)                                {}
func (c *captureLogger) Fatal(...any)                                {}
func (c *captureLogger) Panic(...any)                                {}
func (c *captureLogger) TraceContext(context.Context, ...any)        {}
func (c *captureLogger) InfoContext(context.Context, ...any)         {}
func (c *captureLogger) ErrorContext(context.Context, ...any)        {}
func (c *captureLogger) FatalContext(context.Context, ...any)        {}
func (c *captureLogger) PanicContext(context.Context, ...any)        {}
func (c *captureLogger) DebugContext(_ context.Context, args ...any) { c.debugs = append(c.debugs, fmt.Sprint(args...)) }
func (c *captureLogger) WarnContext(_ context.Context, args ...any)  { c.warns = append(c.warns, fmt.Sprint(args...)) }

func TestConnectionLoggerUserAttribution(t *testing.T) {
	captured := &captureLogger{}
	logger := connectionLogger{captured}

	userCtx := auth.ContextWithUser(context.Background(), 42)
	logger.ErrorContext(userCtx, "open connection: ", errors.New("dial refused"))
	logger.ErrorContext(userCtx, "upload closed: ", io.EOF)
	logger.ErrorContext(context.Background(), "open connection: ", errors.New("no user"))

	if len(captured.warns) != 2 {
		t.Fatalf("expected 2 warnings, got %d: %v", len(captured.warns), captured.warns)
	}
	if !strings.HasPrefix(captured.warns[0], "[42] ") || !strings.Contains(captured.warns[0], "dial refused") {
		t.Fatalf("unexpected user warning: %q", captured.warns[0])
	}
	if strings.HasPrefix(captured.warns[1], "[") || !strings.Contains(captured.warns[1], "no user") {
		t.Fatalf("unexpected anonymous warning: %q", captured.warns[1])
	}
	if len(captured.debugs) != 1 || !strings.HasPrefix(captured.debugs[0], "[42] ") {
		t.Fatalf("unexpected user debug: %v", captured.debugs)
	}
}

// Package logging builds the structured logger.
package logging

import (
	"io"
	"log/slog"

	"github.com/patrolon/patrolon-core/src/internal/config"
)

// New returns a slog logger writing to w in the configured format.
func New(w io.Writer, level slog.Level, format string) *slog.Logger {
	opts := &slog.HandlerOptions{Level: level}
	if format == config.FormatText {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// Package pipeline wires ingest to storage, detection and export.
package pipeline

import (
	"context"
	"log/slog"

	"github.com/andyredo/ai-edr/server/internal/detect"
	"github.com/andyredo/ai-edr/server/internal/export"
	"github.com/andyredo/ai-edr/server/internal/model"
	"github.com/andyredo/ai-edr/server/internal/store"
)

type Pipeline struct {
	Sink   store.Sink
	Detect *detect.Engine
	Export *export.Manager
	Log    *slog.Logger
}

// Ingest persists events first (an error means the agent must retry), then
// runs detections and fans out to exporters. Detection and export problems
// never fail ingestion.
func (p *Pipeline) Ingest(ctx context.Context, evs []*model.Event) error {
	if len(evs) == 0 {
		return nil
	}
	if err := p.Sink.Write(ctx, evs); err != nil {
		return err
	}
	var extra []*model.Event
	for _, ev := range evs {
		p.Export.Publish(ev)
		if p.Detect == nil {
			continue
		}
		for _, r := range p.Detect.Process(ctx, ev) {
			if r.Finding != nil {
				extra = append(extra, r.Finding)
			}
		}
	}
	if len(extra) > 0 {
		if err := p.Sink.Write(ctx, extra); err != nil {
			p.Log.Warn("could not store server findings", "err", err)
		}
		for _, f := range extra {
			p.Export.Publish(f)
		}
	}
	return nil
}

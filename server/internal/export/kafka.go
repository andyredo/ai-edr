package export

import (
	"context"
	"errors"

	"github.com/andyredo/ai-edr/server/internal/config"
	"github.com/andyredo/ai-edr/server/internal/model"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/sasl/plain"
	"github.com/twmb/franz-go/pkg/sasl/scram"
)

type kafkaSender struct {
	c  config.Exporter
	cl *kgo.Client
}

func newKafka(c config.Exporter) (Sender, error) {
	if len(c.Brokers) == 0 || c.Topic == "" {
		return nil, errors.New("kafka needs brokers and topic")
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(c.Brokers...),
		kgo.DefaultProduceTopic(c.Topic),
		kgo.ProducerBatchCompression(kgo.ZstdCompression(), kgo.SnappyCompression(), kgo.NoCompression()),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ClientID("ai-edr-server"),
	}
	if c.UseTLS || c.TLS.CAFile != "" {
		tc, err := tlsConfig(c.TLS)
		if err != nil {
			return nil, err
		}
		opts = append(opts, kgo.DialTLSConfig(tc))
	}
	switch c.SASLMech {
	case "":
	case "plain":
		opts = append(opts, kgo.SASL(plain.Auth{User: c.Username, Pass: c.Password}.AsMechanism()))
	case "scram-sha-256":
		opts = append(opts, kgo.SASL(scram.Auth{User: c.Username, Pass: c.Password}.AsSha256Mechanism()))
	case "scram-sha-512":
		opts = append(opts, kgo.SASL(scram.Auth{User: c.Username, Pass: c.Password}.AsSha512Mechanism()))
	default:
		return nil, errors.New("unsupported sasl_mechanism")
	}
	cl, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, err
	}
	return &kafkaSender{c, cl}, nil
}

// Send keys records by agent_id so one host's events stay ordered.
func (k *kafkaSender) Send(ctx context.Context, batch []*model.Event) error {
	recs := make([]*kgo.Record, len(batch))
	for i, e := range batch {
		recs[i] = &kgo.Record{Key: []byte(e.AgentID), Value: payload(e, k.c.Format)}
	}
	res := k.cl.ProduceSync(ctx, recs...)
	var failed []*model.Event
	var first error
	for i, r := range res {
		if r.Err != nil {
			failed = append(failed, batch[i])
			if first == nil {
				first = r.Err
			}
		}
	}
	if len(failed) == 0 {
		return nil
	}
	return &PartialError{Retry: failed, Err: first}
}

func (k *kafkaSender) Close() error { k.cl.Close(); return nil }

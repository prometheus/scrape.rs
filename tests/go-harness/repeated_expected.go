// Copyright 2026 The Prometheus Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/model"
	"github.com/prometheus/prometheus/config"
	"github.com/prometheus/prometheus/discovery/targetgroup"
	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/scrape"
	"github.com/prometheus/prometheus/storage"
	"github.com/prometheus/prometheus/tsdb/chunkenc"
	"github.com/prometheus/prometheus/util/teststorage"
)

var repeatedFormats = []struct {
	suffix, protocol, contentType string
}{
	{".om2.txt", "OpenMetricsText2.0.0", "application/openmetrics-text; version=2.0.0; charset=utf-8"},
	{".om.txt", "OpenMetricsText1.0.0", "application/openmetrics-text; version=1.0.0; charset=utf-8"},
	{".prom.txt", "PrometheusText0.0.4", "text/plain; version=0.0.4; charset=utf-8"},
}

// writeRepeatedExpected copies the inputs in testdata/repeated, scrapes each one once with the
// pinned scrape.Manager into a real TSDB, and writes the samples the TSDB kept to
// <input>.expected. Those files are the reference for how a repeated series is deduplicated:
// part of it happens in the scrape loop (scrape_append_v2.go#L250-L251) and part in the TSDB
// commit, so the harness runs both instead of copying either rule. Each line is
// `name{labels} timestamp value` without the job and instance labels, and labels are left out
// when there are none.
func writeRepeatedExpected(outRoot string) ([]string, error) {
	inputs, err := copyDirFiles(filepath.Join("testdata", "repeated"), filepath.Join(outRoot, "repeated"), outRoot)
	if err != nil {
		return nil, err
	}

	synced := inputs
	for _, rel := range inputs {
		expected, err := writeRepeatedCase(outRoot, rel)
		if err != nil {
			return nil, err
		}
		synced = append(synced, expected)
	}
	return synced, nil
}

func writeRepeatedCase(outRoot, rel string) (string, error) {
	inPath := filepath.Join(outRoot, filepath.FromSlash(rel))
	body, err := os.ReadFile(inPath)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", inPath, err)
	}
	protocol, contentType := "", ""
	for _, f := range repeatedFormats {
		if strings.HasSuffix(rel, f.suffix) {
			protocol, contentType = f.protocol, f.contentType
			break
		}
	}
	if protocol == "" {
		return "", fmt.Errorf("%s: unknown input suffix", rel)
	}
	samples, err := scrapeOnceIntoTSDB(protocol, contentType, body)
	if err != nil {
		return "", fmt.Errorf("%s: %w", rel, err)
	}
	outPath := inPath + ".expected"
	if err := os.WriteFile(outPath, []byte(samples), 0o644); err != nil {
		return "", fmt.Errorf("write %s: %w", outPath, err)
	}
	return rel + ".expected", nil
}

// firstScrapeAppendable commits only the first scrape, so later scrapes and the staleness
// markers written on stop never change what the TSDB holds.
type firstScrapeAppendable struct {
	storage.AppendableV2
	used      atomic.Bool
	committed chan error
}

func (a *firstScrapeAppendable) AppenderV2(ctx context.Context) storage.AppenderV2 {
	if a.used.Swap(true) {
		return rollbackAppender{a.AppendableV2.AppenderV2(ctx)}
	}
	return &signalingAppender{AppenderV2: a.AppendableV2.AppenderV2(ctx), committed: a.committed}
}

type signalingAppender struct {
	storage.AppenderV2
	committed chan error
}

func (a *signalingAppender) Commit() error {
	err := a.AppenderV2.Commit()
	a.committed <- err
	return err
}

func (a *signalingAppender) Rollback() error {
	err := a.AppenderV2.Rollback()
	a.committed <- errors.Join(errors.New("first scrape rolled back"), err)
	return err
}

type rollbackAppender struct{ storage.AppenderV2 }

func (a rollbackAppender) Commit() error { return a.Rollback() }

// scrapeOnceIntoTSDB serves body from a test server, scrapes it once, and renders every sample
// the TSDB kept as `name{labels} timestamp value`, sorted. A timestamp equal to the scrape time
// (the timestamp of `up`) is written as `default`, so the output does not depend on the clock.
func scrapeOnceIntoTSDB(protocol, contentType string, body []byte) (string, error) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		return "", err
	}

	st, err := teststorage.NewWithError()
	if err != nil {
		return "", err
	}
	defer st.Close()
	app := &firstScrapeAppendable{AppendableV2: st, committed: make(chan error, 1)}

	cfg, err := config.Load(fmt.Sprintf(`
global:
  scrape_interval: 100ms
  scrape_timeout: 100ms
scrape_configs:
- job_name: repeated
  honor_timestamps: true
  scrape_protocols: [%s]
`, protocol), nil)
	if err != nil {
		return "", err
	}
	opts := &scrape.Options{EnableOpenMetrics2: true, DiscoveryReloadOnStartup: true}
	m, err := scrape.NewManager(opts, nil, nil, nil, app, prometheus.NewRegistry())
	if err != nil {
		return "", err
	}
	if err := m.ApplyConfig(cfg); err != nil {
		return "", err
	}
	targets := make(chan map[string][]*targetgroup.Group, 1)
	targets <- map[string][]*targetgroup.Group{"repeated": {{
		Source:  "repeated",
		Targets: []model.LabelSet{{model.AddressLabel: model.LabelValue(u.Host)}},
	}}}
	go func() { _ = m.Run(targets) }()
	select {
	case err = <-app.committed:
	case <-time.After(30 * time.Second):
		err = errors.New("no scrape within 30s")
	}
	m.Stop()
	if err != nil {
		return "", err
	}
	return renderTSDB(st)
}

func renderTSDB(st storage.Queryable) (string, error) {
	q, err := st.Querier(math.MinInt64, math.MaxInt64)
	if err != nil {
		return "", err
	}
	defer q.Close()

	set := q.Select(context.Background(), true, nil, labels.MustNewMatcher(labels.MatchRegexp, model.MetricNameLabel, ".+"))
	type sample struct {
		lset labels.Labels
		t    int64
		v    float64
	}
	var samples []sample
	defaultTS := int64(math.MinInt64)
	for set.Next() {
		series := set.At()
		it := series.Iterator(nil)
		for vt := it.Next(); vt != chunkenc.ValNone; vt = it.Next() {
			if vt != chunkenc.ValFloat {
				return "", fmt.Errorf("%s: unsupported sample type %s", series.Labels(), vt)
			}
			t, v := it.At()
			if series.Labels().Get(model.MetricNameLabel) == "up" {
				if v != 1 {
					return "", fmt.Errorf("scrape failed: up is %v", v)
				}
				defaultTS = t
			}
			samples = append(samples, sample{series.Labels(), t, v})
		}
		if err := it.Err(); err != nil {
			return "", err
		}
	}
	if err := set.Err(); err != nil {
		return "", err
	}
	if defaultTS == math.MinInt64 {
		return "", errors.New("no up sample")
	}

	var lines []string
	for _, s := range samples {
		name := s.lset.Get(model.MetricNameLabel)
		if name == "up" || strings.HasPrefix(name, "scrape_") {
			continue
		}
		var out strings.Builder
		out.WriteString(name)
		sep := byte('{')
		s.lset.Range(func(l labels.Label) {
			switch l.Name {
			case model.MetricNameLabel, model.JobLabel, model.InstanceLabel:
				return
			}
			out.WriteByte(sep)
			sep = ','
			out.WriteString(l.Name)
			out.WriteByte('=')
			out.WriteString(strconv.Quote(l.Value))
		})
		if sep == ',' {
			out.WriteByte('}')
		}
		out.WriteByte(' ')
		if s.t == defaultTS {
			out.WriteString("default")
		} else {
			out.WriteString(strconv.FormatInt(s.t, 10))
		}
		out.WriteByte(' ')
		out.WriteString(strconv.FormatFloat(s.v, 'g', -1, 64))
		lines = append(lines, out.String())
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n") + "\n", nil
}

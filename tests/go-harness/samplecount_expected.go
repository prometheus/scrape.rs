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
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sort"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/model/textparse"
)

const (
	promContentType     = "text/plain; version=0.0.4"
	omContentType       = "application/openmetrics-text; version=1.0.0"
	om2ContentType      = "application/openmetrics-text; version=2.0.0"
	protobufContentType = "application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited"
)

// sampleCountOptions mirror the ParserOptions scrapeLoopAppender.append passes to
// textparse.New, with native histogram scraping, OpenMetrics 2.0 and start
// timestamps on, because the Arrow decoder always ingests native histograms and
// turns `_created` into a start timestamp. Classic histograms are not converted
// to NHCB, which is the scrape config default.
var sampleCountOptions = textparse.ParserOptions{
	IgnoreNativeHistograms:  false,
	OpenMetricsSkipSTSeries: true,
	EnableOpenMetrics2:      true,
}

// writeSampleCountExpected writes the number of samples Go's scrape loop counts
// as `scrape_samples_scraped` for each parser fixture to testdata/samplecount/.
func writeSampleCountExpected(outRoot string, nhcbInputs []string) ([]string, error) {
	om, err := globInputs(outRoot, omParseInputGlobs)
	if err != nil {
		return nil, err
	}
	om2, err := globInputs(outRoot, om2ParseInputGlobs)
	if err != nil {
		return nil, err
	}
	groups := []struct {
		contentType string
		inputs      []string
	}{
		{promContentType, promParseInputs},
		{omContentType, om},
		{om2ContentType, om2},
		{protobufContentType, append(append([]string{}, protobufParseInputs...), nhcbInputs...)},
	}

	var written []string
	for _, group := range groups {
		for _, input := range group.inputs {
			var renderErr error
			err := writeExpected(outRoot, "samplecount", input, func(data []byte) string {
				var out string
				out, renderErr = renderSampleCount(data, group.contentType)
				return out
			})
			if err != nil {
				return nil, err
			}
			if renderErr != nil {
				return nil, fmt.Errorf("%s: %w", input, renderErr)
			}
			written = append(written, "samplecount/"+input)
		}
	}
	return written, nil
}

// renderSampleCount reads each counted entry with Series or Histogram, like
// scrapeLoopAppender.append. The protobuf parser only ends a summary without
// quantiles inside Series, so skipping the call counts an extra series.
func renderSampleCount(data []byte, contentType string) (string, error) {
	// A non-nil error with a parser is a fallback warning, which the scrape loop also ignores.
	parser, err := textparse.New(data, contentType, labels.NewSymbolTable(), sampleCountOptions)
	if parser == nil {
		return "", fmt.Errorf("no parser for %q: %w", contentType, err)
	}
	total := 0
	for {
		entry, err := parser.Next()
		if errors.Is(err, io.EOF) {
			return fmt.Sprintf("samples %d\n", total), nil
		}
		if err != nil {
			return fmt.Sprintf("samples %d\nerror\n", total), nil
		}
		switch entry {
		case textparse.EntrySeries:
			parser.Series()
		case textparse.EntryHistogram:
			parser.Histogram()
		case textparse.EntryType, textparse.EntryHelp, textparse.EntryUnit, textparse.EntryComment:
			continue
		default:
			return "", fmt.Errorf("unexpected entry type %d after %d samples", entry, total)
		}
		total++
	}
}

func globInputs(outRoot string, globs []string) ([]string, error) {
	var inputs []string
	for _, glob := range globs {
		matches, err := filepath.Glob(filepath.Join(outRoot, glob))
		if err != nil {
			return nil, fmt.Errorf("glob %s: %w", glob, err)
		}
		for _, match := range matches {
			rel, err := filepath.Rel(outRoot, match)
			if err != nil {
				return nil, err
			}
			inputs = append(inputs, filepath.ToSlash(rel))
		}
	}
	sort.Strings(inputs)
	return inputs, nil
}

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
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"

	"github.com/prometheus/prometheus/model/labels"
	"github.com/prometheus/prometheus/model/textparse"
)

// nhcbTextCases are the text inputs of nhcbparse_test.go, written to testdata/textparse/.
// A case with a varName comes from that variable in funcName, and one without from the
// string funcName returns. TestNHCBNotCorruptMetricNameAfterRead parses inputOM as both
// Prometheus text and OpenMetrics.
var nhcbTextCases = []struct {
	funcName string
	varName  string
	outName  string
}{
	{"TestNHCBParserOnOMParser", "input", "TestNHCBParserOnOMParser.om.txt"},
	{"TestNHCBParserOMParser_MultipleHistograms", "input", "TestNHCBParserOMParser_MultipleHistograms.om.txt"},
	{"TestNHCBParserErrorHandling", "input", "TestNHCBParserErrorHandling.om.txt"},
	{"TestNHCBNotCorruptMetricNameAfterRead", "inputOM", "TestNHCBNotCorruptMetricNameAfterRead.om.txt"},
	{"TestNHCBNotCorruptMetricNameAfterRead", "inputOM", "TestNHCBNotCorruptMetricNameAfterRead.prom.txt"},
	{"createTestOpenMetricsHistogram", "", "createTestOpenMetricsHistogram.om.txt"},
	{"createTestPromHistogram", "", "createTestPromHistogram.prom.txt"},
}

// writeNHCBTextInputs writes nhcbTextCases from srcFile to testdata/textparse/.
func writeNHCBTextInputs(outRoot, srcFile string) ([]string, error) {
	var written []string
	for _, tc := range nhcbTextCases {
		var input string
		var err error
		if tc.varName != "" {
			input, err = extractFuncVarLiteral(srcFile, tc.funcName, tc.varName)
		} else {
			input, err = extractFuncReturnLiteral(srcFile, tc.funcName)
		}
		if err != nil {
			return nil, err
		}
		rel := "textparse/" + tc.outName
		if err := os.WriteFile(filepath.Join(outRoot, rel), []byte(input), 0o644); err != nil {
			return nil, fmt.Errorf("write %s: %w", rel, err)
		}
		written = append(written, rel)
	}
	return written, nil
}

// extractFuncReturnLiteral returns the string literal that funcName returns, when its
// body is a single return statement.
func extractFuncReturnLiteral(srcFile, funcName string) (string, error) {
	fset := token.NewFileSet()
	fileNode, err := parser.ParseFile(fset, srcFile, nil, 0)
	if err != nil {
		return "", fmt.Errorf("parse %s: %w", srcFile, err)
	}
	for _, decl := range fileNode.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != funcName || fn.Body == nil {
			continue
		}
		if len(fn.Body.List) != 1 {
			return "", fmt.Errorf("%s: %s has more than a return statement", fset.Position(fn.Pos()), funcName)
		}
		ret, ok := fn.Body.List[0].(*ast.ReturnStmt)
		if !ok || len(ret.Results) != 1 {
			return "", fmt.Errorf("%s: %s does not return one value", fset.Position(fn.Pos()), funcName)
		}
		value, ok := evalStringExpr(ret.Results[0])
		if !ok {
			return "", fmt.Errorf("%s: %s returns a non-literal expression", fset.Position(fn.Pos()), funcName)
		}
		return value, nil
	}
	return "", fmt.Errorf("could not find %s in %s", funcName, srcFile)
}

// writeNHCBParseExpected runs textparse.NewNHCBParser around the Prometheus text,
// OpenMetrics 1.0, and OpenMetrics 2.0 parsers on the inputs of writePromParseExpected,
// writeOMParseExpected, and writeOM2ParseExpected, and writes the entries to
// testdata/nhcbparse/<format>/. The options are the ones Prometheus's scrape loop uses
// with convert_classic_histograms_to_nhcb: classic series are dropped, and start
// timestamps are read, except in Prometheus text, which has none.
func writeNHCBParseExpected(outRoot string) ([]string, error) {
	omInputs, err := globInputs(outRoot, omParseInputGlobs)
	if err != nil {
		return nil, err
	}
	om2Inputs, err := globInputs(outRoot, om2ParseInputGlobs)
	if err != nil {
		return nil, err
	}
	formats := []struct {
		dir             string
		inputs          []string
		startTimestamps bool
		newParser       func([]byte, *labels.SymbolTable) textparse.Parser
	}{
		{"promparse", promParseInputs, false, func(data []byte, st *labels.SymbolTable) textparse.Parser {
			return textparse.NewPromParser(data, st, false)
		}},
		{"omparse", omInputs, true, func(data []byte, st *labels.SymbolTable) textparse.Parser {
			return textparse.NewOpenMetricsParser(data, st, textparse.WithOMParserSTSeriesSkipped())
		}},
		{"om2parse", om2Inputs, true, func(data []byte, st *labels.SymbolTable) textparse.Parser {
			return textparse.NewOpenMetrics2Parser(data, st, textparse.ParserOptions{})
		}},
	}
	var written []string
	for _, format := range formats {
		outDir := "nhcbparse/" + format.dir
		for _, input := range format.inputs {
			err := writeExpected(outRoot, outDir, input, func(data []byte) string {
				st := labels.NewSymbolTable()
				parser := textparse.NewNHCBParser(format.newParser(data, st), st, false, format.startTimestamps)
				return renderEntries(parser, format.startTimestamps)
			})
			if err != nil {
				return nil, err
			}
			written = append(written, outDir+"/"+input)
		}
	}
	return written, nil
}

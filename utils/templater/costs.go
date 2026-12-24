// Copyright © 2026 Bank-Vaults Maintainers
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package templater

import (
	"math"
	"reflect"
	"regexp"
	"regexp/syntax"
	"strings"

	"emperror.dev/errors"
)

const (
	maxPrintfWidth  = 1_000_000
	floatWidth      = 320
	patternUnits    = 256
	wideClassFactor = 128
)

type (
	arguments    []reflect.Value
	functionCost func(m *meter, args arguments) error
)

func (a arguments) text(i int) string    { return a[i].String() }
func (a arguments) length(i int) float64 { return float64(a[i].Len()) }
func (a arguments) number(i int) float64 { return float64(a[i].Int()) }

func (a arguments) elements(i int) float64 {
	if v := a[i].Elem(); v.Kind() == reflect.Slice || v.Kind() == reflect.Array {
		return float64(v.Len())
	}

	return 1
}

var (
	// functionCosts holds the extra cost of functions that can take or return much more than the size of their arguments.
	functionCosts = map[string]functionCost{
		"repeat":    units(func(a arguments) float64 { return a.number(0) * a.length(1) }),
		"until":     units(func(a arguments) float64 { return rangeUnits(0, a.number(0), 1) }),
		"untilStep": units(func(a arguments) float64 { return rangeUnits(a.number(0), a.number(1), a.number(2)) }),
		"seq":       units(seqUnits),
		"indent":    units(indentUnits),
		"nindent":   units(indentUnits),
		"replace":   units(func(a arguments) float64 { return float64(strings.Count(a.text(2), a.text(0))) * a.length(1) }),
		"join":      units(func(a arguments) float64 { return a.length(0) * a.elements(1) }),
		"wrapWith":  units(func(a arguments) float64 { return 2 * (a.length(2)/max(a.number(0), 1) + 1) * a.length(1) }),
		"split":     units(func(a arguments) float64 { return splitUnits(a.text(0), a.text(1)) }),
		"splitn":    units(func(a arguments) float64 { return splitUnits(a.text(0), a.text(2)) }),
		"trimAll":   units(func(a arguments) float64 { return a.length(0) * a.length(1) }),
		"trimall":   units(func(a arguments) float64 { return a.length(0) * a.length(1) }),

		"divf":        units(func(a arguments) float64 { return 8 * a.length(1) * a.length(1) }),
		"uniq":        weighted(func(a arguments) float64 { return a.elements(0) / elementUnits }, 0),
		"mustUniq":    weighted(func(a arguments) float64 { return a.elements(0) / elementUnits }, 0),
		"without":     weighted(func(a arguments) float64 { return a.length(1) / elementUnits }, 0),
		"mustWithout": weighted(func(a arguments) float64 { return a.length(1) / elementUnits }, 0),

		"fromJson":         units(jsonUnits),
		"mustFromJson":     units(jsonUnits),
		"toJson":           escaped,
		"mustToJson":       escaped,
		"toRawJson":        escaped,
		"mustToRawJson":    escaped,
		"toPrettyJson":     indented,
		"mustToPrettyJson": indented,
		"quote":            escaped,
		"html":             escaped,
		"js":               escaped,
		"urlquery":         escaped,
		"printf":           weighted(printfWeight, 1),

		"regexMatch":                 units(regexUnits),
		"mustRegexMatch":             units(regexUnits),
		"regexFind":                  units(regexUnits),
		"mustRegexFind":              units(regexUnits),
		"regexFindAll":               everyMatch(func(arguments, string) float64 { return 2 * elementUnits }),
		"mustRegexFindAll":           everyMatch(func(arguments, string) float64 { return 2 * elementUnits }),
		"regexSplit":                 everyMatch(func(arguments, string) float64 { return 2 * elementUnits }),
		"mustRegexSplit":             everyMatch(func(arguments, string) float64 { return 2 * elementUnits }),
		"regexReplaceAll":            everyMatch(replaceUnits),
		"mustRegexReplaceAll":        everyMatch(replaceUnits),
		"regexReplaceAllLiteral":     everyMatch(replaceUnits),
		"mustRegexReplaceAllLiteral": everyMatch(replaceUnits),
	}

	escaped  = weighted(func(arguments) float64 { return 6 }, 0)
	indented = weighted(func(arguments) float64 { return 12 }, 0)
)

func units(cost func(a arguments) float64) functionCost {
	return func(m *meter, a arguments) error { return m.spend(cost(a)) }
}

func weighted(weight func(a arguments) float64, value int) functionCost {
	return func(m *meter, a arguments) error { return m.budget.spendWeighted(a[value], weight(a), 0) }
}

func rangeUnits(start, stop, step float64) float64 {
	// The counter would overflow and never reach the end.
	if math.Abs(stop)+math.Abs(step) > 1<<62 {
		return math.Inf(1)
	}

	return 2 * elementUnits * (math.Abs(stop-start)/max(math.Abs(step), 1) + 1)
}

func seqUnits(a arguments) float64 {
	params := a[0]
	number := func(i int) float64 { return float64(params.Index(i).Int()) }

	switch params.Len() {
	case 1:
		return rangeUnits(0, number(0), 1)
	case 2:
		return rangeUnits(number(0), number(1), 1)
	case 3:
		return rangeUnits(number(0), number(2), number(1))
	default:
		return 0
	}
}

func indentUnits(a arguments) float64 {
	return a.number(0) * float64(strings.Count(a.text(1), "\n")+1)
}

func splitUnits(separator, text string) float64 {
	return 8 * elementUnits * float64(strings.Count(text, separator)+1)
}

func jsonUnits(a arguments) float64 {
	text := a.text(0)

	return 4 * elementUnits * float64(strings.Count(text, ",")+strings.Count(text, "[")+strings.Count(text, "{"))
}

// printfWeight returns how many times printf can write its arguments.
func printfWeight(a arguments) float64 {
	weight, width, inVerb := 1.0, 0.0, false
	for _, r := range a.text(0) {
		switch {
		case r == '%':
			weight++
			inVerb = true
		case !inVerb:
			continue
		case r >= '0' && r <= '9':
			width = min(width*10+float64(r-'0'), maxPrintfWidth)

			continue
		case r == '*':
			width = maxPrintfWidth
		case r == 'f' || r == 'F':
			width = max(width, floatWidth)
			inVerb = false
		default:
			inVerb = strings.ContainsRune("+-# .[]", r)
		}
		weight += width / elementUnits
		width = 0
	}

	return weight
}

// wideClasses matches the syntax that turns a few bytes of a pattern into thousands of character ranges.
var wideClasses = regexp.MustCompile(`\\[pP]|\(\?[imsU-]*i`)

func regexUnits(a arguments) float64 {
	pattern := a.text(0)
	units := patternUnits * a.length(0)
	if wideClasses.MatchString(pattern) {
		units *= wideClassFactor
	}
	if units > budgetUnits {
		return units
	}

	expression, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return units
	}

	// Every state of a search holds the positions of all capture groups.
	return units + regexSize(expression)*(a.length(1)+4*elementUnits+float64(expression.MaxCap()))
}

// everyMatch pays for finding all matches. The search for each of them can read all of the remaining text, which only the clock can limit.
func everyMatch(cost func(a arguments, match string) float64) functionCost {
	return func(m *meter, a arguments) error {
		if err := m.spend(regexUnits(a)); err != nil {
			return err
		}

		expression, err := regexp.Compile(a.text(0))
		if err != nil {
			return errors.WrapIf(err, "invalid regular expression")
		}
		expression.ReplaceAllStringFunc(a.text(1), func(match string) string {
			if err := m.spend(cost(a, match)); err != nil {
				panic(err)
			}

			return ""
		})

		return nil
	}
}

func replaceUnits(a arguments, match string) float64 {
	return float64(len(match)+1) * a.length(2)
}

func regexSize(expression *syntax.Regexp) float64 {
	size := 1.0
	if expression.Op == syntax.OpLiteral {
		size = float64(len(expression.Rune))
	}
	for _, sub := range expression.Sub {
		size += regexSize(sub)
	}
	if expression.Op == syntax.OpRepeat {
		size *= float64(max(expression.Min, expression.Max, 1))
	}

	return size
}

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
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const limitError = "untrusted references need too much time or memory"

func TestHermeticTemplate_StopsExpensiveTemplates(t *testing.T) {
	templater := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter)
	data := map[string]any{"value": strings.Repeat("a", 100_000)}

	tests := map[string]struct{ template, want string }{
		"map that contains itself": {`${ $d := dict }${ $_ := set $d "a" $d }${ $d }`, "nested too deeply"},
		"value that doubles":       {`${ $l := list "x" }` + strings.Repeat(`${ $l = list $l $l }`, 40) + `${ $l }`, limitError},
		"string that doubles":      {`${ $s := "x" }` + strings.Repeat(`${ $s = print $s $s }`, 40), limitError},
		"nested toJson":            {`${ $s := "\\" }` + strings.Repeat(`${ $s = toJson $s }`, 40), limitError},
		"argument that grows": {
			`${ $d := dict }${ $l := list $d }` + strings.Repeat(`${ $l = concat $l $l }`, 12) + `${ print $l (set $d "a" .value) }`,
			"error calling print: " + limitError,
		},
		"list of versions": {
			`${ $v := semver "1.2.3-` + strings.Repeat("a", 240) + `" }${ $d := dict }${ $l := list $d }` + strings.Repeat(`${ $l = concat $l $l }`, 9) +
				`${ $_ := set $d "a" (list` + strings.Repeat(" $v", 500) + `) }${ print $l }`,
			"error calling print: " + limitError,
		},
		"compared maps":              {`${ $d := dict }${ eq $d (set $d "a" .value) }`, "can't be compared"},
		"compared maps in a chain":   {`${ $d := dict }${ (dict "a" (eq $d $d)).a }`, "can't be compared"},
		"compared list from a pipe":  {`${ list 1 | ne (list 2) }`, "can't be compared"},
		"loop over a number":         {`${ range 100000000 }${ end }`, limitError},
		"loop in else":               {`${ if false }${ else }${ range 100000000 }${ end }${ end }`, limitError},
		"loop in with":               {`${ with 1 }${ range 100000000 }${ end }${ end }`, limitError},
		"nested loops":               {`${ range 10000 }${ range 10000 }${ end }${ end }`, limitError},
		"loop that prints text":      {`${ range 10000 }` + strings.Repeat("x", 10_000) + `${ end }`, limitError},
		"loop that prints a value":   {`${ range 10000 }${ $.value }${ end }`, limitError},
		"many variables":             {strings.Repeat(`${$a:=1}`, 20_000), limitError},
		"recursion":                  {`${ define "a" }${ template "a" }${ end }${ template "a" }`, "not allowed"},
		"recursion in a dead branch": {`${ define "a" }${ end }${ if false }${ else }${ template "a" }${ end }`, "not allowed"},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := templater.HermeticTemplate(tt.template, data)
			require.ErrorContains(t, err, tt.want)
		})
	}
}

func TestHermeticTemplate_MergeCannotNestAMapInItself(t *testing.T) {
	for _, function := range []string{"merge", "mergeOverwrite", "mustMerge", "mustMergeOverwrite"} {
		t.Run(function, func(t *testing.T) {
			template := `${ $d := dict "a" 1 }${ $_ := ` + function + ` $d (dict "b" $d "c" (list $d)) }${ $d | toJson }`

			got, err := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter).HermeticTemplate(template, nil)
			require.NoError(t, err)
			assert.JSONEq(t, `{"a": 1, "b": {"a": 1}, "c": [{"a": 1}]}`, got.String())
		})
	}
}

func TestHermeticTemplate_FunctionsPayBeforeTheyRun(t *testing.T) {
	templater := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter)
	data := map[string]any{"value": strings.Repeat("a", 100_000), "large": strings.Repeat("a", 5<<20), "floats": slices.Repeat([]any{1e308}, 100_000)}

	tests := []struct{ function, arguments string }{
		{"repeat", `100000000 "x"`},
		{"until", `100000000`},
		{"until", `-100000000`},
		{"untilStep", `0 1000000000 10`},
		{"untilStep", `0 9223372036854775807 4611686018427387904`},
		{"untilStep", `0 -9223372036854775808 -4611686018427387904`},
		{"seq", `100000000`},
		{"seq", `0 2 100000000`},
		{"seq", `1 4611686018427387904 9223372036854775806`},
		{"indent", `100000000 "x"`},
		{"nindent", `100000000 "x"`},
		{"replace", `"a" .value .value`},
		{"join", `.value (until 10000)`},
		{"wrapWith", `1 .value .value`},
		{"split", `"" .large`},
		{"splitn", `"" 10000000 .large`},
		{"trimAll", `(print .value "é") (print .value "x")`},
		{"trimall", `(print .value "é") (print .value "x")`},
		{"uniq", `(until 20000)`},
		{"without", `(until 100000)` + strings.Repeat(" -1", 5000)},
		{"divf", `1` + strings.Repeat(" 3e-300", 5000)},
		{"fromJson", `(printf "[%s0]" (repeat 1000000 "0,"))`},
		{"toJson", `.large`},
		{"toRawJson", `.large`},
		{"toPrettyJson", `.large`},
		{"quote", `.large`},
		{"html", `.large`},
		{"js", `.large`},
		{"urlquery", `.large`},
		{"printf", `"` + strings.Repeat("%999999d", 100) + `" ` + strings.Repeat("1 ", 100)},
		{"printf", `"` + strings.Repeat("%.999999f", 100) + `" ` + strings.Repeat("1.0 ", 100)},
		{"printf", `"` + strings.Repeat("%*d", 100) + `" ` + strings.Repeat("999999 1 ", 100)},
		{"printf", `"` + strings.Repeat("%[1]s", 1000) + `" .value`},
		{"printf", `"%999999d" (until 200)`},
		{"printf", `"%f" .floats`},
		{"regexMatch", `(printf "(%s)$" (repeat 900 "a?")) .value`},
		{"regexMatch", `"(((a{10}){10}){10}b?){1}c" (repeat 100000 "a")`},
		{"regexMatch", `(repeat 20000 "\\pL") "x"`},
		{"regexMatch", `(print "(?i)" (repeat 4000 "[B-\U0001E942]")) "x"`},
		{"regexMatch", `(print "(?s-i:x)(?mi:" (repeat 4000 "[B-\U0001E942]") ")") "x"`},
		{"regexMatch", `(repeat 10000 "(a)|") "a"`},
		{"regexFind", `(printf "(%s)$" (repeat 900 "a?")) .value`},
		{"regexFindAll", `"" .large -1`},
		{"regexSplit", `"" .large -1`},
		{"regexReplaceAll", `"a" .value .value`},
		{"regexReplaceAll", `"(a+)" .value (repeat 10000 "$1")`},
		{"regexReplaceAllLiteral", `"a" .value .value`},
	}

	tested := map[string]bool{}
	for _, tt := range tests {
		for _, function := range []string{tt.function, "must" + strings.ToUpper(tt.function[:1]) + tt.function[1:]} {
			if _, ok := functionCosts[function]; !ok {
				continue
			}
			tested[function] = true

			t.Run(function, func(t *testing.T) {
				_, err := templater.HermeticTemplate("${ $_ := "+function+" "+tt.arguments+" }", data)
				require.ErrorContains(t, err, "error calling "+function+": "+limitError)
			})
		}
	}

	for function := range functionCosts {
		assert.True(t, tested[function], "add a test for %s", function)
	}
}

func TestHermeticTemplate_CopiesNoSpareCapacity(t *testing.T) {
	template := `${ $empty := slice .list 0 0 }${ $copies := list }${ range 1000 }${ $copies = append $copies (deepCopy $empty) }${ end }`
	data := map[string]any{"list": make([]any, 100_000)}

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter).HermeticTemplate(template, data)
	runtime.ReadMemStats(&after)

	require.NoError(t, err)
	assert.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(100<<20))
}

func TestHermeticTemplate_StopsSlowTemplates(t *testing.T) {
	templater := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter)

	for _, function := range []string{"regexFindAll", "regexSplit"} {
		t.Run(function, func(t *testing.T) {
			budget := NewBudget()
			budget.time.Store(int64(50 * time.Millisecond))

			_, err := templater.WithBudget(budget).HermeticTemplate(`${ $_ := `+function+` "a*x|a" (repeat 100000 "a") -1 }`, nil)
			require.ErrorContains(t, err, "error calling "+function+": "+limitError)

			_, err = templater.WithBudget(budget).HermeticTemplate(`${ .user }`, map[string]any{"user": "app"})
			require.ErrorContains(t, err, limitError, "templates share the time")
		})
	}
}

func TestHermeticTemplate_AllowsLargeHonestInput(t *testing.T) {
	users := make([]any, 500)
	for i := range users {
		users[i] = map[string]any{"name": "user-" + strings.Repeat("x", i%50), "password": strings.Repeat("p", 24)}
	}
	data := map[string]any{
		"users": users,
		"keys":  map[string]any{"token": strings.Repeat("a", 2240), "tls-1": strings.Repeat("k", 500_000), "tls-2": strings.Repeat("k", 400_000)},
		"text":  strings.Repeat("line of text\n", 20_000),
		"user":  "app",
	}

	for _, template := range []string{
		`${ printf "{\"auths\":{\"123456789012.dkr.ecr.eu-west-1.amazonaws.com\":{\"auth\":\"%s\"}}}" (printf "AWS:%s" .keys.token | b64enc) }`,
		strings.Repeat(`${ index .keys "token" }${ get .keys "token" }`, 50),
		`${ range $i, $u := .users }${ (index $.users $i).name }${ end }`,
		`${ $l := list }${ range .users }${ $l = append $l (print .name ":5432") }${ end }${ join "," $l }`,
		`${ $d := dict }${ range .users }${ $_ := set $d .name .password }${ end }${ toJson $d }`,
		`${ range .users }${ regexMatch "^[a-z0-9-]+\\.example\\.com$" .name }${ end }`,
		`${ regexReplaceAll "\n" .text "\\n" }`,
		`${ regexReplaceAll "[ \\t]+" .text " " | b64enc | quote }`,
		`${ range .users }${ .name }=${ .password | sha256sum }${ "\n" }${ end }`,
		strings.Repeat("key: value\n", 50_000) + strings.Repeat(`${ .user }`, 20),
	} {
		t.Run(template[:min(len(template), 60)], func(t *testing.T) {
			_, err := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter).HermeticTemplate(template, data)
			require.NoError(t, err)
		})
	}
}

func TestHermeticTemplate_MatchesTemplate(t *testing.T) {
	templater := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter)
	data := func() map[string]any {
		return map[string]any{
			"user":     "app",
			"password": `p"a<s>s`,
			"cert":     "-----BEGIN-----\n" + strings.Repeat("YWFhYWFh\n", 1000) + "-----END-----",
			"json":     `{"hosts":["a","b"],"port":5432}`,
			"hosts":    []any{"db-0", "db-1", "db-1"},
			"nested":   map[string]any{"b": 2, "a": map[string]any{"deep": "x"}},
			"null":     nil,
		}
	}

	tests := []string{
		`plain`,
		`${ .user }:${ .password }`,
		`${ .missing }|${ .null }|${ .missing | default "fallback" }|${ .null | quote }`,
		`${ .nested.a.deep }|${ .nested }|${ (.nested).b }|${ index .nested "a" "deep" }`,
		`${ .cert | b64enc | b64dec | nindent 4 }`,
		`${ .cert | toJson }`,
		`${ range $i, $h := .hosts }${ if $i },${ end }${ $h }:${ $.user }${ end }`,
		`${ range .missing }x${ else }empty${ end }`,
		`${ range $k, $v := .nested }${ $k }=${ $v };${ end }`,
		`${ range 3 }${ . }${ end }${ range $i := until 5 }${ if eq $i 1 }${ continue }${ end }${ if gt $i 3 }${ break }${ end }${ $i }${ end }`,
		`${ $s := "" }${ range .hosts }${ $s = print $s . "," }${ end }${ $s | trimSuffix "," }`,
		`${ with .nested.a }${ .deep }${ end }${ with .missing }x${ else with .user }${ . }${ end }`,
		`${ if and .user (or .missing .password) }yes${ else }no${ end }${ if not .missing }!${ end }`,
		`${ and .missing (fail "not evaluated") }${ or .user (fail "not evaluated") }`,
		`${ eq .missing .user }|${ eq .null nil }|${ ne .user "app" }|${ .user | eq "app" }|${ eq (len .hosts) 3 }|${ eq .user "x" "app" }`,
		`${ (fromJson .json).port }|${ join "," (fromJson .json).hosts }|${ .json | fromJson | toPrettyJson }`,
		`${ .hosts | uniq | join ";" }|${ without .hosts "db-0" }|${ has "db-0" .hosts }|${ splitList "-" "a-b" }|${ (split "-" "a-b")._1 }`,
		`${ $d := dict "a" 1 }${ $_ := set $d "b" (list 1 2) }${ $d | toJson }${ keys $d | sortAlpha }${ unset $d "a" }`,
		`${ $a := dict "x" (dict "y" 1) }${ $b := dict "x" (dict "z" 2) "l" (list 1) }${ merge $a $b | toJson }|${ mergeOverwrite $a (dict "x" 3) $b }|${ $b }`,
		`${ regexReplaceAll "a(b*)" "abba" "${1}x" }|${ regexFindAll "[a-z]" "ab1c" -1 }|${ regexMatch "^[a-z]{1,63}$" .user }`,
		`${ regexFindAll "a*x|a" "aaxa" 2 }|${ regexSplit "," "a,b" -1 }|${ regexReplaceAllLiteral "(?i)A" "aA" "$1" }`,
		`${ printf "%-10s|%05d|%s:%s" .user 42 .user .password }|${ html .password }|${ js .password }|${ urlquery .password }`,
		`${ print .user 1 2 "x" }|${ println .user 1 }|${ printf "arn:aws:iam::123456789012:role/%s" .user }|${ divf 10 4 }`,
		`${ .user | upper | repeat 3 }|${ replace "p" "q" .user }|${ trimAll "\"" "\"x\"" }|${ indent 2 "a\nb" }|${ seq 1 2 9 }|${ wrapWith 3 "-" "abc def" }`,
		`${ semverCompare "^1.2.0" "1.3.4" }|${ (semver "1.2.3").Minor }|${ add 1 2 | mul 3 }|${ len .hosts }|${ slice .hosts 1 2 }`,
		`${ derivePassword 1 "long" "a" "b" "c" }|${ sha256sum .password }|${ ternary "a" "b" true }|${ tuple 1 "a" }`,
		`${- /* comment */ -} ${ toString 12 | atoi }`,
		`${ upper }`, `${ .missing | upper }`, `${ .user.x }`, `${ index .hosts 9 }`, `${ fail "stop" }`, `${ regexMatch "(" "x" }`, `${ mustFromJson "{" }`, `${ .user `,
	}

	for _, template := range tests {
		t.Run(template, func(t *testing.T) {
			want, wantErr := templater.Template(template, data())
			got, err := templater.HermeticTemplate(template, data())
			if wantErr != nil {
				require.Error(t, err)
				require.NotContains(t, err.Error(), limitError)

				return
			}
			require.NoError(t, err)
			assert.Equal(t, want.String(), got.String())
		})
	}
}

func TestHermeticTemplate_CostOfEveryFunctionIsReviewed(t *testing.T) {
	// These need no extra cost: their output grows no faster than their arguments, and the time limit stops the slow ones.
	noExtraCost := strings.Fields(`
		abbrev abbrevboth add add1 add1f addf adler32sum ago all any append atoi b32dec b32enc b64dec b64enc base bcrypt biggest camelcase cat
		ceil chunk clean coalesce compact concat contains decryptAES deepCopy deepEqual default derivePassword dict dig dir div duration
		durationRound empty encryptAES ext fail first float64 floor get has hasKey hasPrefix hasSuffix hello htpasswd initial initials int int64
		isAbs kebabcase keys kindIs kindOf last list lower max maxf merge mergeOverwrite min minf mod mul mulf must_date_modify mustAppend
		mustChunk mustCompact mustDateModify mustDeepCopy mustFirst mustHas mustInitial mustLast mustMerge mustMergeOverwrite mustPrepend
		mustPush mustRest mustReverse mustSlice mustToDate nospace omit osBase osClean osDir osExt osIsAbs pick pluck plural prepend print
		println push randInt regexQuoteMeta rest reverse round semver semverCompare set sha1sum sha256sum sha512sum shuffle slice snakecase sortAlpha splitList
		squote sub subf substr swapcase ternary title toDate toDecimal toString toStrings trim trimPrefix trimSuffix trunc tuple typeIs
		typeIsLike typeOf unixEpoch unset untitle upper urlJoin urlParse values wrap
	`)

	for name := range newMeter(NewBudget()).functions() {
		if _, ok := functionCosts[name]; !ok {
			assert.Contains(t, noExtraCost, name, "add the function to functionCosts or to this list")
		}
	}
}

func TestBudget_Spend(t *testing.T) {
	require.NoError(t, NewBudget().SpendReplace("aaaaaaaaaa", "a", strings.Repeat("x", 1<<20)))
	require.ErrorContains(t, NewBudget().SpendReplace(strings.Repeat("a", 100), "a", strings.Repeat("x", 1<<20)), limitError)

	budget := NewBudget()
	require.ErrorContains(t, budget.spend(math.Inf(1)), limitError)
	require.ErrorContains(t, budget.spend(math.Inf(1)), limitError)

	budget = NewBudget()
	require.NoError(t, budget.spend(budgetUnits-1000))
	require.ErrorContains(t, budget.SpendReplace(strings.Repeat("a", 100_000), "b", ""), limitError)
}

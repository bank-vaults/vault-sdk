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
	"bytes"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"text/template"
	"text/template/parse"
	"time"

	"emperror.dev/errors"
	"github.com/Masterminds/sprig/v3"
)

const (
	limitFunc      = "_limit"
	limitLoopFunc  = "_limitLoop"
	comparableFunc = "_comparable"
)

var (
	// keyGenerators return a new key every time the same object is admitted, and are slow.
	keyGenerators = []string{
		"buildCustomCert", "genCA", "genCAWithKey", "genPrivateKey", "genSelfSignedCert", "genSelfSignedCertWithKey", "genSignedCert", "genSignedCertWithKey",
	}

	// builtins can format any value, so they have to be limited like the other functions.
	builtins = map[string]any{
		"html": template.HTMLEscaper, "js": template.JSEscaper, "urlquery": template.URLQueryEscaper,
		"print": fmt.Sprint, "printf": fmt.Sprintf, "println": fmt.Sprintln,
	}

	// containerFunctions read only the top level of their first argument.
	containerFunctions = []string{"append", "get", "hasKey", "mustAppend", "mustPush", "push", "set", "unset"}

	mergeFunctions = []string{"merge", "mergeOverwrite", "mustMerge", "mustMergeOverwrite"}
)

// WithBudget returns a templater whose hermetic templates share a budget. Without it, every hermetic template gets its own.
func (t Templater) WithBudget(budget *Budget) Templater {
	t.budget = budget

	return t
}

// HermeticTemplate interpolates a data structure in an untrusted template: no function reaches the environment, filesystem, network or a cloud API,
// and rendering stops with an error when it needs too much time or memory.
func (t Templater) HermeticTemplate(templateText string, data interface{}) (*bytes.Buffer, error) {
	budget := t.budget
	if budget == nil {
		budget = NewBudget()
	}

	m := newMeter(budget)
	defer m.stop()

	// Parsing time grows with the size, and with the number of variables for each of them.
	variables := strings.Count(templateText, "$") + strings.Count(templateText, t.leftDelimiter)
	if err := m.spend(float64(len(templateText)) * (elementUnits + float64(variables)/32)); err != nil {
		return nil, err
	}

	tmpl, err := t.parse(templateText, m.functions(), template.FuncMap{
		limitFunc:      m.limitValue,
		limitLoopFunc:  m.limitLoop,
		comparableFunc: rejectIncomparable,
	})
	if err != nil {
		return nil, err
	}

	m.visit(tmpl.Root)
	if m.err != nil {
		return nil, m.err
	}

	return execute(tmpl, data)
}

// meter makes one template pay for its work.
type meter struct {
	budget *Budget
	start  time.Time
	err    error
}

func newMeter(budget *Budget) *meter {
	return &meter{budget: budget, start: time.Now()}
}

func (m *meter) stop() {
	m.budget.time.Add(-int64(time.Since(m.start)))
}

func (m *meter) spend(units float64) error {
	if int64(time.Since(m.start)) > m.budget.time.Load() {
		return errLimit
	}

	return m.budget.spend(units)
}

func (m *meter) limitValue(value any) (any, error) {
	if err := m.spend(0); err != nil {
		return nil, err
	}

	// Copies would also get the spare capacity of a slice, which isn't paid for.
	if v := reflect.ValueOf(value); v.Kind() == reflect.Slice {
		value = v.Slice3(0, v.Len(), v.Len()).Interface()
	}

	return value, m.budget.SpendValue(value)
}

func (m *meter) limitLoop(size int) (string, error) {
	return "", m.spend(float64(size) * elementUnits / 2)
}

// rejectIncomparable rejects the values that text/template can't compare, because it would print them in the error.
func rejectIncomparable(value any) (any, error) {
	switch reflect.ValueOf(value).Kind() {
	case reflect.Map, reflect.Slice:
		return nil, errors.New("maps and lists can't be compared in untrusted references")
	default:
		return value, nil
	}
}

func (m *meter) functions() template.FuncMap {
	funcs := sprig.HermeticTxtFuncMap()
	for _, name := range keyGenerators {
		delete(funcs, name)
	}
	for name, function := range builtins {
		funcs[name] = function
	}
	deepCopy := reflect.ValueOf(funcs["deepCopy"])
	for name, function := range funcs {
		funcs[name] = m.limitFunction(name, reflect.ValueOf(function), deepCopy)
	}

	return funcs
}

// limitFunction makes a function pay for its arguments and extra cost before it runs. Its result is paid for by limitFunc.
func (m *meter) limitFunction(name string, function, deepCopy reflect.Value) any {
	call := function.Call
	if function.Type().IsVariadic() {
		call = function.CallSlice
	}
	paid := 0
	if slices.Contains(containerFunctions, name) {
		paid = 1
	}
	merges := slices.Contains(mergeFunctions, name)

	return reflect.MakeFunc(function.Type(), func(args []reflect.Value) []reflect.Value {
		if err := m.payCall(functionCosts[name], args, paid); err != nil {
			panic(err) // text/template returns it as an execution error
		}
		if merges {
			// Without a copy, a map could end up inside itself.
			args[1] = deepCopy.Call(args[1:])[0].Elem()
		}

		return call(args)
	}).Interface()
}

func (m *meter) payCall(cost functionCost, args arguments, paid int) error {
	for _, arg := range args[paid:] {
		if err := m.budget.spendWeighted(arg, 1, 0); err != nil {
			return err
		}
	}
	if cost == nil {
		return nil
	}

	return cost(m, args)
}

// visit rewrites a template so that every result and every loop step is paid for.
func (m *meter) visit(node parse.Node) {
	switch n := node.(type) {
	case *parse.ListNode:
		if n == nil {
			return
		}
		for _, child := range n.Nodes {
			m.visit(child)
		}

	case *parse.ActionNode:
		m.visit(n.Pipe)
	case *parse.ChainNode:
		m.visit(n.Node)
	case *parse.IfNode:
		m.visitBranch(&n.BranchNode)
	case *parse.WithNode:
		m.visitBranch(&n.BranchNode)

	case *parse.RangeNode:
		size := len(n.String())
		m.visitBranch(&n.BranchNode)
		n.List.Nodes = append([]parse.Node{loopNode(size, n.Pos)}, n.List.Nodes...)

	case *parse.PipeNode:
		m.visitPipe(n)

	case *parse.TemplateNode:
		m.err = errors.New("nested templates are not allowed in untrusted references")
	}
}

func (m *meter) visitBranch(n *parse.BranchNode) {
	m.visit(n.Pipe)
	m.visit(n.List)
	m.visit(n.ElseList)
}

func (m *meter) visitPipe(n *parse.PipeNode) {
	commands := make([]*parse.CommandNode, 0, 2*len(n.Cmds))
	for i, command := range n.Cmds {
		for _, arg := range command.Args {
			m.visit(arg)
		}

		if name, ok := command.Args[0].(*parse.IdentifierNode); ok && (name.Ident == "eq" || name.Ident == "ne") {
			for j, arg := range command.Args[1:] {
				if arg.Type() != parse.NodeNil {
					command.Args[j+1] = pipeNode(commandNode(arg), callNode(comparableFunc, arg.Position()))
				}
			}
			if i > 0 {
				commands = append(commands, callNode(comparableFunc, command.Pos))
			}
		}

		commands = append(commands, command, callNode(limitFunc, command.Pos))
	}
	n.Cmds = commands
}

func pipeNode(commands ...*parse.CommandNode) *parse.PipeNode {
	return &parse.PipeNode{NodeType: parse.NodePipe, Pos: commands[0].Pos, Cmds: commands}
}

func commandNode(args ...parse.Node) *parse.CommandNode {
	return &parse.CommandNode{NodeType: parse.NodeCommand, Pos: args[0].Position(), Args: args}
}

func callNode(function string, pos parse.Pos, args ...parse.Node) *parse.CommandNode {
	return commandNode(append([]parse.Node{parse.NewIdentifier(function).SetPos(pos)}, args...)...)
}

func loopNode(size int, pos parse.Pos) *parse.ActionNode {
	number := &parse.NumberNode{NodeType: parse.NodeNumber, Pos: pos, IsInt: true, Int64: int64(size)}

	return &parse.ActionNode{NodeType: parse.NodeAction, Pos: pos, Pipe: pipeNode(callNode(limitLoopFunc, pos, number))}
}

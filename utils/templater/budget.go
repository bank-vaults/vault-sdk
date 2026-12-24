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
	"reflect"
	"strings"
	"sync/atomic"
	"time"

	"emperror.dev/errors"
)

const (
	budgetUnits   = 32 << 20
	budgetTime    = 5 * time.Second
	elementUnits  = 16
	maxValueDepth = 100

	errLimit = errors.Sentinel("untrusted references need too much time or memory")
)

// Budget limits the time and memory that the references of one untrusted object can use. NewBudget creates it, and a nil Budget has no limit.
type Budget struct {
	units atomic.Int64 // about one per byte read or written
	time  atomic.Int64 // rendering time, a backstop for work that costs more than its units
}

// NewBudget returns the budget for one untrusted object.
func NewBudget() *Budget {
	b := &Budget{}
	b.units.Store(budgetUnits)
	b.time.Store(int64(budgetTime))

	return b
}

// SpendValue pays for the size of a value.
func (b *Budget) SpendValue(value any) error {
	return b.spendWeighted(reflect.ValueOf(value), 1, 0)
}

// SpendReplace pays for strings.ReplaceAll(text, old, replacement).
func (b *Budget) SpendReplace(text, old, replacement string) error {
	// Bytes that are only scanned and copied cost far less than those that are kept.
	return b.spend(float64(len(text))/elementUnits + float64(strings.Count(text, old))*float64(len(replacement)))
}

func (b *Budget) spend(units float64) error {
	// The cap keeps huge products from overflowing the counter.
	if b != nil && b.units.Add(-int64(min(max(units, 0), budgetUnits+1))) < 0 {
		return errLimit
	}

	return nil
}

func (b *Budget) spendWeighted(v reflect.Value, weight float64, depth int) error {
	if b == nil {
		return nil
	}
	if depth > maxValueDepth {
		return errors.New("value of untrusted reference is nested too deeply")
	}

	units := float64(elementUnits)
	if v.Kind() == reflect.String {
		units += float64(v.Len())
	}
	if err := b.spend(units * weight); err != nil {
		return err
	}

	switch v.Kind() {
	case reflect.Interface:
		return b.spendWeighted(v.Elem(), weight, depth)

	case reflect.Pointer:
		return b.spendWeighted(v.Elem(), weight, depth+1)

	case reflect.Slice, reflect.Array:
		for i := range v.Len() {
			if err := b.spendWeighted(v.Index(i), weight, depth+1); err != nil {
				return err
			}
		}

	case reflect.Map:
		for entry := v.MapRange(); entry.Next(); {
			if err := b.spendWeighted(entry.Key(), weight, depth+1); err != nil {
				return err
			}
			if err := b.spendWeighted(entry.Value(), weight, depth+1); err != nil {
				return err
			}
		}

	case reflect.Struct:
		for i := range v.NumField() {
			if err := b.spendWeighted(v.Field(i), weight, depth+1); err != nil {
				return err
			}
		}
	}

	return nil
}

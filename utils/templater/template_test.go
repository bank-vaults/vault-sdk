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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestHermeticTemplate(t *testing.T) {
	templater := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter)
	data := map[string]interface{}{"password": "secret"}

	t.Run("renders data with pure functions", func(t *testing.T) {
		tests := map[string]struct {
			template string
			want     string
		}{
			"field":    {template: `${.password}`, want: "secret"},
			"pipeline": {template: `${.password | upper | b64enc}`, want: "U0VDUkVU"},
			"builtin":  {template: `${printf "%s:%d" .password (len .password)}`, want: "secret:6"},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				got, err := templater.HermeticTemplate(tt.template, data)
				require.NoError(t, err)
				assert.Equal(t, tt.want, got.String())
			})
		}
	})

	t.Run("rejects functions that reach outside the data or generate keys", func(t *testing.T) {
		// The call sits in a dead branch: a known function parses and is never run, an unknown one fails to parse.
		for _, function := range []string{"file", "blob", "awskms", "gcpkms", "env", "expandenv", "getHostByName", "genPrivateKey", "genCA"} {
			t.Run(function, func(t *testing.T) {
				_, err := templater.HermeticTemplate(`${if false}${`+function+` "x"}${end}`, data)
				require.ErrorContains(t, err, `function "`+function+`" not defined`)
			})
		}
	})
}

func TestTemplate_KeepsLocalFunctions(t *testing.T) {
	templater := NewTemplater(DefaultLeftDelimiter, DefaultRightDelimiter)

	path := filepath.Join(t.TempDir(), "local")
	require.NoError(t, os.WriteFile(path, []byte("local-file-content"), 0o600))
	t.Setenv("TEMPLATER_TEST_ENV", "process-env-content")

	got, err := templater.Template(`${file "`+path+`"}|${env "TEMPLATER_TEST_ENV"}`, nil)
	require.NoError(t, err)
	assert.Equal(t, "local-file-content|process-env-content", got.String())
}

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

package vault

import (
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	vaultapi "github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bank-vaults/vault-sdk/vault"
)

const (
	fakeClientToken  = "fake-client-token"
	localFileContent = "local-file-content"
	processEnvValue  = "process-env-content"
)

func newFakeVaultClient(t *testing.T) *vault.Client {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")

		switch r.URL.Path {
		case "/v1/secret/data/account":
			_, _ = io.WriteString(w, `{"data":{"data":{"password":"secret"},"metadata":{}}}`)
		case "/v1/secret/data/large":
			_, _ = fmt.Fprintf(w, `{"data":{"data":{"value":%q},"metadata":{}}}`, strings.Repeat("x", 1<<20))
		case "/v1/auth/token/lookup-self":
			_, _ = fmt.Fprintf(w, `{"data":{"accessor":"accessor","id":%q,"policies":["default"]}}`, r.Header.Get("X-Vault-Token"))
		case "/v1/secret/data/nested":
			_, _ = fmt.Fprintf(w, `{"data":{"data":{"items":[{"value":"prefix-%s"}]},"metadata":{}}}`, r.Header.Get("X-Vault-Token"))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	config := vaultapi.DefaultConfig()
	require.NoError(t, config.Error)
	config.Address = server.URL

	client, err := vault.NewClientFromConfig(config, vault.ClientToken(fakeClientToken))
	require.NoError(t, err)
	t.Cleanup(client.Close)

	return client
}

func TestSecretInjector_UntrustedReferences(t *testing.T) {
	client := newFakeVaultClient(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	localFile := filepath.Join(t.TempDir(), "local")
	require.NoError(t, os.WriteFile(localFile, []byte(localFileContent), 0o600))
	t.Setenv("INJECTOR_TEST_ENV", processEnvValue)

	fileReference := `vault:secret/data/account#${file "` + localFile + `"}`

	t.Run("untrusted references cannot reach the injector process", func(t *testing.T) {
		tests := map[string]struct {
			references map[string]string
			wantErr    string
		}{
			"file": {
				references: map[string]string{"KEY": fileReference},
				wantErr:    `function "file" not defined`,
			},
			"env": {
				references: map[string]string{"KEY": `vault:secret/data/account#${env "INJECTOR_TEST_ENV"}`},
				wantErr:    `function "env" not defined`,
			},
			"inline file": {
				references: map[string]string{"KEY": `prefix-${` + fileReference + `}`},
				wantErr:    `function "file" not defined`,
			},
			"token passthrough": {
				references: map[string]string{"VAULT_TOKEN": "vault:login"},
				wantErr:    "vault:login is not available to untrusted references",
			},
			"token lookup": {
				references: map[string]string{"KEY": "vault:auth/token/lookup-self#id"},
				wantErr:    "exposes the client token to untrusted references",
			},
			"token lookup template": {
				references: map[string]string{"KEY": "vault:auth/token/lookup-self#${.id | b64enc}"},
				wantErr:    "exposes the client token to untrusted references",
			},
			"token lookup write": {
				references: map[string]string{"KEY": ">>vault:auth/token/lookup-self#id"},
				wantErr:    "exposes the client token to untrusted references",
			},
			"token nested in secret data": {
				references: map[string]string{"KEY": "vault:secret/data/nested#${.items}"},
				wantErr:    "exposes the client token to untrusted references",
			},
		}

		for name, tt := range tests {
			t.Run(name, func(t *testing.T) {
				injector := NewSecretInjector(Config{UntrustedReferences: true}, client, nil, logger)

				results := map[string]string{}
				err := injector.InjectSecretsFromVault(tt.references, func(key, value string) { results[key] = value })

				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, results)
			})
		}
	})

	t.Run("untrusted references still resolve secret data", func(t *testing.T) {
		injector := NewSecretInjector(Config{UntrustedReferences: true}, client, nil, logger)

		results := map[string]string{}
		err := injector.InjectSecretsFromVault(map[string]string{
			"KEY":      "vault:secret/data/account#password",
			"TEMPLATE": "vault:secret/data/account#${.password | upper}",
			"INLINE":   "user:${vault:secret/data/account#password}",
		}, func(key, value string) { results[key] = value })

		require.NoError(t, err)
		assert.Equal(t, map[string]string{"KEY": "secret", "TEMPLATE": "SECRET", "INLINE": "user:secret"}, results)
	})

	t.Run("trusted references keep local functions and token passthrough", func(t *testing.T) {
		injector := NewSecretInjector(Config{}, client, nil, logger)

		results := map[string]string{}
		err := injector.InjectSecretsFromVault(map[string]string{
			"KEY":         fileReference,
			"VAULT_TOKEN": "vault:login",
			"LOOKUP":      "vault:auth/token/lookup-self#id",
		}, func(key, value string) { results[key] = value })

		require.NoError(t, err)
		assert.Equal(t, map[string]string{"KEY": localFileContent, "VAULT_TOKEN": fakeClientToken, "LOOKUP": fakeClientToken}, results)
	})
}

func TestSecretInjector_LimitsUntrustedReferences(t *testing.T) {
	client := newFakeVaultClient(t)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	many := func(count int, reference string) map[string]string {
		references := make(map[string]string, count)
		for i := range count {
			references[fmt.Sprintf("KEY_%d", i)] = strings.ReplaceAll(reference, "INDEX", strconv.Itoa(i))
		}

		return references
	}

	tests := map[string]map[string]string{
		"templates together":            many(100, `vault:secret/data/account#${repeat 1000000 "x"}`),
		"same inline reference":         {"KEY": strings.Repeat("${vault:secret/data/large#value}", 100)},
		"same large value in many keys": many(100, "vault:secret/data/large#value"),
		"many versions of large values": many(100, "vault:secret/data/large#${\"x\"}#INDEX"),
		"many inline references":        {"KEY": strings.Repeat("x", 1<<20) + strings.Join(slices.Collect(maps.Values(many(2000, `${vault:secret/data/account#${"INDEX"}}`))), "")},
	}
	for name, references := range tests {
		t.Run(name, func(t *testing.T) {
			injector := NewSecretInjector(Config{UntrustedReferences: true, IgnoreMissingSecrets: true}, client, nil, logger)

			_, err := injector.GetDataFromVault(references)
			require.ErrorContains(t, err, "untrusted references need too much time or memory")
		})
	}

	t.Run("trusted references have no limit", func(t *testing.T) {
		injector := NewSecretInjector(Config{}, client, nil, logger)

		data, err := injector.GetDataFromVault(map[string]string{"KEY": strings.Repeat("${vault:secret/data/large#value}", 40)})
		require.NoError(t, err)
		assert.Len(t, data["KEY"], 40<<20)
	})
}

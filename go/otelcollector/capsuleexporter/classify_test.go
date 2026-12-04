// SPDX-License-Identifier: Apache-2.0

package capsuleexporter

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name  string
		attrs map[string]any
		want  Classification
	}{
		{"no signal is fail-safe", map[string]any{}, Effect},
		{"each inference op", map[string]any{"gen_ai.operation.name": "embeddings"}, Observation},
		{"inference beats http POST", map[string]any{"gen_ai.operation.name": "chat", "http.request.method": "POST"}, Observation},
		{"inference naming a tool keeps the rules", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": "x"}, Effect},
		{"empty tool name is no tool", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": ""}, Observation},
		{"blank tool name is no tool", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": " \t\n"}, Observation},
		{"python-only separators are blank", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": "\x1c\x1f\u00a0"}, Observation},
		{"padded tool name is a tool", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": " x "}, Effect},
		{"non-string tool name is no tool", map[string]any{"gen_ai.operation.name": "chat", "gen_ai.tool.name": int64(1)}, Observation},
		{"execute_tool is not inference", map[string]any{"gen_ai.operation.name": "execute_tool"}, Effect},
		{"inference op is case-sensitive", map[string]any{"gen_ai.operation.name": "Chat"}, Effect},
		{"non-string op ignored", map[string]any{"gen_ai.operation.name": []any{"chat"}}, Effect},
		{"HEAD", map[string]any{"http.request.method": "head"}, Observation},
		{"OPTIONS", map[string]any{"http.request.method": "OPTIONS"}, Observation},
		{"unknown method is a command", map[string]any{"http.request.method": "PROPFIND"}, Effect},
		{"http beats db", map[string]any{"http.request.method": "GET", "db.operation.name": "DELETE"}, Observation},
		{"non-string method falls through", map[string]any{"http.request.method": int64(1), "db.operation.name": "SELECT"}, Observation},
		{"db write", map[string]any{"db.operation.name": "merge"}, Effect},
		{"db unknown falls to rpc", map[string]any{"db.operation.name": "VACUUM", "rpc.method": "ListThings"}, Observation},
		{"messaging settle", map[string]any{"messaging.operation.type": " settle "}, Effect},
		{"messaging process", map[string]any{"messaging.operation.type": "process"}, Observation},
		{"rpc mutating", map[string]any{"rpc.method": "RevokeToken"}, Effect},
		{"rpc prefix is case-sensitive", map[string]any{"rpc.method": "getOrder"}, Effect},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			assert.Equal(t, test.want, Classify(test.attrs))
		})
	}
	for op := range inferenceOperations {
		assert.Equal(t, Observation, Classify(map[string]any{"gen_ai.operation.name": op}), op)
	}
}

package panel

import (
	"encoding/json"
	"testing"
)

func TestStringOrArray_UnmarshalString(t *testing.T) {
	input := `"hello world"`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal string: %v", err)
	}
	if string(s) != "hello world" {
		t.Errorf("got %q, want %q", s, "hello world")
	}
}

func TestStringOrArray_UnmarshalArray(t *testing.T) {
	input := `["stop=8","0=30-30","1=100-400"]`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal array: %v", err)
	}
	want := "stop=8\n0=30-30\n1=100-400"
	if string(s) != want {
		t.Errorf("got %q, want %q", s, want)
	}
}

func TestStringOrArray_UnmarshalEmptyArray(t *testing.T) {
	input := `[]`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal empty array: %v", err)
	}
	if string(s) != "" {
		t.Errorf("got %q, want empty", s)
	}
}

func TestStringOrArray_UnmarshalNull(t *testing.T) {
	input := `null`
	var s StringOrArray
	if err := json.Unmarshal([]byte(input), &s); err != nil {
		t.Fatalf("unmarshal null: %v", err)
	}
	if string(s) != "" {
		t.Errorf("got %q, want empty", s)
	}
}

func TestNodeConfig_UnmarshalWithPaddingSchemeArray(t *testing.T) {
	input := `{
		"protocol": "anytls",
		"server_port": 443,
		"padding_scheme": ["stop=8", "0=30-30", "1=100-400"]
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(input), &nc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if nc.Protocol != "anytls" {
		t.Errorf("protocol: got %q, want %q", nc.Protocol, "anytls")
	}
	want := "stop=8\n0=30-30\n1=100-400"
	if string(nc.PaddingScheme) != want {
		t.Errorf("padding_scheme: got %q, want %q", nc.PaddingScheme, want)
	}
}

func TestNodeConfig_UnmarshalWithPaddingSchemeString(t *testing.T) {
	input := `{
		"protocol": "anytls",
		"server_port": 443,
		"padding_scheme": "stop=8\n0=30-30"
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(input), &nc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := "stop=8\n0=30-30"
	if string(nc.PaddingScheme) != want {
		t.Errorf("padding_scheme: got %q, want %q", nc.PaddingScheme, want)
	}
}

func TestNodeConfig_UnmarshalFullPanelResponse(t *testing.T) {
	input := `{
		"protocol": "shadowsocks",
		"listen_ip": "0.0.0.0",
		"server_port": 111,
		"cipher": "aes-128-gcm",
		"network": null,
		"networkSettings": null,
		"server_name": "",
		"base_config": {
			"push_interval": 60,
			"pull_interval": 60
		}
	}`
	var nc NodeConfig
	if err := json.Unmarshal([]byte(input), &nc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if nc.Protocol != "shadowsocks" {
		t.Errorf("protocol: got %q", nc.Protocol)
	}
	if nc.ServerPort != 111 {
		t.Errorf("server_port: got %d", nc.ServerPort)
	}
	if nc.Cipher != "aes-128-gcm" {
		t.Errorf("cipher: got %q", nc.Cipher)
	}
	if nc.BaseConfig.PushInterval != 60 {
		t.Errorf("push_interval: got %d", nc.BaseConfig.PushInterval)
	}
}

func TestUsersResponse_Unmarshal(t *testing.T) {
	input := `{
		"users": [
			{"id": 1, "uuid": "abc-123", "speed_limit": 3, "device_limit": 2},
			{"id": 2, "uuid": "def-456", "speed_limit": 0, "device_limit": 0}
		]
	}`
	var resp UsersResponse
	if err := json.Unmarshal([]byte(input), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Users) != 2 {
		t.Fatalf("users count: got %d, want 2", len(resp.Users))
	}
	if resp.Users[0].SpeedLimit != 3 {
		t.Errorf("user[0].speed_limit: got %d", resp.Users[0].SpeedLimit)
	}
	if resp.Users[1].DeviceLimit != 0 {
		t.Errorf("user[1].device_limit: got %d", resp.Users[1].DeviceLimit)
	}
}

func TestUser_NearQuotaHintFromJSON(t *testing.T) {
	cases := []struct {
		name string
		user string
		want bool
	}{
		{"absent old panel", `{"id":1,"uuid":"a"}`, false},
		{"bool true", `{"id":1,"uuid":"a","near_quota":true}`, true},
		{"bool false", `{"id":1,"uuid":"a","near_quota":false}`, false},
		{"int 1", `{"id":1,"uuid":"a","near_quota":1}`, true},
		{"int 0", `{"id":1,"uuid":"a","near_quota":0}`, false},
		{"string true", `{"id":1,"uuid":"a","near_quota":"true"}`, true},
		{"string FALSE", `{"id":1,"uuid":"a","near_quota":"FALSE"}`, false},
		{"null", `{"id":1,"uuid":"a","near_quota":null}`, false},
		{"explicit false wins over bytes", `{"id":1,"uuid":"a","near_quota":false,"remaining_bytes":1,"total_bytes":1000}`, false},
		{"garbage object ignored", `{"id":1,"uuid":"a","near_quota":{"x":1}}`, false},
		{"garbage array ignored", `{"id":1,"uuid":"a","near_quota":[1,2]}`, false},
		{"garbage string falls through to bytes", `{"id":1,"uuid":"a","near_quota":"maybe","remaining_bytes":10,"total_bytes":1000}`, true},
		{"bytes under 5pct", `{"id":1,"uuid":"a","remaining_bytes":49,"total_bytes":1000}`, true},
		{"bytes exactly 5pct", `{"id":1,"uuid":"a","remaining_bytes":50,"total_bytes":1000}`, false},
		{"bytes over 5pct", `{"id":1,"uuid":"a","remaining_bytes":500,"total_bytes":1000}`, false},
		{"bytes exhausted", `{"id":1,"uuid":"a","remaining_bytes":0,"total_bytes":1000}`, true},
		{"bytes over quota", `{"id":1,"uuid":"a","remaining_bytes":-5,"total_bytes":1000}`, true},
		{"bytes unlimited total 0", `{"id":1,"uuid":"a","remaining_bytes":0,"total_bytes":0}`, false},
		{"remaining without total ignored", `{"id":1,"uuid":"a","remaining_bytes":1}`, false},
		{"quota pair aliases", `{"id":1,"uuid":"a","quota_remaining_bytes":10,"quota_total_bytes":1000}`, true},
		{"transfer_enable total", `{"id":1,"uuid":"a","remaining_bytes":10,"transfer_enable":1000}`, true},
		{"string numbers", `{"id":1,"uuid":"a","remaining_bytes":"10","total_bytes":"1000"}`, true},
		{"percent under 5", `{"id":1,"uuid":"a","remaining_percent":3.5}`, true},
		{"percent exactly 5", `{"id":1,"uuid":"a","remaining_percent":5}`, false},
		{"percent over", `{"id":1,"uuid":"a","quota_remaining_percent":80}`, false},
		{"percent garbage ignored", `{"id":1,"uuid":"a","remaining_percent":"NaN"}`, false},
		{"unknown fields ignored", `{"id":1,"uuid":"a","something_new":{"deep":[1]},"near_quota":true}`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var resp UsersResponse
			input := `{"users":[` + tc.user + `]}`
			if err := json.Unmarshal([]byte(input), &resp); err != nil {
				t.Fatalf("unmarshal must never fail on hint fields: %v", err)
			}
			if len(resp.Users) != 1 || resp.Users[0].ID != 1 || resp.Users[0].UUID != "a" {
				t.Fatalf("core user fields damaged: %+v", resp.Users)
			}
			if got := resp.Users[0].NearQuotaHint(); got != tc.want {
				t.Errorf("NearQuotaHint = %v, want %v", got, tc.want)
			}
		})
	}
}

// The WS path decodes users through mapstructure weak typing; a
// malformed hint must not error there either, or the whole
// sync.users event (including removals) would be dropped.
func TestUser_NearQuotaHintWeakDecode(t *testing.T) {
	raw := map[string]interface{}{
		"users": []interface{}{
			map[string]interface{}{"id": float64(1), "uuid": "a", "near_quota": true},
			map[string]interface{}{"id": float64(2), "uuid": "b", "near_quota": map[string]interface{}{"bad": true}},
			map[string]interface{}{"id": float64(3), "uuid": "c", "remaining_bytes": float64(10), "total_bytes": float64(1000)},
		},
	}
	var p syncUsersPayload
	if err := decodeWeakRaw(raw, &p); err != nil {
		t.Fatalf("weak decode: %v", err)
	}
	if len(p.Users) != 3 {
		t.Fatalf("users: got %d, want 3", len(p.Users))
	}
	if !p.Users[0].NearQuotaHint() || p.Users[1].NearQuotaHint() || !p.Users[2].NearQuotaHint() {
		t.Errorf("hints = %v/%v/%v, want true/false/true",
			p.Users[0].NearQuotaHint(), p.Users[1].NearQuotaHint(), p.Users[2].NearQuotaHint())
	}
}

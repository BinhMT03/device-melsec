// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"strings"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp"
)

type props = map[string]any

func proto(p props) map[string]models.ProtocolProperties {
	return map[string]models.ProtocolProperties{protocolName: p}
}

// with returns base plus the overrides in kv.
func with(base props, kv props) props {
	out := props{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range kv {
		if v == nil {
			delete(out, k)
		} else {
			out[k] = v
		}
	}
	return out
}

func base(family string) props {
	return props{"Address": "10.0.0.1", "Port": "5000", "Family": family}
}

func TestProtocolDefaults(t *testing.T) {
	tests := []struct {
		family string
		frame  client.Frame
		fam    client.Family
		style  slmp.Style
		timer  uint16
	}{
		{"iQ-R", client.F3E, client.IQR, slmp.StyleIQR, 16},
		{"Q", client.F3E, client.Q, slmp.StyleQL, 16},
		{"L", client.F3E, client.L, slmp.StyleQL, 16},
		{"iQ-F", client.F3E, client.FX5, slmp.StyleQL, 0},
		{"FX3", client.F1E, client.FX3, slmp.StyleQL, 16},
	}
	for _, tc := range tests {
		t.Run(tc.family, func(t *testing.T) {
			cfg, err := parseProtocol(proto(base(tc.family)))
			require.NoError(t, err)
			c := cfg.Client
			assert.Equal(t, "10.0.0.1:5000", c.Addr)
			assert.Equal(t, tc.frame, c.Frame)
			assert.Equal(t, tc.fam, c.Family)
			assert.Equal(t, tc.style, c.Style)
			assert.Equal(t, tc.timer, c.Timer)
			assert.Equal(t, client.TCP, c.Transport)
			assert.Equal(t, slmp.Binary, c.Code)
			assert.Equal(t, slmp.Route{Network: 0, Station: 255, ModuleIO: 0x03FF, Multidrop: 0}, c.Route)
			assert.Equal(t, 5*time.Second, c.Timeout)
			assert.Equal(t, 1, c.Retries)
			assert.Zero(t, c.HealthCheck)
			assert.Empty(t, cfg.PasswordSecret)
			assert.Empty(t, cfg.Warnings)
		})
	}
}

func TestProtocolAccepts(t *testing.T) {
	tests := map[string]props{
		"4E Q QJ71E71":         with(base("Q"), props{"Frame": "4E", "Module": "QJ71E71"}),
		"4E Q QnUDV":           with(base("Q"), props{"Frame": "4E", "Module": "QnUDV"}),
		"4E L LJ71E71":         with(base("L"), props{"Frame": "4E", "Module": "LJ71E71"}),
		"3E Q QnUDE":           with(base("Q"), props{"Module": "QnUDE"}),
		"3E L LCPU":            with(base("L"), props{"Module": "LCPU"}),
		"iQ-R udp ascii":       with(base("iQ-R"), props{"Transport": "udp", "DataCode": "ascii"}),
		"iQ-R ql":              with(base("iQ-R"), props{"Subcommand": "ql"}),
		"iQ-F udp":             with(base("iQ-F"), props{"Transport": "udp"}),
		"FX3 explicit":         with(base("FX3"), props{"Frame": "1E", "Transport": "tcp", "DataCode": "binary", "StationNo": "255", "ModuleIO": "0x03FF"}),
		"timer 0 any timeout":  with(base("Q"), props{"MonitoringTimer": "0", "Timeout": "1"}),
		"retries 0 and 5":      with(base("Q"), props{"Retries": "0"}),
		"port 65535":           with(base("Q"), props{"Port": "65535"}),
		"health 0":             with(base("Q"), props{"HealthCheckInterval": "0"}),
		"password secret":      with(base("Q"), props{"RemotePasswordSecretName": "plc1"}),
		"ModuleIO max":         with(base("Q"), props{"ModuleIO": "0xFFFF", "NetworkNo": "255", "MultidropNo": "255", "StationNo": "0"}),
		"timeout just above":   with(base("Q"), props{"MonitoringTimer": "20", "Timeout": "5001"}),
		"IPv6 literal address": with(base("Q"), props{"Address": "fe80::1"}),
	}
	for name, p := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := parseProtocol(proto(p))
			assert.NoError(t, err)
		})
	}
}

func TestProtocolValues(t *testing.T) {
	cfg, err := parseProtocol(proto(with(base("iQ-R"), props{
		"Transport": "udp", "DataCode": "ascii", "NetworkNo": "1", "StationNo": 2, "ModuleIO": "0x3E0", "MultidropNo": 3.0,
		"MonitoringTimer": 40, "Timeout": float64(20000), "Retries": 5, "HealthCheckInterval": "30s",
		"RemotePasswordSecretName": "plc1", "Frame": "4E", "Subcommand": "iqr", "Port": 5001,
	})))
	require.NoError(t, err)
	assert.Equal(t, client.Config{
		Addr: "10.0.0.1:5001", Transport: client.UDP, Frame: client.F4E, Family: client.IQR, Code: slmp.ASCII, Style: slmp.StyleIQR,
		Route: slmp.Route{Network: 1, Station: 2, ModuleIO: 0x3E0, Multidrop: 3}, Timer: 40, Timeout: 20 * time.Second,
		Retries: 5, HealthCheck: 30 * time.Second,
	}, cfg.Client)
	assert.Equal(t, "plc1", cfg.PasswordSecret)
	require.Len(t, cfg.Warnings, 1)
	assert.Contains(t, cfg.Warnings[0], "OQ-02")

	cfg, err = parseProtocol(proto(with(base("Q"), props{"ModuleIO": "1023"})))
	require.NoError(t, err)
	assert.Equal(t, uint16(1023), cfg.Client.Route.ModuleIO)
}

func TestProtocolRejects(t *testing.T) {
	tests := []struct {
		name string
		p    props
		want string // substring of the error: property, value, reason
	}{
		{"no melsec section", nil, "missing"},
		{"Address missing", with(base("Q"), props{"Address": nil}), "Address= is required"},
		{"Port missing", with(base("Q"), props{"Port": nil}), "Port= is required"},
		{"Port 0", with(base("Q"), props{"Port": "0"}), "Port=0 is out of range 1-65535"},
		{"Port 65536", with(base("Q"), props{"Port": "65536"}), "Port=65536 is out of range"},
		{"Port text", with(base("Q"), props{"Port": "http"}), "Port=http is not a whole number"},
		{"Family missing", with(base("Q"), props{"Family": nil}), "Family= is required"},
		{"Family unknown", with(base("Q"), props{"Family": "FX5"}), "Family=FX5 is not one of"},
		{"Transport", with(base("Q"), props{"Transport": "serial"}), "Transport=serial is not one of tcp, udp"},
		{"DataCode", with(base("Q"), props{"DataCode": "hex"}), "DataCode=hex is not one of binary, ascii"},
		{"Frame unknown", with(base("Q"), props{"Frame": "2E"}), "Frame=2E is not one of"},
		{"1E on iQ-R", with(base("iQ-R"), props{"Frame": "1E"}), "Frame=1E not served by Family=iQ-R"},
		{"1E on Q", with(base("Q"), props{"Frame": "1E"}), "Frame=1E not served by Family=Q"},
		{"1E on iQ-F", with(base("iQ-F"), props{"Frame": "1E"}), "Frame=1E not served by Family=iQ-F"},
		{"3E on FX3", with(base("FX3"), props{"Frame": "3E"}), "Frame=3E not served by Family=FX3"},
		{"4E on FX3", with(base("FX3"), props{"Frame": "4E"}), "Frame=4E not served by Family=FX3"},
		{"4E on iQ-F", with(base("iQ-F"), props{"Frame": "4E"}), "Frame=4E not served by Family=iQ-F"},
		{"4E on Q no module", with(base("Q"), props{"Frame": "4E"}), "Frame=4E not served by Family=Q Module= (needs Module=QJ71E71 or QnUDV)"},
		{"4E on Q QnUDE", with(base("Q"), props{"Frame": "4E", "Module": "QnUDE"}), "Frame=4E not served by Family=Q Module=QnUDE"},
		{"4E on L no module", with(base("L"), props{"Frame": "4E"}), "Frame=4E not served by Family=L Module="},
		{"4E on L LCPU", with(base("L"), props{"Frame": "4E", "Module": "LCPU"}), "Frame=4E not served by Family=L Module=LCPU (needs Module=LJ71E71)"},
		{"Module unknown on Q", with(base("Q"), props{"Module": "LCPU"}), "Module=LCPU is not one of QnUDE, QnUDV, QJ71E71"},
		{"Module unknown on L", with(base("L"), props{"Module": "QnUDV"}), "Module=QnUDV is not one of LCPU, LJ71E71"},
		{"Module on iQ-R", with(base("iQ-R"), props{"Module": "RJ71EN71"}), "Module=RJ71EN71 must be empty for Family=iQ-R"},
		{"Module on iQ-F", with(base("iQ-F"), props{"Module": "x"}), "Module=x must be empty for Family=iQ-F"},
		{"Module on FX3", with(base("FX3"), props{"Module": "x"}), "Module=x must be empty for Family=FX3"},
		{"iqr on Q", with(base("Q"), props{"Subcommand": "iqr"}), "Subcommand=iqr needs Family=iQ-R"},
		{"iqr on L", with(base("L"), props{"Subcommand": "iqr"}), "Subcommand=iqr needs Family=iQ-R"},
		{"iqr on iQ-F", with(base("iQ-F"), props{"Subcommand": "iqr"}), "Subcommand=iqr needs Family=iQ-R"},
		{"Subcommand unknown", with(base("iQ-R"), props{"Subcommand": "x"}), "Subcommand=x is not one of ql, iqr"},
		{"FX3 udp", with(base("FX3"), props{"Transport": "udp"}), "Transport=udp is not supported by Family=FX3"},
		{"FX3 ascii", with(base("FX3"), props{"DataCode": "ascii"}), "DataCode=ascii is not supported by Family=FX3"},
		{"FX3 Subcommand ql", with(base("FX3"), props{"Subcommand": "ql"}), "Subcommand=ql is not supported by Family=FX3"},
		{"FX3 Subcommand iqr", with(base("FX3"), props{"Subcommand": "iqr"}), "Subcommand=iqr needs Family=iQ-R"},
		{"FX3 password", with(base("FX3"), props{"RemotePasswordSecretName": "s"}), "RemotePasswordSecretName=s is not supported by Family=FX3"},
		{"FX3 NetworkNo", with(base("FX3"), props{"NetworkNo": "1"}), "not supported by Family=FX3"},
		{"FX3 StationNo", with(base("FX3"), props{"StationNo": "1"}), "not supported by Family=FX3"},
		{"FX3 ModuleIO", with(base("FX3"), props{"ModuleIO": "0x3E0"}), "not supported by Family=FX3"},
		{"FX3 MultidropNo", with(base("FX3"), props{"MultidropNo": "1"}), "not supported by Family=FX3"},
		{"NetworkNo 256", with(base("Q"), props{"NetworkNo": "256"}), "NetworkNo=256 is out of range 0-255"},
		{"StationNo 256", with(base("Q"), props{"StationNo": "256"}), "StationNo=256 is out of range 0-255"},
		{"MultidropNo -1", with(base("Q"), props{"MultidropNo": "-1"}), "MultidropNo=-1 is not a whole number"},
		{"NetworkNo octal", with(base("Q"), props{"NetworkNo": "0o7"}), "NetworkNo=0o7 is not a whole number"},
		{"NetworkNo underscore", with(base("Q"), props{"NetworkNo": "1_0"}), "NetworkNo=1_0 is not a whole number"},
		{"ModuleIO 0x10000", with(base("Q"), props{"ModuleIO": "0x10000"}), "ModuleIO=0x10000 is out of range 0-65535"},
		{"ModuleIO text", with(base("Q"), props{"ModuleIO": "zz"}), "ModuleIO=zz is not a whole number"},
		{"MonitoringTimer 65536", with(base("Q"), props{"MonitoringTimer": "65536"}), "MonitoringTimer=65536 is out of range 0-65535"},
		{"MonitoringTimer text", with(base("Q"), props{"MonitoringTimer": "x"}), "MonitoringTimer=x is not a whole number"},
		{"Timeout text", with(base("Q"), props{"Timeout": "5s"}), "Timeout=5s is not a whole number"},
		{"Timeout equals timer", with(base("Q"), props{"MonitoringTimer": "20", "Timeout": "5000"}), "Timeout=5000 must exceed MonitoringTimer=20 x 250 ms"},
		{"Timeout default vs big timer", with(base("Q"), props{"MonitoringTimer": "100"}), "Timeout=5000 must exceed MonitoringTimer=100"},
		{"Retries 6", with(base("Q"), props{"Retries": "6"}), "Retries=6 is out of range 0-5"},
		{"Retries -1", with(base("Q"), props{"Retries": "-1"}), "Retries=-1 is not a whole number"},
		{"Health text", with(base("Q"), props{"HealthCheckInterval": "often"}), "HealthCheckInterval=often is not a non-negative Go duration"},
		{"Health negative", with(base("Q"), props{"HealthCheckInterval": "-5s"}), "HealthCheckInterval=-5s"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var in map[string]models.ProtocolProperties
			if tc.p != nil {
				in = proto(tc.p)
			}
			_, err := parseProtocol(in)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.want)
			assert.True(t, strings.HasPrefix(err.Error(), "melsec: "), "prefix: %v", err)
		})
	}
}

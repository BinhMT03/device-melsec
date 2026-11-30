// SPDX-License-Identifier: Apache-2.0

//go:build include_nats_messaging

// Package l3sys is the L3-sys system test (WI-16): device-melsec + EdgeX core
// (NATS MessageBus) + the in-repo simulator. It is L3-sys evidence only, never PLC
// behaviour. Started by test/l3sys/run.sh; skipped unless MELSEC_L3SYS=1.
package l3sys

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/edgexfoundry/go-mod-messaging/v4/messaging"
	"github.com/edgexfoundry/go-mod-messaging/v4/pkg/types"
)

const (
	ds       = "http://localhost:59998/api/v3"
	metadata = "http://localhost:59881/api/v3"
	service  = "device-melsec"
)

type reading struct {
	ResourceName string `json:"resourceName"`
	Value        string `json:"value"`
}

type eventResponse struct {
	StatusCode int    `json:"statusCode"`
	Message    string `json:"message"`
	Event      struct {
		DeviceName string    `json:"deviceName"`
		Readings   []reading `json:"readings"`
	} `json:"event"`
}

func gate(t *testing.T) {
	t.Helper()
	if os.Getenv("MELSEC_L3SYS") != "1" {
		t.Skip("MELSEC_L3SYS=1 not set; run test/l3sys/run.sh")
	}
}

func call(t *testing.T, method, url string, body any) (int, []byte) {
	t.Helper()
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, out
}

func values(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	var er eventResponse
	if err := json.Unmarshal(raw, &er); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	m := map[string]string{}
	for _, r := range er.Event.Readings {
		m[r.ResourceName] = r.Value
	}
	return m
}

func bus(t *testing.T) messaging.MessageClient {
	t.Helper()
	port := 4222
	if v := os.Getenv("L3SYS_NATS_PORT"); v != "" { // run.sh sets it; host port 4222 may be taken
		var err error
		if port, err = strconv.Atoi(v); err != nil {
			t.Fatalf("L3SYS_NATS_PORT %q: %v", v, err)
		}
	}
	c, err := messaging.NewMessageClient(types.MessageBusConfig{
		Broker: types.HostInfo{Host: "localhost", Port: port, Protocol: "tcp"},
		Type:   messaging.NatsCore,
		Optional: map[string]string{
			"ClientId": "melsec-l3sys-test-" + strconv.FormatInt(time.Now().UnixNano(), 36),
			"Format":   "nats",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Disconnect() })
	return c
}

// REQ-05, REQ-06, REQ-10 over REST: set every value type on both families, read back
// with one multi-resource command.
func TestL3SysREST(t *testing.T) {
	gate(t)
	for i, dev := range []string{"plc-iqr", "plc-fx3"} {
		t.Run(dev, func(t *testing.T) {
			want := map[string]string{"Word": strconv.Itoa(-1200 - i), "Real": "1.5e+00", "Text": "AbCd", "Flag": "true"}
			for res, v := range want {
				val := v
				if res == "Real" {
					val = "1.5"
				}
				code, body := call(t, http.MethodPut, ds+"/device/name/"+dev+"/"+res, map[string]string{res: val})
				if code != http.StatusOK {
					t.Fatalf("PUT %s: %d %s", res, code, body)
				}
			}
			code, body := call(t, http.MethodGet, ds+"/device/name/"+dev+"/Block", nil)
			if code != http.StatusOK {
				t.Fatalf("GET Block: %d %s", code, body)
			}
			got := values(t, body)
			for _, res := range []string{"Word", "Real", "Flag"} {
				if got[res] != want[res] {
					t.Errorf("%s = %q, want %q (event %s)", res, got[res], want[res], body)
				}
			}
			_, body = call(t, http.MethodGet, ds+"/device/name/"+dev+"/Text", nil)
			if got := values(t, body)["Text"]; got != want["Text"] {
				t.Errorf("Text = %q, want %q", got, want["Text"])
			}
		})
	}
}

// Spec/06 §2.5: commands via MessageBus request/reply on NATS reach the driver.
func TestL3SysMessageBusCommand(t *testing.T) {
	gate(t)
	c := bus(t)
	reqTopic := func(dev, cmd, method string) string {
		return fmt.Sprintf("edgex/device/command/request/%s/%s/%s/%s", service, dev, cmd, method)
	}
	respPrefix := "edgex/response/" + service

	set := types.NewMessageEnvelopeForRequest(map[string]any{"Word": "4321"}, nil)
	resp, err := c.Request(set, reqTopic("plc-iqr", "Word", "set"), respPrefix, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ErrorCode != 0 {
		t.Fatalf("set error: %s", resp.Payload)
	}

	get := types.NewMessageEnvelopeForRequest(nil, nil)
	resp, err = c.Request(get, reqTopic("plc-iqr", "Word", "get"), respPrefix, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if resp.ErrorCode != 0 {
		t.Fatalf("get error: %s", resp.Payload)
	}
	payload, err := types.GetMsgPayload[eventResponse](*resp)
	if err != nil {
		t.Fatalf("payload: %v (%s)", err, resp.Payload)
	}
	if len(payload.Event.Readings) != 1 || payload.Event.Readings[0].Value != "4321" {
		t.Fatalf("readings = %+v, want Word=4321", payload.Event.Readings)
	}
}

// Spec/06 §2.4-2.5: the AutoEvent on plc-fx3 (Word every 1s) is published on NATS.
func TestL3SysAutoEventNATS(t *testing.T) {
	gate(t)
	code, body := call(t, http.MethodPut, ds+"/device/name/plc-fx3/Word", map[string]string{"Word": "777"})
	if code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, body)
	}
	c := bus(t)
	msgs := make(chan types.MessageEnvelope, 16)
	errs := make(chan error, 1)
	topic := "edgex/events/device/" + service + "/melsec-l3sys/plc-fx3/Word"
	if err := c.Subscribe([]types.TopicChannel{{Topic: topic, Messages: msgs}}, errs); err != nil {
		t.Fatal(err)
	}
	deadline := time.After(6 * time.Second)
	var stamps []time.Time
	for len(stamps) < 3 {
		select {
		case m := <-msgs:
			ev, err := types.GetMsgPayload[struct {
				Event struct {
					Readings []reading `json:"readings"`
				} `json:"event"`
			}](m)
			if err != nil {
				t.Fatalf("payload: %v", err)
			}
			if len(ev.Event.Readings) != 1 || ev.Event.Readings[0].Value != "777" {
				t.Fatalf("readings = %+v, want Word=777", ev.Event.Readings)
			}
			stamps = append(stamps, time.Now())
		case err := <-errs:
			t.Fatal(err)
		case <-deadline:
			t.Fatalf("got %d AutoEvents on %s in 6 s, want 3", len(stamps), topic)
		}
	}
	t.Logf("AutoEvent gaps: %v, %v", stamps[1].Sub(stamps[0]), stamps[2].Sub(stamps[1]))
}

// REQ-33: a PLC that never answers does not block another device; REQ-18: core-metadata
// shows plc-dead (no answer, WI-25) and plc-refused (dial failure) DOWN and plc-iqr UP.
func TestL3SysDeadDeviceIsolated(t *testing.T) {
	gate(t)
	type result struct {
		d    time.Duration
		code int
	}
	done := make(chan result, 1)
	go func() {
		start := time.Now()
		code, _ := call(t, http.MethodGet, ds+"/device/name/plc-dead/Word", nil)
		done <- result{time.Since(start), code}
	}()
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	code, body := call(t, http.MethodGet, ds+"/device/name/plc-iqr/Word", nil)
	if code != http.StatusOK {
		t.Fatalf("plc-iqr GET while plc-dead pending: %d %s", code, body)
	}
	if d := time.Since(start); d > time.Second {
		// shortcut: one sample, not a load test; spec/06 REQ-33 timing at scale is L4
		t.Errorf("plc-iqr GET took %v while plc-dead was pending, want < 1 s", d)
	}
	r := <-done
	// Since WI-25 plc-dead is usually DOWN already (identify after AddDevice timed out), so the SDK answers 423
	// at once and the timeout path is not reached here; REQ-33 timing is the L2 TestL2IsolationDeadPLC.
	t.Logf("plc-dead GET: HTTP %d after %v", r.code, r.d)
	if r.code == http.StatusOK || r.d > 6*time.Second {
		t.Errorf("plc-dead GET: HTTP %d after %v, want an error within Timeout (5 s) + margin", r.code, r.d)
	}

	state := func(dev string) string {
		_, b := call(t, http.MethodGet, metadata+"/device/name/"+dev, nil)
		var r struct {
			Device struct {
				OperatingState string `json:"operatingState"`
			} `json:"device"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatalf("metadata %s: %v (%s)", dev, err, b)
		}
		return r.Device.OperatingState
	}
	// Design §2.6 (WI-25): plc-dead accepts TCP but never answers, so it is DOWN after the timeout.
	deadline := time.Now().Add(10 * time.Second)
	for {
		dead, refused, live := state("plc-dead"), state("plc-refused"), state("plc-iqr")
		if dead == "DOWN" && refused == "DOWN" && live == "UP" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("operatingState plc-dead=%s plc-refused=%s plc-iqr=%s, want DOWN/DOWN/UP", dead, refused, live)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// WI-17: every sample device (label "sample", cmd/device-melsec/samples) is loaded, UP, and answers a GET of
// every readable resource of its profile.
func TestL3SysSamples(t *testing.T) {
	gate(t)
	var list struct {
		Devices []struct {
			Name           string `json:"name"`
			ProfileName    string `json:"profileName"`
			OperatingState string `json:"operatingState"`
		} `json:"devices"`
	}
	_, b := call(t, http.MethodGet, metadata+"/device/all?labels=sample", nil)
	if err := json.Unmarshal(b, &list); err != nil {
		t.Fatalf("metadata: %v (%s)", err, b)
	}
	if len(list.Devices) != 5 {
		t.Fatalf("got %d sample devices, want 5: %s", len(list.Devices), b)
	}
	for _, d := range list.Devices {
		t.Run(d.Name, func(t *testing.T) {
			var p struct {
				Profile struct {
					DeviceResources []struct {
						Name       string `json:"name"`
						Properties struct {
							ReadWrite string `json:"readWrite"`
						} `json:"properties"`
					} `json:"deviceResources"`
				} `json:"profile"`
			}
			_, b := call(t, http.MethodGet, metadata+"/deviceprofile/name/"+d.ProfileName, nil)
			if err := json.Unmarshal(b, &p); err != nil || len(p.Profile.DeviceResources) == 0 {
				t.Fatalf("profile %s: %v (%s)", d.ProfileName, err, b)
			}
			for _, r := range p.Profile.DeviceResources {
				if code, body := call(t, http.MethodGet, ds+"/device/name/"+d.Name+"/"+r.Name, nil); code != http.StatusOK {
					t.Errorf("GET %s: %d %s", r.Name, code, body)
				}
			}
			if code, body := call(t, http.MethodGet, ds+"/device/name/"+d.Name+"/Process", nil); code != http.StatusOK {
				t.Errorf("GET Process: %d %s", code, body)
			}
			if d.OperatingState != "UP" {
				t.Errorf("operatingState %s at listing, want UP", d.OperatingState)
			}
		})
	}
}

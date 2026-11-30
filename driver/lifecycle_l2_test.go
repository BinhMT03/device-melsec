// SPDX-License-Identifier: Apache-2.0

package driver

import (
	"runtime"
	"sync"
	"testing"
	"time"

	bsmocks "github.com/edgexfoundry/go-mod-bootstrap/v4/bootstrap/interfaces/mocks"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/clients/logger"
	"github.com/edgexfoundry/go-mod-core-contracts/v4/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/edgexfoundry/device-sdk-go/v4/melsec/client"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/plcsim"
	"github.com/edgexfoundry/device-sdk-go/v4/melsec/slmp"
	"github.com/edgexfoundry/device-sdk-go/v4/pkg/interfaces/mocks"
	sdkModels "github.com/edgexfoundry/device-sdk-go/v4/pkg/models"
)

var d0 = client.Ref{Sym: "D", No: 0}

func rqs() []sdkModels.CommandRequest {
	return []sdkModels.CommandRequest{rq("r", "Uint16", at("D", "0"))}
}

// cmds returns the 3E binary command code of every logged request (subheader 2, route 5, length 2, timer 2, command).
func cmds(sim *plcsim.Sim) []uint16 {
	var out []uint16
	for _, x := range sim.Log() {
		out = append(out, uint16(x.Req[11])|uint16(x.Req[12])<<8)
	}
	return out
}

// pwDriver is a driver whose SDK serves secret "plc1pw" with password "abcdef" (iQ-R needs 6-32 chars).
func pwDriver(t *testing.T) *Driver {
	t.Helper()
	sp := bsmocks.NewSecretProvider(t)
	sp.On("GetSecret", "plc1pw", "password").Return(map[string]string{"password": "abcdef"}, nil)
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{}, assert.AnError).Maybe()
	sdk.On("UpdateDeviceOperatingState", "plc1", mock.Anything).Return(nil).Maybe()
	sdk.On("SecretProvider").Return(sp)
	return &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}
}

func pwSim(t *testing.T) (*plcsim.Sim, props) {
	s, p := startSimOpts(t, "iqr", func(o *plcsim.Options) { o.Password = "abcdef" })
	p["RemotePasswordSecretName"] = "plc1pw"
	return s, p
}

func readU16(t *testing.T, d *Driver, p props) error {
	t.Helper()
	_, err := readOneL2(t, d, p, "Uint16", at("D", "0"))
	return err
}

func TestL2LifecycleUpdateSameKeepsConnection(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, d.addDevice("plc1", proto(p), models.Unlocked))
	require.Eventually(t, func() bool { return len(sim.Log()) == 2 }, 5*time.Second, 5*time.Millisecond)
	first := d.reg.devices["plc1"]

	require.NoError(t, d.UpdateDevice("plc1", proto(p), models.Unlocked))
	assert.Same(t, first.cli, d.reg.devices["plc1"].cli, "client kept")
	require.NoError(t, readU16(t, d, p))
	log := sim.Log()
	require.Len(t, log, 3, "no new identify")
	assert.Equal(t, log[0].Conn, log[2].Conn, "same connection")
}

func TestL2LifecycleUpdateChangedReplacesClient(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, readU16(t, d, p))
	old := d.reg.devices["plc1"]
	before := sim.Log()
	require.Len(t, before, 2) // 0101, 0401

	p2 := with(p, props{"Timeout": "6000"})
	require.NoError(t, d.UpdateDevice("plc1", proto(p2), models.Locked))
	cur := d.reg.devices["plc1"]
	assert.NotSame(t, old.cli, cur.cli)
	assert.Equal(t, 6000*time.Millisecond, cur.cfg.Client.Timeout)
	time.Sleep(50 * time.Millisecond)
	assert.Len(t, sim.Log(), 2, "LOCKED: no identify, nothing sent")

	require.NoError(t, readU16(t, d, p2))
	log := sim.Log()
	require.Len(t, log, 4)
	assert.NotEqual(t, before[0].Conn, log[2].Conn, "next command uses a new connection")
	assert.Equal(t, []uint16{0x0101, 0x0401, 0x0101, 0x0401}, cmds(sim))
	// the old client was closed: using it dials again
	_, err := old.cli.ReadWords(d0, 1)
	require.NoError(t, err)
	assert.NotEqual(t, log[3].Conn, sim.Log()[4].Conn)
	_ = old.cli.Close(false)
}

func TestL2LifecycleUpdateInvalidProtocolKeepsDevice(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, readU16(t, d, p))
	err := d.UpdateDevice("plc1", proto(with(p, props{"Port": "0"})), models.Unlocked)
	require.ErrorContains(t, err, "Port=0")
	assert.Contains(t, d.reg.devices, "plc1")
	n := len(sim.Log())
	assert.ErrorContains(t, readU16(t, d, p), "Port=0")
	assert.Len(t, sim.Log(), n, "commands fail without I/O")

	// back to the original config: the client (and its connection) is kept and the device works again
	require.NoError(t, d.UpdateDevice("plc1", proto(p), models.Unlocked))
	require.NoError(t, readU16(t, d, p))
	log := sim.Log()
	require.Len(t, log, n+1)
	assert.Equal(t, log[0].Conn, log[n].Conn)
}

func TestL2LifecycleUpdateInvalidProfile(t *testing.T) {
	sim, p := startSim(t, "fx3")
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{}, assert.AnError).Once() // add: profile not cached yet
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{Name: "plc1", ProfileName: "prof"}, nil)
	sdk.On("GetProfileByName", "prof").Return(models.DeviceProfile{DeviceResources: []models.DeviceResource{
		res("Int16", "RW", at("X", "18")), // not octal
	}}, nil)
	sdk.On("UpdateDeviceOperatingState", "plc1", mock.Anything).Return(nil).Maybe()
	d := &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}
	require.NoError(t, d.addDevice("plc1", proto(p), models.Unlocked))
	require.Eventually(t, func() bool { return len(sim.Log()) == 2 }, 5*time.Second, 5*time.Millisecond)

	err := d.UpdateDevice("plc1", proto(p), models.Unlocked) // same config, bad profile
	require.ErrorContains(t, err, "resource")
	assert.Contains(t, d.reg.devices, "plc1")
	assert.ErrorContains(t, writeOneL2(t, d, p, "Int16", at("D", "0"), int16(1)), "resource")
	assert.Len(t, sim.Log(), 2)
	_ = d.Stop(true)
}

// RemoveDevice and Stop with a password: unlock, identify, read, then lock (1631) and close.
func TestL2LifecycleRemoveAndStopLockThenClose(t *testing.T) {
	for _, op := range []string{"RemoveDevice", "Stop"} {
		t.Run(op, func(t *testing.T) {
			sim, p := pwSim(t)
			d := pwDriver(t)
			require.NoError(t, readU16(t, d, p))
			cli := d.reg.devices["plc1"].cli
			assert.Equal(t, []uint16{0x1630, 0x0101, 0x0401}, cmds(sim))
			if op == "Stop" {
				require.NoError(t, d.Stop(false))
				require.NoError(t, d.Stop(false), "twice")
			} else {
				require.NoError(t, d.RemoveDevice("plc1", proto(p)))
				require.NoError(t, d.RemoveDevice("plc1", proto(p)), "unknown device is not an error")
			}
			assert.Equal(t, []uint16{0x1630, 0x0101, 0x0401, 0x1631}, cmds(sim))
			// closed: the next use of the client dials again (1630, 0101 on a new connection)
			_, err := cli.ReadWords(d0, 1)
			require.NoError(t, err)
			log := sim.Log()
			assert.NotEqual(t, log[3].Conn, log[len(log)-1].Conn)
			if op == "RemoveDevice" {
				assert.NotContains(t, d.reg.devices, "plc1")
				assert.ErrorContains(t, readU16(t, d, nil), "Address", "not found after remove")
			}
			_ = cli.Close(false)
		})
	}
}

func TestL2LifecycleStopForceDoesNotLock(t *testing.T) {
	sim, p := pwSim(t)
	d := pwDriver(t)
	require.NoError(t, readU16(t, d, p))
	require.NoError(t, d.Stop(true))
	assert.Equal(t, []uint16{0x1630, 0x0101, 0x0401}, cmds(sim))
}

func TestL2LifecycleNoPasswordOnlyCloses(t *testing.T) {
	sim, p := startSim(t, "iqr")
	d, _ := newTestDriver(t, assert.AnError)
	require.NoError(t, readU16(t, d, p))
	require.NoError(t, d.RemoveDevice("plc1", proto(p)))
	assert.Equal(t, []uint16{0x0101, 0x0401}, cmds(sim), "no 1631")
}

func TestL2LifecycleRemotePasswordSecret(t *testing.T) {
	sim, p := pwSim(t)
	d := pwDriver(t)
	require.NoError(t, sim.SetWords("D", 0, 0x1234))
	got, err := readOneL2(t, d, p, "Uint16", at("D", "0"))
	require.NoError(t, err)
	assert.Equal(t, uint16(0x1234), got)
	c := cmds(sim)
	require.GreaterOrEqual(t, len(c), 2)
	assert.Equal(t, []uint16{0x1630, 0x0101}, c[:2])
	_ = d.Stop(true)
}

// TestL2IsolationDeadPLC: REQ-33. A device whose PLC never answers costs at most Timeout (+10 %) and does not slow
// commands or RemoveDevice of another device.
func TestL2IsolationDeadPLC(t *testing.T) {
	const timeout = time.Second
	_, live := startSim(t, "iqr")
	_, dead := startSimOpts(t, "iqr", func(o *plcsim.Options) {
		o.OnRequest = func(slmp.Request) plcsim.Fault { return plcsim.Fault{Drop: true} }
	})
	tune := props{"Timeout": "1000", "MonitoringTimer": "2"}
	live, dead = with(live, tune), with(dead, tune)

	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", mock.Anything).Return(models.Device{}, assert.AnError).Maybe()
	sdk.On("UpdateDeviceOperatingState", mock.Anything, mock.Anything).Return(nil).Maybe()
	d := &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}
	_, err := d.HandleReadCommands("live", proto(live), rqs()) // registers and connects
	require.NoError(t, err)

	var wg sync.WaitGroup
	var deadErr error
	var deadTook time.Duration
	wg.Add(2)
	go func() {
		defer wg.Done()
		start := time.Now()
		_, deadErr = d.HandleReadCommands("dead", proto(dead), rqs())
		deadTook = time.Since(start)
	}()
	time.Sleep(100 * time.Millisecond) // the dead command is now waiting
	go func() {
		defer wg.Done()
		assert.NoError(t, d.RemoveDevice("dead", proto(dead))) // waits for the dead client only
	}()
	liveStart := time.Now()
	for range 5 {
		s := time.Now()
		_, err := d.HandleReadCommands("live", proto(live), rqs())
		require.NoError(t, err)
		assert.Less(t, time.Since(s), 250*time.Millisecond, "live device is not slowed by the dead one")
	}
	assert.Less(t, time.Since(liveStart), timeout/2, "live commands finish while the dead one is still waiting")
	wg.Wait()
	require.Error(t, deadErr)
	assert.GreaterOrEqual(t, deadTook, timeout*9/10, "the dead command really waited")
	assert.LessOrEqual(t, deadTook, timeout*110/100, "dead device fails within Timeout + 10 %")
	assert.NotContains(t, d.reg.devices, "dead")
	_ = d.Stop(true)
}

func TestL2IsolationStopTwiceNoGoroutineLeak(t *testing.T) {
	sim, p := startSim(t, "iqr")
	time.Sleep(50 * time.Millisecond)
	base := runtime.NumGoroutine()
	d, _ := newTestDriver(t, assert.AnError)
	p = with(p, props{"HealthCheckInterval": "20ms"})
	require.NoError(t, d.addDevice("plc1", proto(p), models.Unlocked))
	require.Eventually(t, func() bool { return len(sim.Log()) >= 3 }, 5*time.Second, 5*time.Millisecond, "health check runs")
	require.NoError(t, d.Stop(false))
	require.NoError(t, d.Stop(false))
	n := len(sim.Log())
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, n, len(sim.Log()), "health check stopped")
	// polled by hand: assert.Eventually runs its condition in goroutines of its own
	deadline := time.Now().Add(3 * time.Second)
	for runtime.NumGoroutine() > base && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	assert.LessOrEqual(t, runtime.NumGoroutine(), base, "goroutines back to baseline")
}

// A device already in core-metadata (DOWN after a restart) gets its client at Start: identify reaches the PLC and
// reports UP without any command, which the SDK would refuse while the device is DOWN.
func TestL2StartIdentifiesCachedDevices(t *testing.T) {
	sim, p := startSim(t, "iqr")
	sdk := mocks.NewDeviceServiceSDK(t)
	sdk.On("GetDeviceByName", "plc1").Return(models.Device{}, assert.AnError).Maybe()
	sdk.On("Devices").Return([]models.Device{{Name: "plc1", Protocols: proto(p), AdminState: models.Unlocked}})
	up := make(chan struct{})
	sdk.On("UpdateDeviceOperatingState", "plc1", models.OperatingState(models.Up)).Run(func(mock.Arguments) { close(up) }).Return(nil).Once()
	d := &Driver{sdk: sdk, lc: logger.NewMockClient(), backoffMin: time.Second, backoffMax: 30 * time.Second}

	require.NoError(t, d.Start())
	select {
	case <-up:
	case <-time.After(5 * time.Second):
		t.Fatal("Start did not identify the cached device")
	}
	require.Eventually(t, func() bool { return len(sim.Log()) == 2 }, 5*time.Second, 5*time.Millisecond) // session identify + Identify
	require.NoError(t, d.Start())                                                                        // already registered: no second client
	time.Sleep(50 * time.Millisecond)
	assert.Len(t, sim.Log(), 2, "no new identify")
	require.NoError(t, d.Stop(true))
}

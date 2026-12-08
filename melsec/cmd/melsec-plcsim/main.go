// SPDX-License-Identifier: Apache-2.0

// Command melsec-plcsim runs the SLMP PLC simulator (docs/design/plc-simulator.md §3.5). It reproduces our reading
// of the manuals, not PLC behaviour.
package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/BinhMT03/device-melsec/melsec/mc1e"
	"github.com/BinhMT03/device-melsec/melsec/plcsim"
	"github.com/BinhMT03/device-melsec/melsec/slmp"
)

// config holds Profile overrides and a memory preload, e.g. {"maxConns":2,"devices":{"D":1000},"preload":{"D":{"100":[1,2,3]}}}.
// Preload values are words in wire word units (also for bit devices, 16 points per word).
type config struct {
	Frames      []string                       `json:"frames"`
	Devices     map[string]int                 `json:"devices"`
	MaxConns    *int                           `json:"maxConns"`
	HonourTimer *bool                          `json:"honourTimer"`
	RunWriteEnd *uint16                        `json:"runWriteEnd"`
	PwLen       *[2]int                        `json:"pwLen"`
	Preload     map[string]map[string][]uint16 `json:"preload"`
}

func parseFrames(l []string) ([]slmp.Frame, error) {
	var out []slmp.Frame
	for _, f := range l {
		switch strings.ToUpper(strings.TrimSpace(f)) {
		case "3E":
			out = append(out, slmp.Frame3E)
		case "4E":
			out = append(out, slmp.Frame4E)
		default:
			return nil, fmt.Errorf("unknown frame %q", f)
		}
	}
	return out, nil
}

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	prof := flag.String("profile", "iqr", "iqr|q|l|fx5|fx3")
	tcp := flag.String("tcp", "", "TCP listen address, e.g. 127.0.0.1:5000")
	udp := flag.String("udp", "", "UDP listen address")
	code := flag.String("code", "binary", "binary|ascii")
	frames := flag.String("frames", "", "frames served, e.g. 3E,4E (default: the profile's)")
	pw := flag.String("password", "", "remote password (local testing only; never logged)")
	inRun := flag.Bool("run", false, "start in RUN with online change disabled")
	cfgFile := flag.String("config", "", "JSON profile overrides and memory preload")
	verbose := flag.Bool("v", false, "log one line per request with hex dump")
	flag.Parse()
	if *tcp == "" && *udp == "" {
		return fmt.Errorf("give at least one of -tcp, -udp")
	}
	p, err := plcsim.Preset(*prof)
	if err != nil {
		return err
	}
	var cfg config
	if *cfgFile != "" {
		b, err := os.ReadFile(*cfgFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, &cfg); err != nil {
			return fmt.Errorf("%s: %w", *cfgFile, err)
		}
		for k, v := range cfg.Devices {
			p.Devices[k] = v
		}
		if cfg.MaxConns != nil {
			p.MaxConns = *cfg.MaxConns
		}
		if cfg.HonourTimer != nil {
			p.HonourTimer = *cfg.HonourTimer
		}
		if cfg.RunWriteEnd != nil {
			p.RunWriteEnd = *cfg.RunWriteEnd
		}
		if cfg.PwLen != nil {
			p.PwLen = *cfg.PwLen
		}
	}
	fl := cfg.Frames
	if *frames != "" {
		fl = strings.Split(*frames, ",")
	}
	if len(fl) > 0 {
		if p.Frames, err = parseFrames(fl); err != nil {
			return err
		}
	}
	o := plcsim.Options{Profile: p, Password: *pw}
	if p.MC1E != 0 {
		if *udp != "" || *code != "binary" || *frames != "" || len(cfg.Frames) > 0 || *pw != "" {
			return fmt.Errorf("profile %s serves 1E binary over TCP only: -udp, -code, -frames, -password are not supported", p.Name)
		}
		if *verbose {
			o.OnRequest1E = func(r mc1e.Request) plcsim.Fault {
				b, _ := mc1e.EncodeRequest(r)
				log.Printf("request cmd=%02X %s", byte(r.Cmd), hex.EncodeToString(b))
				return plcsim.Fault{}
			}
		}
	}
	switch *code {
	case "binary":
	case "ascii":
		o.Code = slmp.ASCII
	default:
		return fmt.Errorf("-code must be binary or ascii")
	}
	if *verbose {
		o.OnRequest = func(r slmp.Request) plcsim.Fault {
			b, _ := slmp.EncodeRequest(r)
			log.Printf("request cmd=%04X sub=%04X %s", r.Command, r.Subcommand, hex.EncodeToString(b))
			return plcsim.Fault{}
		}
	}
	sim := plcsim.New(o)
	defer sim.Close()
	sim.SetRun(*inRun, false)
	for sym, m := range cfg.Preload {
		for k, v := range m {
			no, err := strconv.ParseUint(k, 10, 32)
			if err != nil {
				return fmt.Errorf("preload %s: %w", sym, err)
			}
			if err := sim.SetWords(sym, uint32(no), v...); err != nil {
				return err
			}
		}
	}
	if *tcp != "" {
		a, err := sim.ListenTCP(*tcp)
		if err != nil {
			return err
		}
		log.Printf("listening tcp %s", a)
	}
	if *udp != "" {
		a, err := sim.ListenUDP(*udp)
		if err != nil {
			return err
		}
		log.Printf("listening udp %s", a)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	<-ctx.Done()
	return nil
}

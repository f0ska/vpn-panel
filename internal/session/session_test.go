package session

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"vpn-panel/internal/tunnel"
	"vpn-panel/internal/wireguard"
)

func bothUpsFail(w *world) { w.upFails[WG0], w.upFails[WG1] = true, true }

func TestStartBringsUpVPNThenTunnel(t *testing.T) {
	simulate(t, nil, func(w *world) {
		w.at(0.5)
		w.expectStatus(VPNActivating, TunnelWaitingVPN)
		w.at(2)
		w.expect("0 up wg0", "1 ssh")
		w.expectStatus(VPNWorking, TunnelWorking)
		w.change(func() { w.counters = wireguard.Counters{RX: 3000, TX: 500} })
		w.at(3.5)
		state := w.s.State()
		if state.Active != WG0 || !state.SessionStart.Equal(w.started.Add(upTime)) ||
			state.Ping != 20*time.Millisecond || state.Endpoint == "" || state.DNS == nil ||
			len(state.Addresses) != 1 || state.SOCKSCheck != CheckPassed {
			t.Errorf("unexpected facts: %+v", state)
		}
		if !state.Traffic.Known || state.Traffic.RXTotal != 3000 || slices.Max(state.Traffic.RXRates) != 3000 ||
			state.Traffic.TXTotal != 500 || slices.Max(state.Traffic.TXRates) != 500 {
			t.Errorf("unexpected traffic: %+v", state.Traffic)
		}
	})
}

func TestExternalIP(t *testing.T) {
	simulate(t, nil, func(w *world) {
		expect := func(want string) {
			t.Helper()
			got := ""
			if ip := w.s.State().ExternalIP; ip.IsValid() {
				got = ip.String()
			}
			if got != want {
				t.Errorf("at %v: external IP %q, want %q", time.Since(w.started), got, want)
			}
		}
		w.at(2)
		expect("198.51.100.7")
		w.change(func() { w.externalIP = "198.51.100.8" })
		w.at(600)
		expect("198.51.100.7")
		w.at(602)
		expect("198.51.100.8")

		// A failed lookup clears the address, is retried after a minute and
		// leaves the tunnel alone.
		w.change(func() { w.externalIP = "" })
		w.at(1202)
		expect("")
		w.change(func() { w.externalIP = "198.51.100.9" })
		w.at(1260)
		expect("")
		w.at(1262)
		expect("198.51.100.9")
		w.expectStatus(VPNWorking, TunnelWorking)
		w.expect("0 up wg0", "1 ssh")

		w.change(func() { w.externalIP = "198.51.100.10" })
		w.pressR()
		expect("")
		w.at(1263)
		expect("198.51.100.10")
	})
}

func TestTrafficHistoryKeepsLastMinuteAcrossRestartAndResetsOnSwitch(t *testing.T) {
	simulate(t, nil, func(w *world) {
		w.at(100.5)
		w.pressR()
		w.at(101.5)
		state := w.s.State()
		if len(state.Traffic.RXRates) != 60 || !state.SessionStart.Equal(w.started.Add(upTime)) {
			t.Errorf("after restart: %d samples, session since %v", len(state.Traffic.RXRates), state.SessionStart)
		}
		w.press(WG1)
		w.at(104.5)
		state = w.s.State()
		if len(state.Traffic.RXRates) > 3 || state.SessionStart.Before(w.started.Add(102*time.Second)) {
			t.Errorf("after switch: %d samples, session since %v", len(state.Traffic.RXRates), state.SessionStart)
		}
	})
}

func TestTrafficHistoryCoversPauseDuringFailedDown(t *testing.T) {
	simulate(t, func(w *world) { w.downErr, w.downTime = true, 80*time.Second }, func(w *world) {
		w.at(3.5)
		w.change(func() { w.counters.RX = 1 << 20 })
		w.at(10.5)
		if rates := w.s.State().Traffic.RXRates; slices.Max(rates) != 1<<20 {
			t.Fatalf("rates before the pause: %v", rates)
		}
		w.press(WG1)
		w.at(50)
		w.change(func() { w.counters.RX += 80 << 10 })
		w.at(91.5)
		rates := w.s.State().Traffic.RXRates
		if len(rates) != 60 || slices.Min(rates[:59]) < 1000 || slices.Max(rates) > 1100 {
			t.Errorf("80 KiB during the last 81 seconds, but %d rates: %v", len(rates), rates)
		}
	})
}

func TestVPNFailureSwitchesToOtherInterface(t *testing.T) {
	t.Run("up error", func(t *testing.T) {
		simulate(t, func(w *world) { w.upFails[WG0] = true }, func(w *world) {
			w.at(3)
			w.expect("0 up wg0", "1 up wg1", "2 ssh")
			w.expectCountdowns(-1, -1)
		})
	})
	t.Run("no first success", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0] = true }, func(w *world) {
			w.at(15.9)
			w.expect("0 up wg0")
			w.expectStatus(VPNConfirming, TunnelWaitingVPN)
			w.at(18)
			w.expect("16 up wg1", "17 ssh")
		})
	})
	t.Run("late first success", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0] = true }, func(w *world) {
			w.at(10.5)
			w.change(func() { w.vpnDead[WG0] = false })
			w.at(30)
			w.expect("0 up wg0", "11 ssh")
		})
	})
	t.Run("three failures after success", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { w.vpnDead[WG0] = true })
			w.at(15.9) // Checks at 6, 11 and 16.
			w.expect("0 up wg0", "1 ssh")
			w.at(18)
			w.expect("16 stop ssh", "16.1 up wg1", "17.1 ssh")
		})
	})
	t.Run("two failures after success", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			for i := range 3 { // Never three in a row.
				w.at(float64(2 + 15*i))
				w.change(func() { w.vpnDead[WG0] = true })
				w.at(float64(12 + 15*i))
				w.change(func() { w.vpnDead[WG0] = false })
			}
			w.at(60)
			w.expect("0 up wg0", "1 ssh")
		})
	})
}

func TestVPNRetryDelayGrowsToLimitAndResetsOnSuccess(t *testing.T) {
	simulate(t, bothUpsFail, func(w *world) {
		w.at(3)
		w.expectCountdowns(7, -1)
		w.expectStatus(VPNFailed, TunnelWaitingVPN)
		w.at(203)
		w.expect("0 up wg0", "1 up wg1", "7 up wg0", "18 up wg1", "39 up wg0", "80 up wg1",
			"141 up wg0", "202 up wg1")
		w.change(func() { clear(w.upFails) })
		w.at(265)
		w.expect("263 up wg0", "264 ssh")
		w.expectCountdowns(-1, -1)

		w.change(func() { bothUpsFail(w) })
		w.press(WG1) // Fails at 266.1, wg0 at 267.1.
		w.at(268)
		w.expect("265 stop ssh", "265.1 up wg1", "266.1 up wg0")
		w.expectCountdowns(272.1, -1)
	})
}

func TestInterfaceIsCheckedDuringVPNCountdown(t *testing.T) {
	simulate(t, func(w *world) { w.vpnDead[WG0], w.vpnDead[WG1] = true, true }, func(w *world) {
		w.at(33) // wg0 failed at 16, wg1 at 32.
		w.expect("0 up wg0", "16 up wg1")
		w.expectCountdowns(37, -1)
		w.change(func() { w.vpnDead[WG1] = false })
		w.at(60)
		w.expect("34 ssh")
		w.expectCountdowns(-1, -1)
		w.expectStatus(VPNWorking, TunnelWorking)
	})
}

func TestDownFailure(t *testing.T) {
	t.Run("old interface works", func(t *testing.T) {
		simulate(t, func(w *world) { w.downErr = true }, func(w *world) {
			w.at(2)
			w.press(WG1)
			w.at(30)
			w.expect("0 up wg0", "1 ssh", "2 stop ssh", "2.1 up wg1", "2.1 ssh")
			w.expectCountdowns(-1, -1)
			if state := w.s.State(); state.Active != WG0 || !strings.Contains(w.logText(), "wg-quick down wg0: busy") {
				t.Errorf("active %s\n%s", state.Active, w.logText())
			}
		})
	})
	for _, managed := range [][]Interface{{WG0, WG1}, {WG0, WG1, WG2}} {
		t.Run(fmt.Sprintf("old interface of %d failed", len(managed)), func(t *testing.T) {
			simulate(t, func(w *world) {
				w.managed, w.downErr, w.vpnDead[WG0] = managed, true, true
			}, func(w *world) {
				w.at(17)
				w.expect("0 up wg0", "16 up wg1")
				w.expectCountdowns(21, -1)
				w.at(22)
				w.expect("21 up wg1") // The repeated failure doubles the delay.
				w.expectCountdowns(31, -1)
				w.change(func() { w.downErr = false })
				w.at(33)
				w.expect("31 up wg1", "32 ssh")
			})
		})
	}
	t.Run("no interface failed yet", func(t *testing.T) {
		simulate(t, func(w *world) {
			w.managed, w.downErr, w.vpnDead[WG0] = []Interface{WG0, WG1, WG2}, true, true
		}, func(w *world) {
			w.at(3)
			w.press(WG2)
			w.expectCountdowns(8, -1)
			w.at(9)
			w.expect("0 up wg0", "3 up wg2", "8 up wg1") // The one after the active.
		})
	})
}

func TestRotation(t *testing.T) {
	allUpsFail := func(managed ...Interface) func(*world) {
		return func(w *world) {
			w.managed = managed
			for _, name := range managed {
				w.upFails[name] = true
			}
		}
	}
	t.Run("one interface", func(t *testing.T) {
		simulate(t, allUpsFail(WG0), func(w *world) {
			w.at(1.5)
			w.expectCountdowns(6, -1)
			w.at(7.5)
			w.expect("0 up wg0", "6 up wg0")
			w.expectCountdowns(17, -1)
		})
	})
	t.Run("three interfaces", func(t *testing.T) {
		simulate(t, allUpsFail(WG0, WG1, WG2), func(w *world) {
			w.at(3.5)
			w.expect("0 up wg0", "1 up wg1", "2 up wg2")
			w.expectCountdowns(8, -1)
			w.at(41.5)
			w.expect("8 up wg0", "19 up wg1", "40 up wg2")
			w.expectCountdowns(81, -1)
		})
	})
	t.Run("continues after the interface that worked", func(t *testing.T) {
		simulate(t, func(w *world) { w.managed = []Interface{WG0, WG1, WG2} }, func(w *world) {
			w.at(2)
			w.press(WG1)
			w.at(4)
			w.change(func() { w.vpnDead[WG1], w.upFails[WG2] = true, true })
			w.at(22)
			// Confirmed by the checks at 8.1, 13.1 and 18.1.
			w.expect("0 up wg0", "1 ssh", "2 stop ssh", "2.1 up wg1", "3.1 ssh",
				"18.1 stop ssh", "18.2 up wg2", "19.2 up wg0", "20.2 ssh")
			w.expectCountdowns(-1, -1)
		})
	})
	t.Run("manual switch leaves an untried interface", func(t *testing.T) {
		simulate(t, allUpsFail(WG0, WG1, WG2), func(w *world) {
			w.at(0.5)
			w.press(WG2)
			w.at(3.5)
			w.expect("0 up wg0", "1 up wg2", "2 up wg1")
			w.expectCountdowns(8, -1)
			w.at(9.5)
			w.expect("8 up wg2")
		})
	})
	t.Run("manual switch completes the failures of two", func(t *testing.T) {
		simulate(t, allUpsFail(WG0, WG1), func(w *world) {
			w.at(0.5)
			w.press(WG1)
			w.at(2.5) // An automatic attempt has been due since 1.
			w.expect("0 up wg0", "1 up wg1")
			w.expectCountdowns(7, -1)
			w.at(8.5)
			w.expect("7 up wg0")
			w.expectCountdowns(18, -1)
		})
	})
	t.Run("manual switch completes the failures of three", func(t *testing.T) {
		simulate(t, allUpsFail(WG0, WG1, WG2), func(w *world) {
			w.at(1.5)
			w.press(WG2)
			w.at(3.5) // An automatic attempt has been due since 2.
			w.expect("0 up wg0", "1 up wg1", "2 up wg2")
			w.expectCountdowns(8, -1)
			w.at(9.5)
			w.expect("8 up wg0")
		})
	})
	t.Run("manual switch of three outlasts the countdown", func(t *testing.T) {
		simulate(t, allUpsFail(WG0, WG1, WG2), func(w *world) {
			w.at(7.5)
			w.press(WG0)
			w.at(10)
			w.expect("0 up wg0", "1 up wg1", "2 up wg2", "7.5 up wg0", "8.5 up wg1")
			w.expectCountdowns(19.5, -1)
		})
	})
	t.Run("conflict delays the manual and the first attempt of one", func(t *testing.T) {
		simulate(t, func(w *world) {
			allUpsFail(WG0)(w)
			w.foreign = []Interface{WG0}
		}, func(w *world) {
			w.at(2)
			w.press(WG0)
			w.change(func() { w.foreign = nil })
			w.at(11.5) // Clear checks at 5 and 10.
			w.expect("10 up wg0")
			w.expectCountdowns(16, -1)
		})
	})
}

func TestUnusedConfigurationsAreLoggedOnce(t *testing.T) {
	simulate(t, func(w *world) {
		w.managed, w.unused = []Interface{WG0, WG1, WG2}, []Interface{"wg3", "zulu"}
	}, func(w *world) {
		w.at(30)
		var found []Entry
		for _, entry := range w.s.State().Log {
			if strings.Contains(entry.Message, "wg3, zulu") {
				found = append(found, entry)
			}
		}
		if len(found) != 1 || found[0].Level != LevelWarn {
			t.Errorf("entries %+v", found)
		}
	})
}

func TestManualSwitch(t *testing.T) {
	t.Run("from working interface", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.press(WG0) // Active and not failed.
			w.at(3)
			w.press(WG1)
			w.at(5)
			w.expect("0 up wg0", "1 ssh", "3 stop ssh", "3.1 up wg1", "4.1 ssh")
		})
	})
	t.Run("latest press during activation wins", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(0.5)
			w.press(WG1)
			w.press(WG0)
			w.at(3)
			w.expect("0 up wg0", "1 ssh")
			w.press(WG1)
			w.at(3.5)
			w.press(WG0)
			w.press(WG1)
			w.press(WG0)
			if requested := w.s.State().Requested; requested != WG0 {
				t.Errorf("requested %q", requested)
			}
			w.at(6)
			w.expect("3 stop ssh", "3.1 up wg1", "4.1 up wg0", "5.1 ssh")
		})
	})
	t.Run("press during failing activation of the same interface", func(t *testing.T) {
		simulate(t, func(w *world) { w.upFails[WG0] = true }, func(w *world) {
			w.at(0.5)
			w.press(WG0)
			w.at(5)
			w.expect("0 up wg0", "1 up wg0", "2 up wg1", "3 ssh")
		})
	})
	t.Run("interrupts wait for first VPN check", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0] = true }, func(w *world) {
			w.at(4)
			w.press(WG0)
			w.at(5)
			w.press(WG1)
			w.at(7)
			w.expect("0 up wg0", "5 up wg1", "6 ssh")
		})
	})
	t.Run("interrupts tunnel start", func(t *testing.T) {
		simulate(t, func(w *world) { w.socksDead = true }, func(w *world) {
			w.at(5)
			w.press(WG1)
			w.at(7)
			w.expect("0 up wg0", "1 ssh", "5 stop ssh", "5.1 up wg1", "6.1 ssh")
		})
	})
	t.Run("interrupts SOCKS conflict wait", func(t *testing.T) {
		simulate(t, func(w *world) { w.portTaken = true }, func(w *world) {
			w.at(5.5)
			w.press(WG1)
			w.at(8)
			w.expect("0 up wg0", "5.5 up wg1")
		})
	})
	t.Run("failed active interface is raised again", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0], w.vpnDead[WG1] = true, true }, func(w *world) {
			w.at(33.5)
			w.press(WG1)
			w.at(35)
			w.expect("0 up wg0", "16 up wg1", "33.5 up wg1")
		})
	})
}

func TestManualVPNAttemptDuringCountdown(t *testing.T) {
	// The automatic attempts fail at 1, 2 and 8; the next one is due at 18.
	t.Run("fails before the countdown ends", func(t *testing.T) {
		simulate(t, bothUpsFail, func(w *world) {
			w.at(10)
			w.expect("0 up wg0", "1 up wg1", "7 up wg0")
			w.press(WG0)
			w.at(10.5)
			w.expectCountdowns(18, -1)
			w.at(12)
			w.expectCountdowns(18, -1)
			w.at(20)
			w.expect("10 up wg0", "18 up wg1")
			w.expectCountdowns(39, -1) // The delay was 10 s and doubled once.
		})
	})
	t.Run("fails after the countdown ends", func(t *testing.T) {
		simulate(t, bothUpsFail, func(w *world) {
			w.at(17.5)
			w.press(WG1)
			w.at(18.25)
			w.expectCountdowns(-1, -1)
			w.at(20)
			w.expect("0 up wg0", "1 up wg1", "7 up wg0", "17.5 up wg1", "18.5 up wg0")
			w.expectCountdowns(39.5, -1)
		})
	})
	t.Run("succeeds", func(t *testing.T) {
		simulate(t, bothUpsFail, func(w *world) {
			w.at(10)
			w.change(func() { clear(w.upFails) })
			w.press(WG1)
			w.at(12)
			w.expectCountdowns(-1, -1)
			w.at(40)
			w.expect("0 up wg0", "1 up wg1", "7 up wg0", "10 up wg1", "11 ssh")
		})
	})
}

func TestTunnelFailureRestartsOnlyTunnel(t *testing.T) {
	t.Run("unrequested exit", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.crash()
			w.expectCountdowns(-1, 3)
			w.expectStatus(VPNWorking, TunnelFailed)
			entries := w.s.State().Log
			tail := slices.IndexFunc(entries, func(e Entry) bool { return e.Message == "debug1: last" })
			if tail < 0 || !strings.Contains(entries[tail+1].Message, "exit status 255") {
				t.Errorf("no debug output before the exit:\n%s", w.logText())
			}
			w.at(4)
			w.expect("0 up wg0", "1 ssh", "3 ssh")
		})
	})
	t.Run("no first success, growing delay, never a switch", func(t *testing.T) {
		simulate(t, func(w *world) { w.socksDead = true }, func(w *world) {
			w.at(300)
			w.expect("0 up wg0", "1 ssh", "31 stop ssh", "32 ssh", "62 stop ssh", "64 ssh",
				"94 stop ssh", "98 ssh", "128 stop ssh", "136 ssh", "166 stop ssh", "182 ssh",
				"212 stop ssh", "242 ssh", "272 stop ssh")
			w.expectCountdowns(-1, 302)
			w.change(func() { w.socksDead = false })
			w.at(303)
			w.crash()
			w.expectCountdowns(-1, 304)
		})
	})
	t.Run("three failed checks", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { w.socksDead = true })
			w.at(30.9) // Checks at 11, 21 and 31.
			w.expect("0 up wg0", "1 ssh")
			w.change(func() { w.socksDead = false })
			w.at(32)
			w.change(func() { w.socksDead = true })
			w.at(61.5) // ssh has ended.
			w.expectStatus(VPNWorking, TunnelFailed)
			if check := w.s.State().SOCKSCheck; check != CheckFailed {
				t.Errorf("check result %v during the countdown", check)
			}
			w.at(63)
			w.expect("61 stop ssh", "62 ssh")
		})
	})
	t.Run("ssh cannot start", func(t *testing.T) {
		simulate(t, func(w *world) { w.startFails = true }, func(w *world) {
			w.at(10)
			w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "8 ssh")
			w.expectCountdowns(-1, 16)
		})
	})
}

func TestManualRestart(t *testing.T) {
	t.Run("working tunnel", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.pressR()
			w.at(4)
			w.expect("0 up wg0", "1 ssh", "2 stop ssh", "2.1 ssh")
		})
	})
	t.Run("ignored without a working VPN", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0], w.socksDead = true, true }, func(w *world) {
			w.at(5)
			w.pressR()
			w.change(func() { w.vpnDead[WG0] = false })
			w.at(20)
			w.expect("0 up wg0", "6 ssh")
		})
	})
	// The automatic start at 4 has waited for a countdown of 2 s.
	interrupt := func(w *world) {
		w.at(3)
		w.change(func() { w.startFails, w.socksDead = false, true })
		w.at(10)
		w.pressR()
		w.at(11)
		w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "10 stop ssh", "10.1 ssh")
		w.expectStatus(VPNWorking, TunnelStarting)
		w.expectCountdowns(-1, -1)
	}
	t.Run("interrupts an automatic start and fails", func(t *testing.T) {
		simulate(t, func(w *world) { w.startFails = true }, func(w *world) {
			interrupt(w)
			w.at(12)
			w.crash()
			w.expectCountdowns(-1, 14) // Nothing is due and the delay is still 2 s.
		})
	})
	t.Run("interrupts an automatic start and succeeds", func(t *testing.T) {
		simulate(t, func(w *world) { w.startFails = true }, func(w *world) {
			interrupt(w)
			w.change(func() { w.socksDead = false })
			w.at(20)
			w.expectStatus(VPNWorking, TunnelWorking)
			w.crash()
			w.expect()
			w.expectCountdowns(-1, 21)
		})
	})
	// ssh fails at 2, 3 and 5; the next automatic start is due at 9.
	failing := func(w *world) { w.startFails = true }
	t.Run("fails before the countdown ends", func(t *testing.T) {
		simulate(t, failing, func(w *world) {
			w.at(5)
			w.pressR()
			w.expectCountdowns(-1, 8)
			w.at(9)
			w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "5 ssh", "8 ssh")
			w.expectCountdowns(-1, 16)
		})
	})
	t.Run("fails after the countdown ends", func(t *testing.T) {
		simulate(t, failing, func(w *world) {
			w.at(5)
			w.change(func() { w.startFails, w.socksDead = false, true })
			w.pressR()
			w.at(9)
			w.expectCountdowns(-1, -1)
			w.change(func() { w.startFails = true })
			w.crash() // The due automatic attempt follows at once and doubles 4 s.
			w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "5 ssh", "9 ssh")
			w.expectCountdowns(-1, 17)
		})
	})
	t.Run("succeeds", func(t *testing.T) {
		simulate(t, failing, func(w *world) {
			w.at(5)
			w.change(func() { w.startFails = false })
			w.pressR()
			w.expectCountdowns(-1, -1)
			w.at(20)
			w.crash()
			w.expectCountdowns(-1, 21)
		})
	})
}

func TestManualSwitchKeepsTunnelCountdown(t *testing.T) {
	simulate(t, func(w *world) { w.startFails = true }, func(w *world) {
		w.at(8.5) // The next automatic start is due at 16.
		w.press(WG1)
		w.at(10)
		w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "8 ssh", "8.5 up wg1", "9.5 ssh")
		w.expectCountdowns(-1, 16)
	})
}

func TestVPNFailureEndsTunnelCountdownAndKeepsDelay(t *testing.T) {
	simulate(t, func(w *world) { w.startFails = true }, func(w *world) {
		w.at(9) // Failed starts at 1, 2, 4 and 8; due at 16, 8 s reached.
		w.change(func() { w.vpnDead[WG0], w.vpnDead[WG1] = true, true })
		w.at(16.5) // Confirmed by the checks at 11, 16 and 21 only.
		w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "8 ssh", "16 ssh")
		w.expectCountdowns(-1, 32)
		w.at(22.5)
		w.expect("21 up wg1")
		w.expectCountdowns(-1, -1)
		w.change(func() { w.vpnDead[WG1] = false })
		w.at(23.5)
		w.expect("23 ssh")
		w.expectCountdowns(-1, 39) // 16 s, not doubled by the start after a switch.
	})
}

func TestRestartIgnoredAndTunnelResumesWhenFailedVPNRecovers(t *testing.T) {
	simulate(t, nil, func(w *world) {
		w.at(2)
		w.change(func() { w.vpnDead[WG0], w.downErr = true, true })
		w.at(17) // Confirmed at 16; wg0 cannot be brought down.
		w.expect("0 up wg0", "1 ssh", "16 stop ssh", "16.1 up wg1")
		w.pressR()
		w.expectStatus(VPNFailed, TunnelWaitingVPN)
		w.at(22)
		w.expect("21.1 up wg1")
		w.expectCountdowns(31.1, -1)
		w.change(func() { w.vpnDead[WG0] = false })
		w.at(40)
		w.expect("26.1 ssh")
	})
}

func TestVPNConflict(t *testing.T) {
	take := func(w *world) { w.foreign = []Interface{WG1} }
	free := func(w *world) { w.foreign = nil }
	t.Run("at start", func(t *testing.T) {
		simulate(t, take, func(w *world) {
			w.at(1)
			w.expectStatus(VPNDown, TunnelWaitingVPN)
			if conflicts := w.s.State().VPNConflicts; !slices.Equal(conflicts, []Interface{WG1}) {
				t.Errorf("conflicts %v", conflicts)
			}
			w.at(6)
			w.change(func() { free(w) })
			w.at(11) // One clear check, at 10.
			w.change(func() { take(w) })
			w.at(16)
			w.change(func() { free(w) })
			w.at(24.9)
			w.expect()
			w.at(27)
			w.expect("25 up wg0", "26 ssh")
			if w.s.State().VPNConflicts != nil {
				t.Error("conflict is still shown")
			}
		})
	})
	t.Run("while the own interface works", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { take(w) })
			w.at(6)
			if len(w.s.State().VPNConflicts) != 1 {
				t.Error("conflict is not shown")
			}
			w.pressR()
			w.at(8)
			w.change(func() { free(w) })
			w.at(30)
			w.expect("0 up wg0", "1 ssh", "6 stop ssh", "6.1 ssh")
			w.expectCountdowns(-1, -1)
		})
	})
	t.Run("manual switch outlasts successful checks", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { take(w) })
			w.press(WG1)
			w.at(20)
			w.expect("0 up wg0", "1 ssh")
			if requested := w.s.State().Requested; requested != WG1 {
				t.Errorf("requested %q", requested)
			}
			w.change(func() { free(w) })
			w.at(32)
			w.expect("30 stop ssh", "30.1 up wg1", "31.1 ssh")
		})
	})
	t.Run("manual switch is cancelled", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { take(w) })
			w.press(WG1)
			w.press(WG0)
			w.change(func() { free(w) })
			w.at(30)
			w.expect("0 up wg0", "1 ssh")
		})
	})
	t.Run("automatic switch is cancelled by a successful check", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0] = true }, func(w *world) {
			w.at(2)
			w.change(func() { take(w) })
			w.at(20)
			w.expectStatus(VPNFailed, TunnelWaitingVPN)
			w.change(func() { w.vpnDead[WG0] = false })
			w.at(22)
			w.change(func() { free(w) })
			w.at(40)
			w.expect("0 up wg0", "21 ssh")
		})
	})
	t.Run("manual switch goes before the automatic one", func(t *testing.T) {
		simulate(t, func(w *world) { w.vpnDead[WG0] = true }, func(w *world) {
			w.at(2)
			w.change(func() { take(w) })
			w.at(20.5)
			w.press(WG0) // Failed, so it is raised again.
			w.change(func() { free(w); w.upFails[WG0] = true })
			w.at(33)
			w.expect("0 up wg0", "30 up wg0", "31 up wg1", "32 ssh")
		})
	})
	t.Run("manual switch outlasts the countdown and fails", func(t *testing.T) {
		simulate(t, bothUpsFail, func(w *world) {
			w.at(3) // The automatic switch is due at 7.
			w.change(func() { take(w) })
			w.at(6)
			w.press(WG0)
			w.at(12)
			w.expectCountdowns(-1, -1)
			w.change(func() { free(w) })
			w.at(23)
			w.expect("0 up wg0", "1 up wg1", "20 up wg0", "21 up wg1")
			w.expectCountdowns(32, -1) // Doubled once, by the automatic attempt.
		})
	})
	t.Run("keeps the VPN countdown and delay", func(t *testing.T) {
		simulate(t, bothUpsFail, func(w *world) {
			w.at(3)
			w.change(func() { take(w) })
			w.at(6)
			w.expectCountdowns(7, -1)
			w.at(11)
			w.change(func() { free(w) })
			w.at(22)
			w.expect("0 up wg0", "1 up wg1", "20 up wg0")
			w.expectCountdowns(31, -1)
		})
	})
	t.Run("reported by the activation", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.press(WG1)
			w.change(func() { take(w) }) // ssh is being stopped.
			w.at(4)
			w.expect("0 up wg0", "1 ssh", "2 stop ssh", "2.1 ssh")
			w.change(func() { free(w) })
			w.at(12)
			w.expect("10 stop ssh", "10.1 up wg1", "11.1 ssh")
		})
	})
	t.Run("own interface replaced by another process", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { w.own = nil; w.foreign = []Interface{WG0} })
			w.at(3.5)
			if state := w.s.State(); state.Active != "" || !state.SessionStart.IsZero() {
				t.Errorf("active %q, session since %v", state.Active, state.SessionStart)
			}
			w.at(15.5) // Checks at 6, 11 and 16.
			w.expectStatus(VPNWorking, TunnelStarting)
			w.at(16.5)
			w.expect("0 up wg0", "1 ssh", "5 stop ssh")
			w.expectStatus(VPNFailed, TunnelWaitingVPN)
			w.change(func() { free(w) })
			w.at(28)
			w.expect("25 up wg1", "26 ssh")
			if active := w.s.State().Active; active != WG1 {
				t.Errorf("active %q after the recovery", active)
			}
		})
	})
}

func TestSOCKSConflict(t *testing.T) {
	t.Run("before ssh starts", func(t *testing.T) {
		simulate(t, func(w *world) { w.portTaken = true }, func(w *world) {
			w.at(3)
			w.expectStatus(VPNWorking, TunnelBlocked)
			w.pressR()
			w.at(6)
			w.change(func() { w.portTaken = false })
			w.at(14.9)
			w.expect("0 up wg0")
			if !w.s.State().SOCKSConflict {
				t.Error("conflict is not shown")
			}
			w.at(16)
			w.expect("15 ssh")
			w.expectCountdowns(-1, -1)
		})
	})
	t.Run("while ssh runs", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { w.portTaken = true })
			w.at(7)
			w.change(func() { w.portTaken = false })
			w.at(16)
			w.expect("0 up wg0", "1 ssh", "5 stop ssh", "15 ssh")
		})
	})
	t.Run("ssh exits because the port is taken", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			w.change(func() { w.portTaken = true })
			w.crash()
			w.expectCountdowns(-1, -1)
			w.expectStatus(VPNWorking, TunnelBlocked)
		})
	})
	t.Run("keeps the tunnel delay", func(t *testing.T) {
		simulate(t, func(w *world) { w.startFails = true }, func(w *world) {
			w.at(5) // Due at 8, 4 s reached.
			w.change(func() { w.portTaken = true })
			w.at(9)
			w.change(func() { w.portTaken = false })
			w.at(16)
			w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "15 ssh")
			w.expectCountdowns(-1, 23)
		})
	})
}

func (w *world) openPrompt() (*tunnel.Prompt, int) {
	w.Helper()
	prompt := &tunnel.Prompt{Text: "Enter passphrase:"}
	w.ssh.events <- tunnel.PromptOpened{Prompt: prompt}
	synctest.Wait()
	shown := w.s.State().Prompt
	if shown == nil || shown.Text != prompt.Text {
		w.Fatalf("prompt %+v", shown)
	}
	return prompt, shown.ID
}

func TestPromptAnswer(t *testing.T) {
	simulate(t, func(w *world) { w.socksDead = true }, func(w *world) {
		w.at(11) // 20 of 30 s remain.
		prompt, id := w.openPrompt()
		w.at(100)
		ssh := w.ssh
		w.s.AnswerPrompt(id, "secret-answer")
		ssh.events <- tunnel.PromptClosed{Prompt: prompt}
		synctest.Wait()
		if w.s.State().Prompt != nil || !slices.Equal(ssh.answers, []string{"secret-answer"}) {
			t.Errorf("answers %q, prompt %+v", ssh.answers, w.s.State().Prompt)
		}
		if strings.Contains(w.logText(), "secret-answer") {
			t.Error("the answer is logged")
		}
		w.s.CancelPrompt(id) // Closed, so ignored.
		w.at(119.9)
		w.expect("0 up wg0", "1 ssh")
		w.at(120.05)
		w.expect("120 stop ssh")
	})
}

func TestPromptClosedBySSHExit(t *testing.T) {
	simulate(t, func(w *world) { w.socksDead = true }, func(w *world) {
		w.at(2)
		w.openPrompt()
		w.crash()
		if w.s.State().Prompt != nil {
			t.Error("prompt is still open")
		}
		w.expectCountdowns(-1, 3)
	})
}

func TestPromptCancel(t *testing.T) {
	prepare := func(w *world) { w.startFails, w.socksDead = true, true }
	// cancel cancels a prompt of a manual start while a countdown runs until 8.
	cancel := func(w *world) {
		w.at(5)
		w.change(func() { w.startFails = false })
		w.pressR()
		_, id := w.openPrompt()
		w.expectCountdowns(-1, 8)
		w.s.CancelPrompt(id)
		w.at(60)
		w.expect("0 up wg0", "1 ssh", "2 ssh", "4 ssh", "5 ssh", "5 stop ssh")
		w.expectCountdowns(-1, -1)
		w.expectStatus(VPNWorking, TunnelCancelled)
	}
	t.Run("then restart keeps the delay", func(t *testing.T) {
		simulate(t, prepare, func(w *world) {
			cancel(w)
			w.pressR()
			w.crash()
			w.expect("60 ssh")
			w.expectCountdowns(-1, 64)
		})
	})
	t.Run("then switch", func(t *testing.T) {
		simulate(t, prepare, func(w *world) {
			cancel(w)
			w.press(WG1)
			w.at(62)
			w.expect("60 up wg1", "61 ssh")
		})
	})
}

func TestCloseOrder(t *testing.T) {
	t.Run("working", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(2)
			if result := w.s.Close(); result != (Result{}) {
				t.Errorf("result %+v", result)
			}
			w.expect("0 up wg0", "1 ssh", "2 stop ssh", "2.1 close helper")
			if !w.s.State().Closing {
				t.Error("closing is not shown")
			}
			w.s.Switch(WG1) // Must not block after the end.
		})
	})
	t.Run("during activation", func(t *testing.T) {
		simulate(t, nil, func(w *world) {
			w.at(0.5)
			w.s.Close()
			w.at(5)
			w.expect("0 up wg0", "0.5 close helper")
		})
	})
	t.Run("down failure", func(t *testing.T) {
		simulate(t, func(w *world) { w.closeErr = &wireguard.DownError{Interface: WG0} }, func(w *world) {
			w.at(2)
			result := w.s.Close()
			if result.LeftUp != WG0 || result.Err == nil {
				t.Errorf("result %+v", result)
			}
		})
	})
}

func TestHelperLossEndsSession(t *testing.T) {
	simulate(t, func(w *world) { w.closeErr = wireguard.ErrHelperLost }, func(w *world) {
		w.at(2)
		close(w.lost)
		<-w.s.Done()
		w.expect("0 up wg0", "1 ssh", "2 stop ssh", "2.1 close helper")
		result := w.s.Close()
		if !errors.Is(result.Err, wireguard.ErrHelperLost) || result.LeftUp != WG0 {
			t.Errorf("result %+v", result)
		}
	})
}

func TestHelperLossDuringActivation(t *testing.T) {
	simulate(t, func(w *world) { w.closeErr, w.possible = wireguard.ErrHelperLost, WG0 }, func(w *world) {
		w.at(0.5)
		close(w.lost)
		<-w.s.Done()
		if result := w.s.Close(); result.LeftUp != "" || result.PossiblyLeftUp != WG0 {
			t.Errorf("result %+v", result)
		}
		w.at(2) // The simulated activation ends.
	})
}

func TestLogIsBoundedAndKeepsLatest(t *testing.T) {
	simulate(t, nil, func(w *world) {
		w.at(2)
		for i := range 2 * maxEntries {
			w.ssh.events <- tunnel.LogLine(fmt.Sprint("line ", i))
		}
		synctest.Wait()
		entries := w.s.State().Log
		last := entries[len(entries)-1]
		if len(entries) != maxEntries || last.Message != fmt.Sprint("line ", 2*maxEntries-1) || last.Source != SourceSOCKS {
			t.Errorf("%d entries, last %+v", len(entries), last)
		}
	})
}

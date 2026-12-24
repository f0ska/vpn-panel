package session

import "time"

// alarm is a timer that knows when it fires.
type alarm struct {
	timer *time.Timer
	// at is zero while the alarm is not set.
	at time.Time
}

func newAlarm() alarm {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	return alarm{timer: timer}
}

func (a *alarm) set(d time.Duration) {
	d = max(d, 0)
	a.at = time.Now().Add(d)
	a.timer.Reset(d)
}

func (a *alarm) clear() {
	a.at = time.Time{}
	a.timer.Stop()
}

func (a *alarm) isSet() bool { return !a.at.IsZero() }

// attempt tells how a VPN or tunnel attempt came about, which decides what its
// failure does to the retry delay.
type attempt struct {
	manual bool
	// waited means that an automatic attempt followed a countdown.
	waited bool
}

// retry holds the growing delay of automatic attempts and its countdown.
type retry struct {
	countdown      alarm
	initial, limit time.Duration
	delay          time.Duration
	// due means that an automatic attempt must start as soon as possible;
	// waited, that it became due by a countdown.
	due, waited bool
}

func newRetry(initial, limit time.Duration) retry {
	return retry{countdown: newAlarm(), initial: initial, limit: limit, delay: initial}
}

// pending reports whether an automatic attempt is already scheduled.
func (r *retry) pending() bool { return r.due || r.countdown.isSet() }

// scheduledByCountdown reports whether a countdown runs or has made an attempt due.
func (r *retry) scheduledByCountdown() bool { return r.countdown.isSet() || r.due && r.waited }

func (r *retry) expire() {
	r.countdown.clear()
	r.makeDue(true)
}

func (r *retry) makeDue(waited bool) { r.due, r.waited = true, waited }

// take turns the due automatic attempt into a running one.
func (r *retry) take() attempt {
	taken := attempt{waited: r.due && r.waited}
	r.due, r.waited = false, false
	return taken
}

// attemptFailed grows the delay if the failed attempt calls for it.
func (r *retry) attemptFailed(a attempt) {
	if a.waited {
		r.delay = min(2*r.delay, r.limit)
	}
}

// cancel drops the scheduled attempt and keeps the reached delay.
func (r *retry) cancel() {
	r.countdown.clear()
	r.due, r.waited = false, false
}

func (r *retry) succeed() {
	r.cancel()
	r.delay = r.initial
}

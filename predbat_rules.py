"""The detection rules for the Predbat/inverter guard, free of AppDaemon.

Every function here takes its inputs explicitly — including `now` — so each rule
is directly testable without a clock, a network, or a running AppDaemon. The app
module does the I/O; this module decides.

Why these rules and not a time window
-------------------------------------
The first version of backlog H-44d asserted that the Huawei Modbus timeouts were
the inverter's 00:00-01:00 nightly housekeeping, and proposed alerting on
failures *outside* that window. That was fitted to three days of data. Nine days
showed the first timeout of each day drifting roughly +23 minutes per day:

    09-22 20:19 | 09-23 20:39 | 09-24 21:13 | 09-25 21:29 | 09-26 21:53 | 09-27 22:16

Not anchored to wall-clock time at all, so any fixed window is wrong within a
week. These rules are therefore time-independent.

Measured baseline (2026-09-20 .. 2026-09-28): 19 timeouts over 9 days, so 1-2 per
day arriving in ones and twos, plus one burst of 6 inside 10 minutes on 09-20.

The rule that actually matters
------------------------------
A *read* timeout is cosmetic — the next poll fixes it. A *write* that silently
fails while Predbat believes it acted is the real risk, because the inverter is
then left holding whatever the previous slot set. `write_stall` is that check.

It is deliberately conditional on the plan wanting action. Measured on the night
of 2026-09-28, `predbat.inverter_register_writes` sat at 34 for three consecutive
hours (02:29-04:29) and then resumed 37 -> 43 -> 45. That stall was benign: a full
battery with nothing to do. A naive "the counter did not move" alarm would have
paged for it at 03:00.
"""

from typing import Any, Iterable, Mapping, Sequence

# Measured 2026-09-20..09-28: 1-2 timeouts/day normally, one burst of 6 in 10 min.
DEFAULT_BURST_COUNT = 3
DEFAULT_BURST_WINDOW = 900  # 15 minutes, seconds
DEFAULT_RATE_MAX = 3  # per rolling 24h; baseline is 1-2
DEFAULT_RATE_WINDOW = 86400
# Measured 2026-11-10: Predbat writes up to ~5 min before a window starts, and
# restores its settings within one 5-minute cycle after it ends.
DEFAULT_WRITE_LEAD = 1800  # a write this long before a window still counts
DEFAULT_WRITE_GRACE = 600  # give Predbat this long into a window before judging
DEFAULT_CONTROL_BEFORE = 900  # Predbat may change its settings this early ...
DEFAULT_CONTROL_AFTER = 600  # ... and restore them this late
# Settings Predbat itself changes (discharge power: 0 W while it charges or holds,
# 1500 W when it limits export; measured 2026-11-14..16, also outside windows).
# Drift on these is only judged while Predbat is down and outside its windows.
DEFAULT_PREDBAT_CONTROLLED = ("number.battery_maximum_discharging_power",)

BURST = "modbus_burst"
RATE = "modbus_rate"
WRITE_STALL = "write_stall"
BASELINE_DRIFT = "baseline_drift"
PREDBAT_DOWN = "predbat_down"

# Predbat rewrites predbat.status every ~5 min (measured 2026-11-11). After an HA
# restart it was gone for ~14 min and came back on its own (H-46), so 20 min
# without a status update means it is not coming back by itself.
DEFAULT_DOWN_AFTER = 1200
# A watched setting that reads unavailable is "no data", not drift, until it has
# been missing this long. 2026-11-11 23:02: five Modbus timeouts (22:55-23:02)
# made all five settings read unavailable for a few minutes and raised a false
# drift alert. Same 20 min as predbat_down.
DEFAULT_MISSING_AFTER = 1200


def find_burst(
    timestamps: Sequence[float],
    now: float,
    count: int = DEFAULT_BURST_COUNT,
    window: float = DEFAULT_BURST_WINDOW,
) -> dict[str, Any] | None:
    """Return a finding if `count` timeouts fall inside any `window`-second span.

    Looks only at the most recent `window` seconds: an old burst is history, not
    news, and re-reporting it on every scan would be noise.
    """
    recent = sorted(t for t in timestamps if now - t <= window)
    if len(recent) < count:
        return None
    return {
        "rule": BURST,
        "count": len(recent),
        "window_s": window,
        "first": recent[0],
        "last": recent[-1],
        "detail": (
            f"{len(recent)} Modbus timeouts within {int(window / 60)} min "
            f"(threshold {count}) — the link is degrading, not the daily blip"
        ),
    }


def find_rate(
    timestamps: Sequence[float],
    now: float,
    maximum: int = DEFAULT_RATE_MAX,
    window: float = DEFAULT_RATE_WINDOW,
) -> dict[str, Any] | None:
    """Return a finding if the rolling-24h timeout count exceeds the baseline."""
    recent = [t for t in timestamps if now - t <= window]
    if len(recent) <= maximum:
        return None
    return {
        "rule": RATE,
        "count": len(recent),
        "window_s": window,
        "detail": (
            f"{len(recent)} Modbus timeouts in {int(window / 3600)}h "
            f"(baseline 1-2/day, threshold {maximum})"
        ),
    }


def plan_wants_action(windows: Iterable[Mapping[str, float]], now: float) -> bool:
    """True if `now` falls inside any planned charge or export window.

    `windows` are dicts carrying epoch `start` and `end`, as the app builds them
    from Predbat's `best_charge_window` / `best_export_window`.
    """
    return any(w["start"] <= now < w["end"] for w in windows)


DEFAULT_PLAN_MAX_AGE = 1800  # reuse the last plan this long while Predbat shows a warning


def has_plan(debug: str) -> bool:
    """True if Predbat's status `debug` attribute carries its plan at all.

    While a warning is on the status sensor ("Warn: Return bad float value
    unavailable from pv_power [Hold charging]") the sensor keeps the warning's own
    debug, which has no plan (measured 2026-11-11 02:09 and 04:09). An empty plan
    is still a plan: `best_charge_window=[]` means nothing is planned.
    """
    return "best_charge_window=" in (debug or "")


def choose_plan(
    windows: list[dict[str, float]],
    plan_present: bool,
    last: list[dict[str, float]] | None,
    last_at: float | None,
    now: float,
    max_age: float = DEFAULT_PLAN_MAX_AGE,
) -> tuple[list[dict[str, float]], list[dict[str, float]] | None, float | None]:
    """Use this scan's plan, or the last one seen while the status shows none.

    Returns (windows to judge with, plan to remember, when it was seen). A
    remembered plan older than `max_age` is dropped: Predbat replans every 5 min,
    so a warning that outlasts it is no longer a blip, and the rules judge it
    with no windows, as before.
    """
    if plan_present:
        return windows, windows, now
    if last is not None and last_at is not None and now - last_at <= max_age:
        return last, last, last_at
    return windows, None, None


def merge_windows(windows: Iterable[Mapping[str, float]]) -> list[dict[str, float]]:
    """Join windows that touch, so one long charge run counts as one window.

    Predbat lists a run of 15-minute slots as separate windows. It writes to the
    inverter when a run starts, not at every slot inside it.
    """
    merged: list[dict[str, float]] = []
    for w in sorted(windows, key=lambda w: w["start"]):
        if merged and w["start"] <= merged[-1]["end"]:
            merged[-1]["end"] = max(merged[-1]["end"], w["end"])
        else:
            merged.append({"start": w["start"], "end": w["end"]})
    return merged


def track_run(
    windows: Iterable[Mapping[str, float]],
    now: float,
    run_start: float | None,
) -> tuple[list[dict[str, float]], float | None]:
    """Give the active window its real start, remembered across scans.

    Predbat's plan only lists slots from the current one on: measured 2026-11-10,
    a charge run programmed at 10:15 showed in the plan as starting 11:00, 11:15,
    11:30 ... as each slot passed. Judged against that moving start, a run with
    its one write at 10:15 looked unwritten every 15 min (ten false alerts
    11:14-13:29). `run_start` is what the previous scan returned: the start of
    the run that was active then. Returns the merged windows, with the active one
    starting at the earlier of the two, and the value to pass in next scan (None
    when no window is active, so separate runs are never joined).
    """
    merged = merge_windows(windows)
    for w in merged:
        if w["start"] <= now < w["end"]:
            if run_start is not None and run_start < w["start"]:
                w["start"] = run_start
            return merged, w["start"]
    return merged, None


def write_stall(
    writes_now: int,
    writes_before: int,
    windows: Iterable[Mapping[str, float]],
    now: float,
    last_change: float | None = None,
    lead: float = DEFAULT_WRITE_LEAD,
    grace: float = DEFAULT_WRITE_GRACE,
) -> dict[str, Any] | None:
    """Return a finding only if Predbat never wrote for a window that is under way.

    Predbat writes when a window starts (measured 2026-11-10: two writes at
    09:10-09:16 for the 09:15-09:30 window, then none until it ended), so a static
    counter *inside* a window is normal. The stall is: a window has run for
    `grace` seconds and the counter has not moved since `lead` seconds before it
    began. `last_change` is when the counter last moved; None means never seen.
    A static counter with no active window is the normal idle case and never
    alerts -- see the module docstring for the three-hour benign stall.
    """
    if writes_now != writes_before:
        return None
    for w in merge_windows(windows):
        if not (w["start"] + grace <= now < w["end"]):
            continue
        if last_change is not None and last_change >= w["start"] - lead:
            continue
        return {
            "rule": WRITE_STALL,
            "writes": writes_now,
            "detail": (
                f"inverter_register_writes stuck at {writes_now}: no write since "
                f"{int(lead / 60)} min before a charge/export window that started "
                f"{int((now - w['start']) / 60)} min ago -- the inverter may not "
                f"have been set"
            ),
        }
    return None


def predbat_down(
    last_seen: float,
    now: float,
    after: float = DEFAULT_DOWN_AFTER,
) -> dict[str, Any] | None:
    """Return a finding if Predbat has not updated its status for `after` seconds.

    `last_seen` is the newest `predbat.status` update the guard has seen (it
    keeps the value while the entity is missing). This is the H-46 case: Predbat
    gives up when HA is down, and its entities disappear from HA until it runs
    again. The inverter is then left on whatever Predbat last set.
    """
    age = now - last_seen
    if age < after:
        return None
    return {
        "rule": PREDBAT_DOWN,
        "age_s": age,
        "detail": (
            f"Predbat has not updated predbat.status for {int(age / 60)} min -- it is "
            f"not controlling the battery; restart the predbat container on docker4"
        ),
    }


def predbat_restarted(writes_now: int, writes_before: int) -> bool:
    """A write counter that goes DOWN means Predbat restarted, not that it wrote.

    Measured 2026-10-09: 216 -> 0 on a restart. Scored as a change, it would make
    a restarted Predbat look as if it had just written to the inverter.
    """
    return writes_now < writes_before


def in_control_period(
    windows: Iterable[Mapping[str, float]],
    now: float,
    before: float = DEFAULT_CONTROL_BEFORE,
    after: float = DEFAULT_CONTROL_AFTER,
) -> bool:
    """True while Predbat may legitimately hold its own settings for a window."""
    return any(w["start"] - before <= now < w["end"] + after for w in windows)


def track_missing(
    actual: Mapping[str, str | None],
    missing_since: Mapping[str, float],
    now: float,
) -> dict[str, float]:
    """Return when each currently missing setting was first seen missing.

    A setting that reads again is dropped, so the next gap starts a new clock.
    """
    return {k: missing_since.get(k, now) for k, v in actual.items() if v is None}


def baseline_drift(
    expected: Mapping[str, str],
    actual: Mapping[str, str | None],
    skip: Iterable[str] = (),
    missing_since: Mapping[str, float] | None = None,
    now: float | None = None,
    missing_after: float = DEFAULT_MISSING_AFTER,
) -> dict[str, Any] | None:
    """Return a finding if any watched setting no longer matches the baseline.

    This is H-44f: the grid operator can push settings to the inverter and
    nothing announces it, so the only detection is comparison. A setting that has
    gone *missing* counts as drift once it has been missing for `missing_after`
    seconds — an entity that stopped existing is not reassurance, but a short
    Modbus timeout is not a change either. Without `missing_since`/`now` a missing
    setting counts at once. Keys in `skip` are not compared (Predbat is driving
    them now).
    """
    skip = set(skip)
    changed = []
    for key in sorted(expected):
        if key in skip:
            continue
        want = str(expected[key])
        got = actual.get(key)
        if got is None:
            since = (missing_since or {}).get(key)
            if since is not None and now is not None and now - since < missing_after:
                continue
            changed.append((key, want, "MISSING"))
        elif str(got) != want:
            changed.append((key, want, str(got)))
    if not changed:
        return None
    lines = ", ".join(f"{k}: {w} -> {g}" for k, w, g in changed)
    return {
        "rule": BASELINE_DRIFT,
        "changed": changed,
        "detail": f"{len(changed)} inverter setting(s) changed since baseline — {lines}",
    }


def evaluate(
    timeouts: Sequence[float],
    writes_now: int,
    writes_before: int,
    windows: Iterable[Mapping[str, float]],
    expected: Mapping[str, str],
    actual: Mapping[str, str | None],
    now: float,
    burst_count: int = DEFAULT_BURST_COUNT,
    burst_window: float = DEFAULT_BURST_WINDOW,
    rate_max: int = DEFAULT_RATE_MAX,
    rate_window: float = DEFAULT_RATE_WINDOW,
    last_change: float | None = None,
    controlled: Iterable[str] = DEFAULT_PREDBAT_CONTROLLED,
    missing_since: Mapping[str, float] | None = None,
    predbat_up: bool = False,
) -> list[dict[str, Any]]:
    """Run every rule and return the findings, most serious first.

    Order is deliberate: a write stall means the inverter may be mis-set right
    now, drift means somebody else changed it, and the Modbus counts are context.
    """
    windows = list(windows)
    # A running Predbat rewrites its own settings every ~5 min, so only a down
    # Predbat leaves them for us to judge (false alerts 2026-11-14..16).
    skip = controlled if predbat_up or in_control_period(windows, now) else ()
    findings = [
        write_stall(writes_now, writes_before, windows, now, last_change),
        baseline_drift(expected, actual, skip, missing_since, now),
        find_burst(timeouts, now, count=burst_count, window=burst_window),
        find_rate(timeouts, now, maximum=rate_max, window=rate_window),
    ]
    return [f for f in findings if f is not None]

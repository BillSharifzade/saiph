//! Notices when the agent was not running although the computer was, for
//! example because someone stopped it.

use crate::config::write_private;
use chrono::{DateTime, TimeDelta, Utc};
use saiph_core::model::Stopped;
use std::{fs, path::Path, time::Duration};

const EVERY: Duration = Duration::from_secs(60);
/// Shorter gaps are restarts, updates and slow starts of the computer.
const WORTH_MENTIONING: TimeDelta = TimeDelta::minutes(10);
const FILE: &str = "alive";

/// How long this computer has been running, including when it slept.
fn uptime() -> Option<TimeDelta> {
    #[cfg(target_os = "linux")]
    {
        let text = fs::read_to_string("/proc/uptime").ok()?;
        let seconds: f64 = text.split_whitespace().next()?.parse().ok()?;
        TimeDelta::try_seconds(seconds as i64)
    }
    #[cfg(windows)]
    {
        // SAFETY: takes no arguments and cannot fail.
        let millis = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() };
        TimeDelta::try_milliseconds(millis as i64)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    None
}

/// To be asked once, at the start.
pub fn stopped(dir: &Path) -> Option<Stopped> {
    let last = fs::read_to_string(dir.join(FILE)).ok()?;
    let last: DateTime<Utc> = last.trim().parse().ok()?;
    gap(last, uptime()?, Utc::now())
}

fn gap(last: DateTime<Utc>, uptime: TimeDelta, now: DateTime<Utc>) -> Option<Stopped> {
    let since = last.max(now - uptime);
    (now - since > WORTH_MENTIONING).then_some(Stopped { since, until: now })
}

pub async fn note(dir: &Path) {
    loop {
        if let Err(e) = write_private(&dir.join(FILE), Utc::now().to_rfc3339().as_bytes()) {
            tracing::warn!("{e:#}");
        }
        tokio::time::sleep(EVERY).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_time_while_the_computer_ran_counts() {
        let now = Utc::now();
        let hours = TimeDelta::hours;
        // Stopped three hours ago on a computer that is on all day.
        let found = gap(now - hours(3), hours(20), now).unwrap();
        assert_eq!(found.since, now - hours(3));
        // Off since yesterday, started a minute ago.
        assert!(gap(now - hours(20), TimeDelta::minutes(1), now).is_none());
        // Off since yesterday, and the agent did not start with it.
        let found = gap(now - hours(20), hours(2), now).unwrap();
        assert_eq!(found.since, now - hours(2));
        // An ordinary restart.
        assert!(gap(now - TimeDelta::minutes(2), hours(9), now).is_none());
    }
}

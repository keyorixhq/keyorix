### Fixed

- Anomaly detection: the `cumulative_rate` rule counted each read of the last hour twice on SQLite, whose 30-day baseline query already contains the live window, so it fired at 11 reads in 24 h instead of 21. A read present in both the baseline and the detection window is now counted once (#4941).

### Testing

- Oracle-health suite: 9 planted-defect entries for credential expiry under clock jumps (auth watermark, session and PAT expiry, lease renewal watermark) and secret access schedules (zone, hour window, weekday). FuzzClockJumpNeverAuthorizesExpired now replays the session and PAT step-back cases and steps a lease back to t0+10s; FuzzEnforceScheduleDST gains day-selector seeds.

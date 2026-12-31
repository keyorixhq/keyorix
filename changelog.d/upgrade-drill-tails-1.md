### Internal
- **Upgrade drill, state-map and SDKs-page guards tightened.** `DRILL_OLD_MAY_START=1` is honoured only when the old backup manifest and the new binary report the same schema epoch; 17 scheduled-job rows in `docs/state-map/entrypoints.tsv` that write are no longer classed `none`; the SDKs-page Go-snippet and CLI-command guards now have committed bad inputs they must reject.

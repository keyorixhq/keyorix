### Testing

- The config fuzz oracles (configspace I4, configcompat I1) no longer report a key name that contains `;` and the canary as a secret leak. A key echo that would run into the next `; line N: ` construct error stays visible, so a value echo in a later entry is still flagged.

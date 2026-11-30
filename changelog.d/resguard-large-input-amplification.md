### Testing

- resguard budgets now catch large-input memory amplification they previously missed: the memory slope is capped at 8 KiB per input byte (34 budgets on disk had per_byte close to Floor because they were calibrated on 1-7 byte seeds, allowing about 2.6 GB for a 40 KB input), and an off-cadence input that allocates 128 MiB or more is now measured from the runtime's cheap allocation counter instead of being skipped. Known unfixed azcore amplification (azure-sdk-for-go#28052) is exempted from the budget only, in the azure and azurekeys harnesses.

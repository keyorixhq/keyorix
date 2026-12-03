### Testing

- CLI import parser fuzz targets now check that every accepted entry is non-empty and free of control runes (independent of the production gate), with ESC/DEL/C1/NUL seeds; 6 oracle-health plants, all detected.

### Testing

- New FuzzReadBackupArchiveStructured builds a real v1 backup archive from the fuzz bytes with one structural defect at a time and requires the reader to refuse it, honour the size caps and return sound archives byte for byte.

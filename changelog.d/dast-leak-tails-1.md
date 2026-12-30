### Security

- The nuclei DAST scan no longer leaves pass B secrets on disk: the viewer-token leak check fails the pass when grep cannot read a file (it treated that as "clean"), also runs when the script aborts, and the `extracted-results` of pass B findings are stripped from the stored JSONL; run directories are closed to mode 0700 after the scan.

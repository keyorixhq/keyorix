### Changed

- Fuzz oracle FuzzXMLEtreeVsEncodingXML (internal/libconformance): the encoding/xml side no longer drops a prefixed attribute whose local name is `xmlns` (`n:xmlns`), matching the etree side, so a document both parsers read identically no longer reports `attr-count-differs`. Test code only; no runtime change.

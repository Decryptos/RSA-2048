# Contributing

Propose changes through a pull request. Include a narrowly stated objective, the local synthetic fixture, expected result, a negative control, the independent verification rule, the execution budget and limitations.

Run python -m unittest discover -v using requirements-cloud.txt. CI must report failures rather than suppress them. Never submit private keys, external target lists, real client records or sensitive diagnostic output. Do not infer a general cryptographic break from a synthetic fixture or a failed search.

Licensing is intentionally unchanged. No new reuse permissions are granted by this document.

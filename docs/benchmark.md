# Detection benchmark

No result has been published. A release writes `benchmarks/results/<version>.json`
from the repository root:

```bash
uv run agenttrust benchmark run --project examples/zoo --publish --seed <seed>
```

The file is the scripted zoo. Hold-out numbers are the official score. Development
numbers are a reference and are not added to it. This page and the README table are
regenerated from that file. The same bytes are copied into the agenttrust-core
package, which is what a report reads for the installed version.

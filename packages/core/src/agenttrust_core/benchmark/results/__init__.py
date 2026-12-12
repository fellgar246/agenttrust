"""Published detection-benchmark files shipped with this package.

The file name is the platform version. ``benchmark run --publish`` writes the same
bytes to ``benchmarks/results`` and to this directory. A report reads this directory,
not the repository root, so an installed copy sees the recall of its own version.
"""

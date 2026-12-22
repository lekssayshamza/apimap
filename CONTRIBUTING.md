# Contributing to APIMAP

Set up and activate a Python 3.13 or 3.14 virtual environment as described in the [README](README.md). Install the development extra with the CI constraints so the tools match CI.

```sh
python -m pre_commit install
python -m pre_commit run --all-files
```

Run Git with the virtual environment active so the local hooks can find Ruff and mypy. Before opening a pull request, run the quality commands in the README. Use `python -m ruff format .` to fix formatting.

Keep CLI parsing and presentation separate from the logic that runs each command. Add tests for new behavior and regressions. Keep tests isolated with temporary directories and local fixtures so they can run offline. Follow the active milestone in the [implementation roadmap](docs/IMPLEMENTATION_ROADMAP.md).

When changing dependencies, refresh the CI constraints and verify the resulting installation on both supported Python versions. The constraints file records the command used to generate it. Development and CI installs use standard pip.

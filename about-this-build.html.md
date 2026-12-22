# About this build

This documentation was built on **2026-12-22 23:27 UTC** from commit 932c855 on branch main, for **enlace_auth 0.1.109** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.109) is behind the latest release on PyPI (0.1.110): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | 932c8550f701e73af117750a8e0db9aca856f89e |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51196481688                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | 932c8550f701e73af117750a8e0db9aca856f89e (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.26  |
| Sphinx   | 9.1.1   |
| docutils | 0.22.4  |
| Python   | 3.12.16 |

## Configuration as resolved

|               |                                         |
|---------------|-----------------------------------------|
| theme         | auto (Sphinx theme pydata_sphinx_theme) |
| accent        | #0e599d                                 |
| api_generator | autosummary                             |
| ignore        | tests/, scrap/, examples/               |
| agent_outputs | true                                    |
| aggregates    | md                                      |
| ai_artifacts  | true                                    |

## Package on PyPI

Latest release: 0.1.110, newer than the documented version (0.1.109).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout 932c8550f701e73af117750a8e0db9aca856f89e
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).

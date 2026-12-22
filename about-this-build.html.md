# About this build

This documentation was built on **2026-12-22 13:03 UTC** from commit cdf1ad6 on branch main, for **enlace_auth 0.1.102** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.102) is behind the latest release on PyPI (0.1.103): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | cdf1ad6f79a932c9a0c16433137f97f2710b1e5a |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51063284709                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | cdf1ad6f79a932c9a0c16433137f97f2710b1e5a (in the history of the built commit) |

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

Latest release: 0.1.103, newer than the documented version (0.1.102).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout cdf1ad6f79a932c9a0c16433137f97f2710b1e5a
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).

# About this build

This documentation was built on **2026-12-23 10:57 UTC** from commit b18793f on branch main, for **enlace_auth 0.1.124** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.124) is behind the latest release on PyPI (0.1.125): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | b18793f250ffbef5d9133f74c93f5f7e5f48c152 |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51313627487                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | b18793f250ffbef5d9133f74c93f5f7e5f48c152 (in the history of the built commit) |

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

Latest release: 0.1.125, newer than the documented version (0.1.124).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout b18793f250ffbef5d9133f74c93f5f7e5f48c152
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).

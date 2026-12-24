# About this build

This documentation was built on **2026-12-24 15:51 UTC** from commit 1eb8d19 on branch main, for **enlace_auth 0.1.137** (from pyproject.toml).

#### WARNING
The documentation and the package may be misaligned:

- The documented version (0.1.137) is behind the latest release on PyPI (0.1.138): `pip install enlace_auth` gives newer code than these docs describe.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | 1eb8d19588fce5f557a272a82f967dbf28d7594f |
| Branch              | main                                     |
| Tags at this commit | none                                     |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51617555882                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | 1eb8d19588fce5f557a272a82f967dbf28d7594f (in the history of the built commit) |

## Tools

|          |         |
|----------|---------|
| epythet  | 0.2.32  |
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

Latest release: 0.1.138, newer than the documented version (0.1.137).

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout 1eb8d19588fce5f557a272a82f967dbf28d7594f
pip install "epythet==0.2.32"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).

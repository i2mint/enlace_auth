# About this build

This documentation was built on **2026-12-22 23:47 UTC** from commit 3d16170 on branch main, for **enlace_auth 0.1.112** (from pyproject.toml).

#### NOTE
Nothing suggests a mismatch: the tree was clean at the commit above, and the documented version is the one on PyPI.

## Source

|                     |                                          |
|---------------------|------------------------------------------|
| Commit              | 3d161705771b51833bf502b9909c02b7cc7b5d36 |
| Branch              | main                                     |
| Tags at this commit | 0.1.112                                  |
| Working tree        | clean                                    |
| Remote              | https://github.com/i2mint/enlace_auth    |

## Continuous integration

|              |                                                                               |
|--------------|-------------------------------------------------------------------------------|
| Repository   | i2mint/enlace_auth                                                            |
| Run          | 51199988375                                                                   |
| Ref          | refs/heads/main                                                               |
| Event commit | 44b114b0dd573197c748688a33127cb822e6b5f3 (in the history of the built commit) |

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

Latest release: 0.1.112, the same as the documented version.

## Reproduce

```bash
git clone https://github.com/i2mint/enlace_auth && cd enlace_auth
git checkout 3d161705771b51833bf502b9909c02b7cc7b5d36
pip install "epythet==0.2.26"
epythet quickstart . --ignore tests/ scrap/ examples/
```

The same data, for machines: build_info.json (schema version 1).
